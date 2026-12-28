//! `quis gateway --config gateway.yaml`: AAM for Claude Desktop and Cowork in
//! third-party inference mode, self-hosted by an organisation.
//! The gateway's own file is `--config`; the judging config (docs/aam-plugin.md
//! §7) is `aam_config:` in it, else the usual one.

use std::path::PathBuf;
use std::sync::Arc;

use crate::config::Overrides;
use crate::gateway::config::{self, Auth, Credential, JwksSource, Loaded, Settings};
use crate::gateway::{self, shapes, Gateway};

#[derive(Debug, clap::Args)]
#[command(
    long_about = "Run the AAM gateway for Claude Desktop and Cowork in third-party inference mode.\n\n\
        --config names the gateway's own file (gateway.yaml: listen, auth, upstream, models, policy, \
        limits); its aam_config key names the judging config. Self-hosted only: it never relays Claude \
        subscription logins."
)]
pub struct Args {
    /// Write each judged request's shape — documented key names, type values,
    /// array and string lengths, never text — as one JSON file per request in
    /// this private folder. Off by default.
    #[arg(long, value_name = "DIR")]
    pub record_shapes: Option<PathBuf>,
}

/// Core dumps off; on Linux, not dumpable either (no ptrace by other users,
/// no core): process memory holds every principal's maps.
pub fn harden() {
    let off = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: setrlimit with a valid resource and a valid struct.
    if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &off) } != 0 {
        tracing::warn!(target: "quis::gateway", "could not turn core dumps off");
    }
    #[cfg(target_os = "linux")]
    // SAFETY: prctl(PR_SET_DUMPABLE, 0) has no memory-safety preconditions.
    unsafe {
        if libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) != 0 {
            tracing::warn!(target: "quis::gateway", "could not mark the process non-dumpable");
        }
    }
}

/// Environment variables quis gateway never reads, though HTTP clients
/// usually do: the network proxy and extra trust roots come from the config
/// only. The names of those set, for one warning.
pub fn ambient(env: &dyn Fn(&str) -> Option<String>) -> Vec<&'static str> {
    [
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
        "ALL_PROXY",
        "all_proxy",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "NODE_EXTRA_CA_CERTS",
    ]
    .into_iter()
    .filter(|k| env(k).is_some_and(|v| !v.is_empty()))
    .collect()
}

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok()
}

/// The startup summary: what is served and how, no secret, no path content.
fn describe(listen: &config::Listen, settings: &Settings) -> Vec<String> {
    let mut out = vec![format!(
        "quis gateway: listening on {} ({}), answering to {}",
        listen.address,
        if listen.tls.is_some() { "TLS" } else { "plain HTTP" },
        listen.public_hosts.join(", ")
    )];
    let auth = match &settings.auth {
        Auth::Tokens { .. } => "auth: tokens file".to_string(),
        Auth::Oidc(o) => format!(
            "auth: OIDC, issuer {}, {} audience(s), algorithms {}, keys from {}",
            config::origin_of(&o.issuer),
            o.audiences.len(),
            o.algorithms.join("/"),
            match &o.jwks {
                JwksSource::File(_) => "a file".to_string(),
                JwksSource::Url(u) => config::origin_of(u),
            }
        ),
        Auth::TrustedProxy { .. } => "auth: trusted proxy (shared secret + x-claude-gateway-user-id)".to_string(),
    };
    out.push(auth);
    if matches!(settings.auth, Auth::TrustedProxy { .. }) {
        out.push(
            "quis gateway: warning: trusted-proxy trusts the front gateway to replace any identity header a client \
             sent. Unconfirmed for the Claude apps gateway: before relying on it, send a forged \
             x-claude-gateway-user-id through it and check that quis refuses it or logs the real user's hash \
             (integrations/claude-desktop/README.md, T2); and let only the front gateway reach this port."
                .to_string(),
        );
    }
    let u = &settings.upstream;
    out.push(format!(
        "upstream: {} at {}, {}{}",
        u.kind.name(),
        config::origin_of(&u.base_url),
        match &u.credential {
            Some(Credential::ApiKey(_)) => "the org's API key (x-api-key)",
            Some(Credential::Bearer(_)) => "the org's bearer token",
            None => "the caller's own credential (forward_client_credential)",
        },
        match &u.proxy {
            Some(p) => format!(", through proxy {}", config::origin_of(p)),
            None => ", no proxy".to_string(),
        }
    ));
    out.push(format!(
        "models: {}; server tools: {}; subscription markers: {}",
        settings
            .models
            .as_ref()
            .map_or("passed through from the upstream".to_string(), |m| format!("{} served", m.len())),
        match settings.policy.server_tools {
            config::ServerTools::Refuse => "refused",
            config::ServerTools::Allow => "ALLOWED (their results reach the model unjudged)",
        },
        settings.policy.subscription_markers.len()
    ));
    let l = &settings.limits;
    out.push(format!(
        "limits: idle {}s, {} MiB per session, {} MiB per principal, {} MiB in total, {} sessions ({} per principal), \
         {} judging at once, queue timeout {}s",
        l.idle_ttl.as_secs(),
        l.session_memory >> 20,
        l.principal_memory >> 20,
        l.memory >> 20,
        l.max_sessions,
        l.max_sessions_per_principal,
        l.judging_concurrency,
        l.queue_timeout.as_secs()
    ));
    out
}

pub async fn exec(args: Args, overrides: &Overrides) -> i32 {
    harden();
    let Some(path) = overrides.config_path.clone() else {
        eprintln!("quis gateway: --config gateway.yaml is required");
        return super::EXIT_USAGE;
    };
    let ignored = ambient(&env);
    if !ignored.is_empty() {
        eprintln!(
            "quis gateway: warning: ignoring {} from the environment: the gateway takes its network proxy \
             from upstream.proxy and extra trust roots from upstream.ca_bundle only",
            ignored.join(", ")
        );
    }
    let Loaded { listen, settings } = match config::load(&path, &env) {
        Ok(l) => l,
        Err(problems) => {
            super::report_invalid_config(&problems, "quis gateway cannot start");
            return super::EXIT_CONFIG;
        }
    };
    let tls = match &listen.tls {
        Some(t) => match gateway::tls::server_config(&t.cert, &t.key) {
            Ok(c) => Some(c),
            Err(problem) => {
                super::report_invalid_config(&[problem], "quis gateway cannot start");
                return super::EXIT_CONFIG;
            }
        },
        None => None,
    };
    if listen.tls.is_none() && !listen.address.ip().is_loopback() {
        eprintln!(
            "quis gateway: warning: serving plain HTTP on a non-loopback address (listen.allow_plaintext); \
             prompts and credentials cross the network unencrypted unless TLS ends in front of quis"
        );
    }
    let recorder = match &args.record_shapes {
        Some(dir) => match shapes::Recorder::new(dir) {
            Ok(r) => {
                eprintln!("quis gateway: recording request shapes (no text) under the --record-shapes folder");
                Some(r)
            }
            Err(problem) => {
                eprintln!("quis gateway: {problem}");
                return super::EXIT_CONFIG;
            }
        },
        None => None,
    };

    // Connection limits apply in blocked mode too (its defaults then).
    let conn = match &settings {
        Ok(s) => gateway::ConnLimits::from(&s.limits),
        Err(_) => gateway::ConnLimits::default(),
    };
    let state = match settings {
        Err(problems) => {
            super::report_invalid_config(
                &problems,
                "the gateway starts blocked: /readyz answers 503 and judged requests get config.invalid",
            );
            Gateway::blocked(&listen, problems, None)
        }
        Ok(settings) => {
            for line in describe(&listen, &settings) {
                eprintln!("{line}");
            }
            if crate::team::Folder::of_this_user().is_some_and(|f| f.standing().is_in_a_team()) {
                eprintln!("quis gateway: this computer is in a team (quis team), and the gateway doesn't follow it: what its own configuration says holds for everyone it serves");
            }
            let mut aam = overrides.clone();
            aam.config_path = settings.aam_config.clone();
            // It serves an organisation, not the person whose computer is in a team.
            aam.team = crate::team::Use::Never;
            // Hybrid mode's hosted calls take the gateway's network rules too.
            aam.remote_proxy = settings.upstream.proxy.clone();
            aam.remote_ca_bundle = settings.upstream.ca_bundle.clone();
            // One gateway serves a whole organisation: its own cap on hosted streams.
            aam.remote_max_streams = Some(settings.limits.hosted_streams);
            match super::setup(&aam, |_| {}) {
                Err(code) => return code,
                Ok(super::Setup::InvalidConfig(problems)) => {
                    super::report_invalid_config(
                        &problems,
                        "the gateway starts blocked: /readyz answers 503 and judged requests get config.invalid",
                    );
                    Gateway::blocked(&listen, problems, Some(&settings))
                }
                Ok(super::Setup::Ready(pipeline)) => {
                    // Without a hosted gate open changes nothing here: what the engine fails on is refused.
                    if pipeline.engine().is_hybrid() && pipeline.fail_mode() == aam_core::pipeline::FailMode::Open {
                        eprintln!(
                            "quis gateway: WARNING: fail_mode: open — while the hosted gate gives no answer, prompts go to \
                             the model checked by this gateway only. Every principal of this gateway is affected."
                        );
                        tracing::warn!(target: "quis::gateway", "fail_mode open: without the hosted gate, prompts pass by the local verdict");
                    }
                    match Gateway::new(&listen, settings.clone(), &pipeline) {
                        Ok(g) => g,
                        Err(problem) => {
                            super::report_invalid_config(
                                std::slice::from_ref(&problem),
                                "the gateway starts blocked: /readyz answers 503 and judged requests get config.invalid",
                            );
                            Gateway::blocked(&listen, vec![problem], Some(&settings))
                        }
                    }
                }
            }
        }
    };
    let state = match recorder {
        Some(r) => state.with_shapes(r),
        None => state,
    };
    let state = Arc::new(state);

    if let Some(keys) = state.oidc_keys() {
        match keys.refresh(state.client()).await {
            Ok(n) => eprintln!("quis gateway: identity provider key set loaded ({n} keys)"),
            Err(problem) => eprintln!(
                "quis gateway: {problem}; every request is refused (503) until a key set loads, retried every minute"
            ),
        }
        let client = state.client().clone();
        tokio::spawn(async move {
            let every = keys.config.jwks_refresh;
            loop {
                let wait = if keys.loaded() { every } else { std::time::Duration::from_secs(60) };
                tokio::time::sleep(wait).await;
                if let Err(problem) = keys.refresh(&client).await {
                    tracing::warn!(target: "quis::gateway", problem, "identity provider key set refresh failed");
                }
            }
        });
    }

    let listener = match tokio::net::TcpListener::bind(listen.address).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("quis gateway: cannot listen on {}: {}", listen.address, e.kind());
            return super::EXIT_INTERNAL;
        }
    };
    eprintln!(
        "quis gateway: {}",
        if state.ready() { "ready" } else { "NOT ready (see above); /readyz answers 503" }
    );
    let shutdown = async {
        use tokio::signal::unix::{signal, SignalKind};
        let mut term = signal(SignalKind::terminate()).expect("signal handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    };
    let sessions = state.sessions();
    let result = gateway::serve(listener, state, tls, conn, shutdown).await;
    eprintln!("quis gateway: {}", sessions.summary());
    super::report_shadow("quis gateway");
    match result {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("quis gateway: stopped: {}", e.kind());
            super::EXIT_INTERNAL
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ambient_proxies_and_roots_are_named_not_read() {
        let set = |k: &str| matches!(k, "HTTPS_PROXY" | "all_proxy" | "SSL_CERT_FILE").then(|| "http://p.example.com:1".to_string());
        assert_eq!(ambient(&set), ["HTTPS_PROXY", "all_proxy", "SSL_CERT_FILE"]);
        assert!(ambient(&|_| None).is_empty());
        assert!(ambient(&|_| Some(String::new())).is_empty());
    }

    #[test]
    fn trusted_proxy_mode_warns_about_the_front_gateways_identity_headers() {
        let text = "listen: {address: 127.0.0.1:1}\nauth: {mode: trusted-proxy, trusted_proxy: {secret: \
                    CANARY-front-gateway-secret-0123456789abcdef}}\nupstream: {kind: anthropic, auth: {api_key: abc}}\n";
        let loaded = config::parse(text, std::path::Path::new("/"), &|_| None).unwrap();
        let lines = describe(&loaded.listen, loaded.settings.as_ref().unwrap());
        let all = lines.join("\n");
        assert!(all.contains("warning: trusted-proxy") && all.contains("forged x-claude-gateway-user-id"), "{all}");
        assert!(!all.contains("CANARY"), "{all}");
    }

    #[test]
    fn core_dumps_are_off_after_hardening() {
        harden();
        let mut lim = libc::rlimit {
            rlim_cur: 1,
            rlim_max: 1,
        };
        // SAFETY: getrlimit with a valid resource and a valid struct.
        assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut lim) }, 0);
        assert_eq!((lim.rlim_cur, lim.rlim_max), (0, 0));
    }
}
