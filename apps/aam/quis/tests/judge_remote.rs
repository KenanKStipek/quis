mod client;

use client::mock::{MockServer, Reply};
use client::Sandbox;

fn verdict(action: &str, output: Option<&str>) -> String {
    serde_json::json!({
        "action": action,
        "risk_score": 0.5,
        "signals": [],
        "output_prompt": output,
        "policy_id": "default",
        "policy_version": "1",
        "latency_ms": 0.3
    })
    .to_string()
}

fn judge(sb: &Sandbox, server: &MockServer, args: &[&str], stdin: Option<&str>) -> client::Run {
    let mut full = vec!["judge", "--remote"];
    full.extend_from_slice(args);
    full.extend_from_slice(&["--api-url", &server.url]);
    sb.run_with(&full, stdin, &[("QUIS_API_KEY", "sk-test-CANARY-default")])
}

#[test]
fn exit_code_matrix_for_verdicts() {
    for (action, code) in [
        ("allow", 0),
        ("reject", 1),
        ("censor", 2),
        ("redact", 2),
        ("obfuscate", 3),
    ] {
        let server = MockServer::json(200, &verdict(action, Some("out")));
        let sb = Sandbox::new();
        let run = judge(&sb, &server, &["hello", "--json"], None);
        assert_eq!(run.code, code, "{action}: {}", run.stderr);
        let v: serde_json::Value = serde_json::from_str(run.stdout.trim()).unwrap();
        assert_eq!(v["action"], action);
    }
}

#[test]
fn exit_code_matrix_for_errors() {
    let cases: [(u16, &str, i32); 11] = [
        (401, "{\"error\":\"bad key\"}", 13),
        // The gate's own 403 carries its code; a page an edge wrote is a network failure.
        (403, "{\"error\":\"nope\",\"code\":\"scope_missing\"}", 13),
        (403, "<html><body><h1>403 Forbidden</h1></body></html>", 12),
        (402, "{\"error\":\"x\",\"code\":\"plan_required\"}", 14),
        (402, "{\"error\":\"x\",\"code\":\"hosted_paused\"}", 14),
        (400, "{\"error\":\"unknown policy_id: x\"}", 11),
        (413, "{\"error\":\"too big\"}", 11),
        (429, "{\"error\":\"slow down\"}", 14),
        (500, "{\"error\":\"boom\"}", 14),
        (503, "oops", 14),
        (200, "not json at all", 14),
    ];
    for (status, body, code) in cases {
        let server = MockServer::json(status, body);
        let sb = Sandbox::new();
        let run = judge(&sb, &server, &["hello"], None);
        assert_eq!(run.code, code, "HTTP {status}: {}", run.stderr);
        assert!(run.stdout.is_empty(), "errors go to stderr in human mode");
        assert!(run.stderr.starts_with("quis:"), "{}", run.stderr);
    }
}

#[test]
fn unreachable_gate_is_a_network_error() {
    let port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let sb = Sandbox::new();
    let url = format!("http://127.0.0.1:{port}");
    let run = sb.run_with(
        &["judge", "--remote", "hello", "--api-url", &url],
        None,
        &[("QUIS_API_KEY", "sk-test-CANARY-net")],
    );
    assert_eq!(run.code, 12, "{}", run.stderr);
}

#[test]
fn json_errors_are_one_object_on_stdout() {
    let server = MockServer::json(401, "{\"error\":\"bad key\"}");
    let sb = Sandbox::new();
    let run = judge(&sb, &server, &["hello", "--json"], None);
    assert_eq!(run.code, 13);
    let v: serde_json::Value = serde_json::from_str(run.stdout.trim()).unwrap();
    assert_eq!(v["error"]["kind"], "auth");
    assert_eq!(v["error"]["code"], 13);
}

#[test]
fn request_carries_prompt_policy_model_and_bearer_key() {
    let server = MockServer::json(200, &verdict("allow", Some("hi")));
    let sb = Sandbox::new();
    let run = sb.run_with(
        &[
            "judge",
            "--remote",
            "hi there",
            "--policy",
            "strict",
            "--target-model",
            "anthropic/claude-opus-5-5",
            "--api-url",
            &server.url,
        ],
        None,
        &[("QUIS_API_KEY", "sk-test-CANARY-key")],
    );
    assert_eq!(run.code, 0, "{}", run.stderr);
    let reqs = server.requests();
    assert_eq!(reqs.len(), 1);
    assert_eq!(reqs[0].method, "POST");
    assert_eq!(reqs[0].path, "/v1/process");
    assert_eq!(
        reqs[0].authorization.as_deref(),
        Some("Bearer sk-test-CANARY-key")
    );
    let body: serde_json::Value = serde_json::from_str(&reqs[0].body).unwrap();
    assert_eq!(body["prompt"], "hi there");
    assert_eq!(body["policy_id"], "strict");
    assert_eq!(body["target_model"], "anthropic/claude-opus-5-5");
    assert!(!run.stdout.contains("CANARY") && !run.stderr.contains("CANARY"));
}

#[test]
fn remote_without_a_key_is_an_auth_error_and_sends_nothing() {
    let server = MockServer::json(200, &verdict("allow", Some("hi")));
    let sb = Sandbox::new();
    for args in [
        vec!["judge", "--remote", "hi", "--api-url", &server.url],
        vec!["judge", "--stream", "-", "--api-url", &server.url],
    ] {
        let run = sb.run(&args, Some("hi"));
        assert_eq!(run.code, 13, "{args:?}: {}", run.stderr);
        assert!(run.stderr.contains("quis login"), "{}", run.stderr);
    }
    assert!(
        server.requests().is_empty(),
        "no prompt may leave without a key"
    );
}

fn store_credentials(sb: &Sandbox, api_url: &str) {
    std::fs::create_dir_all(sb.credentials_file().parent().unwrap()).unwrap();
    std::fs::write(
        sb.credentials_file(),
        format!("api_key = \"sk-test-CANARY-file\"\napi_url = \"{api_url}\"\n"),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            sb.credentials_file(),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
    }
}

#[test]
fn precedence_flags_over_env_over_file() {
    let sb = Sandbox::new();
    let server = MockServer::json(200, &verdict("allow", Some("x")));
    // The key is stored with this gate's URL, so it may be sent there.
    store_credentials(&sb, &server.url);

    // File only: the key comes from the file.
    let run = sb.run(&["judge", "--remote", "a", "--api-url", &server.url], None);
    assert_eq!(run.code, 0, "{}", run.stderr);
    let r = &server.requests()[0];
    assert_eq!(
        r.authorization.as_deref(),
        Some("Bearer sk-test-CANARY-file")
    );
    assert!(
        !r.body.contains("policy_id"),
        "the credentials file carries no policy"
    );

    // Env beats file.
    let run = sb.run_with(
        &["judge", "--remote", "b", "--api-url", &server.url],
        None,
        &[
            ("QUIS_API_KEY", "sk-test-CANARY-env"),
            ("QUIS_POLICY", "env-policy"),
        ],
    );
    assert_eq!(run.code, 0, "{}", run.stderr);
    let r = &server.requests()[1];
    assert_eq!(
        r.authorization.as_deref(),
        Some("Bearer sk-test-CANARY-env")
    );
    assert!(r.body.contains("env-policy"));

    // Flag beats env; the URL comes from the file (no flag, no QUIS_API_URL).
    let run = sb.run_with(
        &["judge", "--remote", "c", "--policy", "flag-policy"],
        None,
        &[("QUIS_POLICY", "env-policy")],
    );
    assert_eq!(run.code, 0, "{}", run.stderr);
    let r = &server.requests()[2];
    assert!(r.body.contains("flag-policy"));
}

#[test]
fn the_stored_key_is_never_sent_to_another_url() {
    let sb = Sandbox::new();
    let home = MockServer::json(200, &verdict("allow", Some("x")));
    let elsewhere = MockServer::json(200, &verdict("allow", Some("x")));
    store_credentials(&sb, &home.url);

    // By flag, and by QUIS_API_URL: refused, and nothing is sent.
    let by_flag = sb.run(
        &["judge", "--remote", "a", "--api-url", &elsewhere.url],
        None,
    );
    let by_env = sb.run_with(
        &["judge", "--remote", "a"],
        None,
        &[("QUIS_API_URL", &elsewhere.url)],
    );
    for run in [by_flag, by_env] {
        assert_eq!(run.code, 11, "{}", run.stderr);
        assert!(run.stderr.contains("QUIS_API_KEY"), "{}", run.stderr);
        assert!(!run.stderr.contains("CANARY"));
    }
    assert!(elsewhere.requests().is_empty(), "the key must not travel");
    assert!(home.requests().is_empty(), "nothing was judged either");

    // An explicit QUIS_API_KEY goes wherever it is pointed.
    let run = sb.run_with(
        &["judge", "--remote", "a", "--api-url", &elsewhere.url],
        None,
        &[("QUIS_API_KEY", "sk-test-CANARY-env")],
    );
    assert_eq!(run.code, 0, "{}", run.stderr);
    assert_eq!(
        elsewhere.requests()[0].authorization.as_deref(),
        Some("Bearer sk-test-CANARY-env")
    );
}

#[test]
fn plain_http_to_another_machine_warns() {
    let sb = Sandbox::new();
    // A reserved test name that never resolves: the run fails on the network,
    // after the warning (nothing is sent).
    let run = sb.run_with(
        &["judge", "--remote", "a", "--api-url", "http://gate.invalid"],
        None,
        &[("QUIS_API_KEY", "sk-test-CANARY-env")],
    );
    assert_eq!(run.code, 12, "{}", run.stderr);
    assert!(run.stderr.contains("plain http://"), "{}", run.stderr);
    assert!(!run.stderr.contains("CANARY"));

    // Loopback stays quiet.
    let server = MockServer::json(200, &verdict("allow", Some("x")));
    let run = judge(&sb, &server, &["a"], None);
    assert!(!run.stderr.contains("plain http://"), "{}", run.stderr);
}

#[test]
fn a_redirect_is_reported_not_followed() {
    let server = MockServer::start(|_| Reply::Json(302, String::new()));
    let sb = Sandbox::new();
    let run = judge(&sb, &server, &["a"], None);
    assert_eq!(run.code, 11, "{}", run.stderr);
    assert!(
        run.stderr.contains("another address") && run.stderr.contains("--api-url"),
        "{}",
        run.stderr
    );
}

#[test]
fn stdin_ndjson_gives_one_verdict_per_line_and_the_worst_exit_code() {
    let server = MockServer::start(|rec| {
        let body: serde_json::Value = serde_json::from_str(&rec.body).unwrap();
        let prompt = body["prompt"].as_str().unwrap();
        let action = if prompt.contains("bad") {
            "reject"
        } else if prompt.contains("key") {
            "obfuscate"
        } else {
            "allow"
        };
        Reply::Json(200, verdict(action, Some(prompt)))
    });
    let sb = Sandbox::new();
    let input = "fine\n\n{\"prompt\":\"has a key\",\"policy_id\":\"p2\"}\n\"bad one\"\n";
    let run = judge(&sb, &server, &["-", "--json"], Some(input));
    assert_eq!(run.code, 1, "{}", run.stderr);
    let lines: Vec<serde_json::Value> = run
        .stdout
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let actions: Vec<_> = lines
        .iter()
        .map(|v| v["action"].as_str().unwrap())
        .collect();
    assert_eq!(actions, ["allow", "obfuscate", "reject"]);
    let reqs = server.requests();
    assert_eq!(reqs.len(), 3);
    assert!(reqs[1].body.contains("\"policy_id\":\"p2\""));
    assert!(reqs[2].body.contains("\"prompt\":\"bad one\""));
}

#[test]
fn stdin_run_stops_on_a_network_or_auth_failure_but_continues_past_a_bad_item() {
    let server = MockServer::start(|rec| {
        if rec.body.contains("toolong") {
            Reply::Json(413, "{\"error\":\"too big\"}".into())
        } else {
            Reply::Json(200, verdict("allow", Some("ok")))
        }
    });
    let sb = Sandbox::new();
    let run = judge(
        &sb,
        &server,
        &["-", "--json"],
        Some("one\ntoolong\nthree\n"),
    );
    assert_eq!(run.code, 11, "an error beats the allow verdicts");
    assert_eq!(run.stdout.lines().count(), 3);
    assert_eq!(server.requests().len(), 3);

    let auth = MockServer::json(401, "{\"error\":\"no\"}");
    let run = judge(&sb, &auth, &["-", "--json"], Some("one\ntwo\nthree\n"));
    assert_eq!(run.code, 13);
    assert_eq!(
        auth.requests().len(),
        1,
        "stops after the first auth failure"
    );
}

#[test]
fn the_map_is_never_in_json_or_human_output_unless_emit_map_asks() {
    let body = serde_json::json!({
        "action": "obfuscate", "risk_score": 0.6,
        "signals": [{"category":"sensitive","name":"sensitive.secret","span":[4,30],"score":0.6}],
        "output_prompt": "use SECRET_1 now",
        "obfuscation_map": {"SECRET_1": "sk-test-CANARY-map"},
        "policy_id": "aam.user", "policy_version": "1"
    })
    .to_string();
    let server = MockServer::json(200, &body);
    let sb = Sandbox::new();
    let run = judge(
        &sb,
        &server,
        &["use sk-test-CANARY-map now", "--json"],
        None,
    );
    assert_eq!(run.code, 3);
    let v: serde_json::Value = serde_json::from_str(run.stdout.trim()).unwrap();
    assert!(v.get("obfuscation_map").is_none(), "{}", run.stdout);
    assert_eq!(v["output_prompt"], "use SECRET_1 now");
    assert!(!run.stdout.contains("CANARY") && !run.stderr.contains("CANARY"));

    let run = judge(&sb, &server, &["use sk-test-CANARY-map now"], None);
    assert_eq!(run.code, 3);
    assert!(run.stdout.contains("SECRET x1"), "{}", run.stdout);
    assert!(run.stdout.contains("--emit-map"), "{}", run.stdout);
    assert!(!run.stdout.contains("CANARY") && !run.stderr.contains("CANARY"));
}

#[test]
fn foundation_gate_without_a_map_still_judges_cleanly() {
    // Until the gate has obfuscation maps, an `obfuscate` verdict has no map.
    let server = MockServer::json(200, &verdict("obfuscate", Some("use  now")));
    let sb = Sandbox::new();
    let run = judge(&sb, &server, &["x", "--json"], None);
    assert_eq!(run.code, 3);
    assert!(!run.stdout.contains("obfuscation_map"));
}
