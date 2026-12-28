mod client;

use client::Sandbox;

#[cfg(unix)]
#[test]
fn login_from_stdin_stores_the_key_0600_and_never_prints_it() {
    use std::os::unix::fs::PermissionsExt;
    let sb = Sandbox::new();
    let run = sb.run(
        &["login", "--api-url", "http://gate.test:8790"],
        Some("sk-test-CANARY-login\n"),
    );
    assert_eq!(run.code, 0, "{}", run.stderr);
    assert!(!run.stdout.contains("CANARY") && !run.stderr.contains("CANARY"));

    let path = sb.credentials_file();
    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    let text = client::read(&path);
    assert!(text.contains("sk-test-CANARY-login"));
    assert!(text.contains("http://gate.test:8790"));
    // Nothing leaked to the real home: the sandbox is the only place written.
    assert!(sb.dir.path().join("xdg").exists());
}

#[test]
fn login_without_a_key_is_a_usage_error() {
    let sb = Sandbox::new();
    let run = sb.run(&["login"], Some("\n"));
    assert_eq!(run.code, 11);
    assert!(!sb.credentials_file().exists());
}

#[test]
fn login_rejects_a_non_http_api_url() {
    let sb = Sandbox::new();
    let run = sb.run(
        &["login", "--api-url", "ftp://nope"],
        Some("sk-test-CANARY-x\n"),
    );
    assert_eq!(run.code, 11);
    assert!(!sb.credentials_file().exists());
}

#[test]
fn login_falls_back_to_home_dot_config() {
    let sb = Sandbox::new();
    let home = sb.dir.path().join("home");
    let mut cmd = sb.command();
    cmd.env_remove("XDG_CONFIG_HOME")
        .env("HOME", &home)
        .args(["login"]);
    let run = client::finish(cmd, Some("sk-test-CANARY-home\n"));
    assert_eq!(run.code, 0, "{}", run.stderr);
    assert!(home.join(".config/quis/credentials").exists());
}

#[test]
fn usage_errors_exit_11_not_clap_default_2() {
    let sb = Sandbox::new();
    assert_eq!(sb.run(&["--bogus"], None).code, 11);
    assert_eq!(sb.run(&["--help"], None).code, 0);
}
