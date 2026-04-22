use std::{
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

const CA1: &[u8] = include_bytes!("fixtures/ca1.pem");
const CA2: &[u8] = include_bytes!("fixtures/ca2.pem");
const CA1_PIN: &str = "sha256:aef7ca73321a07c0a06e049dd846527d4ea093991246d0368679daff14e1f8fb";
const CA2_PIN: &str = "sha256:ed1d07ffc1ba494c5b28b36888801d9e1687089d13b584c441cd32f22e742b80";
const ROOTS_ENV: &str = "LINKERD2_PROXY_IDENTITY_TRUST_ANCHORS";
const PINS_ENV: &str = "LINKERD2_PROXY_IDENTITY_TRUST_ANCHOR_SHA256_PINS";

fn cli() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_linkerd-trust-anchors"));
    command.env_remove(ROOTS_ENV).env_remove(PINS_ENV);
    command
}

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

fn pipe(args: &[&str], input: &[u8]) -> Output {
    let mut child = cli()
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn inspect_pin_round_trip() {
    let input = fixture("ca1.pem");
    let output = cli().arg("inspect").arg(&input).output().unwrap();
    assert!(output.status.success());
    assert!(output.stderr.is_empty());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert_eq!(stdout.trim(), CA1_PIN);

    let output = cli()
        .args(["--pins", &stdout, "--json"])
        .arg(&input)
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(output.stderr.is_empty());
    let report = serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap();
    assert_eq!(
        report,
        serde_json::json!({"loaded": [CA1_PIN], "allowed": [CA1_PIN]})
    );
}

#[test]
fn stdin_pins() {
    let pem = [CA2, CA1, CA2].join(&b'\n');
    let output = pipe(&["-"], &pem);
    assert!(output.status.success());
    assert_eq!(output.stdout, format!("{CA1_PIN},{CA2_PIN}\n").into_bytes());
}

#[test]
fn json_without_allowlist() {
    let output = pipe(&["--json", "-"], CA2);
    assert!(output.status.success());
    let report = serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap();
    assert_eq!(
        report,
        serde_json::json!({"loaded": [CA2_PIN], "allowed": null})
    );
}

#[test]
fn inspect_rejects_partial_match() {
    let pem = [CA1, CA2].join(&b'\n');
    let output = pipe(&["--pins", CA1_PIN, "-"], &pem);
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8(output.stderr).unwrap().contains(&format!(
        "certificate 2 has an unapproved fingerprint {CA2_PIN}"
    )));
}

#[test]
fn empty_and_malformed_pem_fail_without_output() {
    for (pem, message) in [
        (b"".as_slice(), "no trust anchor certificates"),
        (b"-----BEGIN CERTIFICATE-----\n", "invalid trust anchor PEM"),
    ] {
        let output = pipe(&["--json", "-"], pem);
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        assert!(String::from_utf8(output.stderr).unwrap().contains(message));
    }
}

#[test]
fn file_errors_include_the_bundle_path() {
    let path = fixture("does-not-exist.pem");
    let output = cli().arg(&path).output().unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8(output.stderr)
        .unwrap()
        .contains(&format!("could not read {}", path.display())));
}

#[test]
fn argument_errors() {
    for (args, message) in [
        (vec![], "a PEM bundle is required"),
        (vec!["--pins"], "--pins requires an allowlist"),
        (vec!["--pins", "", "-"], "at least one trust anchor pin"),
        (
            vec!["--pins", "sha256:abc", "-"],
            "invalid trust anchor pin",
        ),
        (
            vec!["--pins", CA1_PIN, "--pins", CA2_PIN, "-"],
            "--pins may only be supplied once",
        ),
        (vec!["--unknown"], "unknown option --unknown"),
        (vec!["-", "-"], "expected one PEM bundle"),
        (vec!["inspect", "--env", "-"], "--env cannot be combined"),
        (
            vec!["inspect", "--env", "--pins", CA1_PIN],
            "--env cannot be combined",
        ),
        (vec!["run", "linkerd2-proxy"], "run requires --"),
        (vec!["run", "--"], "missing proxy executable"),
        (vec!["run", "--", ""], "proxy executable must be nonempty"),
    ] {
        let output = cli().args(args).output().unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(stderr.contains(message), "{}", stderr);
        assert!(stderr.contains("Usage:"));
    }
}

#[test]
fn inspect_env() {
    let roots = std::str::from_utf8(CA1).unwrap();
    let output = cli()
        .args(["inspect", "--env", "--json"])
        .env(ROOTS_ENV, roots)
        .env(PINS_ENV, format!("{CA2_PIN},{CA1_PIN}"))
        .output()
        .unwrap();
    assert!(output.status.success());
    let report = serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap();
    assert_eq!(
        report,
        serde_json::json!({"loaded": [CA1_PIN], "allowed": [CA1_PIN, CA2_PIN]})
    );

    let output = cli()
        .args(["inspect", "--env"])
        .env(ROOTS_ENV, roots)
        .env(PINS_ENV, CA2_PIN)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8(output.stderr)
        .unwrap()
        .contains("unapproved fingerprint"));
}

#[cfg(unix)]
mod launch {
    use super::*;
    use std::{ffi::OsString, os::unix::ffi::OsStringExt};

    fn proxy_command() -> Command {
        let mut command = cli();
        command.args(["run", "--", "/bin/sh", "-c", "printf 'proxy started\\n'"]);
        command
    }

    fn assert_denied(output: Output, error: &str) {
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty(), "the proxy ran unexpectedly");
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(stderr.contains(error), "{stderr}");
    }

    #[test]
    fn invalid_pin_env() {
        let roots = std::str::from_utf8(CA1).unwrap();
        for (pins, error) in [
            (None, format!("{PINS_ENV} must be set")),
            (Some(""), "at least one trust anchor pin".into()),
            (Some("sha256:abc"), "invalid trust anchor pin".into()),
            (Some(CA2_PIN), "unapproved fingerprint".into()),
        ] {
            let mut command = proxy_command();
            command.env(ROOTS_ENV, roots);
            if let Some(pins) = pins {
                command.env(PINS_ENV, pins);
            }
            assert_denied(command.output().unwrap(), &error);
        }
    }

    #[test]
    fn invalid_bundle_env() {
        let output = proxy_command().env(PINS_ENV, CA1_PIN).output().unwrap();
        assert_denied(output, &format!("{ROOTS_ENV} must be set"));

        for (pem, error) in [
            (Vec::new(), "no trust anchor certificates"),
            (
                b"-----BEGIN CERTIFICATE-----\n".to_vec(),
                "invalid trust anchor PEM",
            ),
            (
                [CA1, CA2].join(&b'\n'),
                "certificate 2 has an unapproved fingerprint",
            ),
        ] {
            let output = proxy_command()
                .env(PINS_ENV, CA1_PIN)
                .env(ROOTS_ENV, OsString::from_vec(pem))
                .output()
                .unwrap();
            assert_denied(output, error);
        }
    }

    #[test]
    fn non_utf8_bundle() {
        let output = proxy_command()
            .env(PINS_ENV, CA1_PIN)
            .env(ROOTS_ENV, OsString::from_vec(vec![0xff]))
            .output()
            .unwrap();
        assert_denied(output, &format!("{ROOTS_ENV} must contain valid UTF-8"));
    }

    #[test]
    fn proxy_receives_checked_bundle() {
        let script = r#"printf '%s\n%s' "$1" "$LINKERD2_PROXY_IDENTITY_TRUST_ANCHORS"; exit 37"#;
        let argument = "proxy label; blue";
        let roots = format!("local trust roots\r\n{}", std::str::from_utf8(CA1).unwrap());
        let output = cli()
            .args(["run", "--", "/bin/sh", "-c", script, "sh", argument])
            .env(PINS_ENV, CA1_PIN)
            .env(ROOTS_ENV, &roots)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(37));
        assert!(output.stderr.is_empty());
        assert_eq!(output.stdout, format!("{argument}\n{roots}").into_bytes());
    }

    #[test]
    fn missing_proxy_executable() {
        let output = cli()
            .args(["run", "--"])
            .arg(fixture("missing-proxy"))
            .env(PINS_ENV, CA1_PIN)
            .env(ROOTS_ENV, std::str::from_utf8(CA1).unwrap())
            .output()
            .unwrap();
        assert_denied(output, "could not execute");
    }
}
