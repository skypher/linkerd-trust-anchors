use std::{
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

const CA1: &[u8] = include_bytes!("fixtures/ca1.pem");
const CA2: &[u8] = include_bytes!("fixtures/ca2.pem");
const CA1_PIN: &str = "sha256:aef7ca73321a07c0a06e049dd846527d4ea093991246d0368679daff14e1f8fb";
const CA2_PIN: &str = "sha256:ed1d07ffc1ba494c5b28b36888801d9e1687089d13b584c441cd32f22e742b80";
fn cli() -> Command {
    Command::new(env!("CARGO_BIN_EXE_linkerd-trust-anchors"))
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
    ] {
        let output = cli().args(args).output().unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(stderr.contains(message), "{}", stderr);
        assert!(stderr.contains("Usage:"));
    }
}
