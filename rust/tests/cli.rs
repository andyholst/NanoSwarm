//! CLI integration tests for the nanoswarm binary.

use std::{
    fs,
    io::Write,
    process::{Command, Output, Stdio},
};

/// Runs the nanoswarm binary with the supplied input.
fn run_with_input(input: &str) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_nanoswarm"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn nanoswarm");
    child
        .stdin
        .take()
        .expect("open stdin")
        .write_all(input.as_bytes())
        .expect("write stdin");
    child.wait_with_output().expect("wait for nanoswarm")
}

#[test]
fn stardate_command_prints_a_numeric_value() {
    let output = Command::new(env!("CARGO_BIN_EXE_nanoswarm"))
        .arg("stardate")
        .output()
        .expect("run stardate");
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).expect("utf8 stdout");
    let value = text.trim().parse::<f64>().expect("numeric stardate");
    assert!(value.is_finite());
}

#[test]
fn cli_sorts_vulnerabilities() {
    let output = run_with_input("z|low\na|critical\nb|high\na|high\n");
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).expect("utf8 stdout");
    assert_eq!(text, "critical|a\nhigh|a\nhigh|b\nlow|z\n");
}

#[test]
fn cli_accepts_uppercase_severity() {
    let output = run_with_input("package|HIGH\n");
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).expect("utf8 stdout");
    assert_eq!(text, "high|package\n");
}

#[test]
fn cli_rejects_invalid_input() {
    let output = run_with_input("missing-separator\n");
    assert!(!output.status.success());
    let error = String::from_utf8(output.stderr).expect("utf8 stderr");
    assert!(error.contains("must use name|severity"));
}

#[test]
fn cli_parses_and_sorts_made_up_image_report() {
    let path = std::env::temp_dir().join(format!("nanoswarm-trivy-{}.json", std::process::id()));
    fs::write(
        &path,
        r#"[{"Target":"older/arch:latest","Vulnerabilities":[{"VulnerabilityID":"CVE-2026-0002","Severity":"LOW","PkgName":"zlib"},{"VulnerabilityID":"CVE-2026-0001","Severity":"CRITICAL","PkgName":"openssl","FixedVersion":"3.0.1"}]}]"#,
    )
    .expect("write made-up Trivy report");
    let output = Command::new(env!("CARGO_BIN_EXE_nanoswarm"))
        .args(["parse-image-report"])
        .arg(&path)
        .output()
        .expect("run parse-image-report");
    let _ = fs::remove_file(&path);
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).expect("utf8 stdout");
    assert_eq!(
        text,
        "older/arch:latest|openssl|CVE-2026-0001|critical|3.0.1\nolder/arch:latest|zlib|CVE-2026-0002|low|\n"
    );
}

/// Real CLI integration: invalid lookup input fails before any network access.
#[test]
fn cli_lookup_rejects_invalid_input_before_network() {
    let output = Command::new(env!("CARGO_BIN_EXE_nanoswarm"))
        .args(["lookup", "bad name", "1.0"])
        .output()
        .expect("run lookup with invalid input");
    assert!(!output.status.success());
    let error = String::from_utf8(output.stderr).expect("utf8 stderr");
    assert!(
        error.contains("invalid package or version"),
        "stderr: {error}"
    );
}

#[test]
fn cli_lookup_rejects_invalid_cve_before_network() {
    let output = Command::new(env!("CARGO_BIN_EXE_nanoswarm"))
        .args(["lookup", "openssl", "3.0.0", "not a cve!"])
        .output()
        .expect("run lookup with invalid CVE");
    assert!(!output.status.success());
    let error = String::from_utf8(output.stderr).expect("utf8 stderr");
    assert!(error.contains("invalid CVE identifier"), "stderr: {error}");
}
