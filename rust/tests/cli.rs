use std::{
    io::Write,
    process::{Command, Output, Stdio},
};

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
fn cli_rejects_invalid_input() {
    let output = run_with_input("missing-separator\n");
    assert!(!output.status.success());
    let error = String::from_utf8(output.stderr).expect("utf8 stderr");
    assert!(error.contains("must use name|severity"));
}
