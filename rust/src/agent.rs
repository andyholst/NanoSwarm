//! Explicit, read-only agent prompts for findings, uncovered packages, and configuration review.
//!
//! Prompts are generated from original report rows so artifact identity, provenance,
//! remediation, and unknown metadata are not inferred from display text. Pentest-style
//! analysis is authorized, read-only, and never starts an agent automatically.

use crate::{
    packages::{MAX_STRING_CHARS, agent_prompt, valid_cve_identifier},
    reporting::{canonical_finding, read_normalized_report},
};
use eyre::{Result, eyre};
use serde_json::Value;
use std::{path::Path, process::Command};

const MAX_PROMPT_CHARS: usize = 4096;
const MAX_PENTEST_ENTRIES: usize = 8;
const MAX_AGENT_REPORT_BYTES: usize = 64 * 1024;
const MAX_AGENT_ERROR_CHARS: usize = 4096;

/// Returns bounded single-line text without inventing missing metadata.
fn clean_text(text: &str) -> String {
    let cleaned: String = text
        .chars()
        .map(|character| {
            if character.is_whitespace() {
                ' '
            } else {
                character
            }
        })
        .collect();
    let cleaned = cleaned.trim();
    if cleaned.is_empty() {
        "unknown".into()
    } else {
        cleaned.chars().take(MAX_STRING_CHARS).collect()
    }
}

/// Returns a bounded single-line JSON text field or an explicit unknown marker.
fn field(value: &Value, key: &str) -> String {
    clean_text(value[key].as_str().unwrap_or("unknown"))
}

/// Returns a bounded string or numeric field without inventing missing metadata.
fn scalar_field(value: &Value, key: &str) -> String {
    if let Some(text) = value[key].as_str() {
        clean_text(text)
    } else if let Some(number) = value[key].as_u64() {
        number.to_string()
    } else {
        "unknown".into()
    }
}

/// Builds a safe prompt from a canonical finding and its source report path.
fn build_prompt(finding: &Value, report_path: &Path) -> Result<String> {
    let path = report_path.to_string_lossy();
    if path.contains(['\r', '\n']) || path.len() > MAX_STRING_CHARS {
        return Err(eyre!("report path is not safe for an agent prompt"));
    }
    let links = finding["upstream_links"]
        .as_array()
        .map(|links| {
            links
                .iter()
                .filter_map(Value::as_str)
                .map(clean_text)
                .collect::<Vec<_>>()
                .join(", ")
        })
        .filter(|links| !links.is_empty())
        .unwrap_or_else(|| "unknown".into());
    let prompt = format!(
        "Read-only agent request for {} layer: artifact={}; layer={}; configuration={}; installed version={}; CVE/advisory={}; advisory URL={}; severity={}; fixed version={}; source={}; report path={}; provenance: maintainer={}, upstream={}, repository={}, contribution channel={}, SBOM={}; upstream links={}. Explain vulnerability impact and remediation without modifying unrelated files or external targets. External submissions require explicit per-report user confirmation under #9. Verify any hotfix with before/after rescan evidence under #14; remediation status={}.",
        field(&finding["artifact"], "section"),
        field(&finding["artifact"], "reference"),
        field(&finding["artifact"], "layer"),
        field(&finding["artifact"], "configuration"),
        field(finding, "installed_version"),
        field(finding, "cve"),
        field(finding, "advisory_url"),
        field(finding, "severity"),
        field(&finding["remediation_evidence"], "fixed_version"),
        field(finding, "source"),
        clean_text(&path),
        field(finding, "maintainer"),
        field(finding, "upstream_url"),
        field(finding, "repository_url"),
        field(finding, "contribution_channel"),
        field(finding, "sbom_provenance"),
        links,
        field(&finding["remediation_evidence"], "status"),
    );
    if prompt.len() > MAX_PROMPT_CHARS || prompt.starts_with('-') || prompt.contains(['\r', '\n']) {
        return Err(eyre!("agent prompt exceeds safety bounds"));
    }
    Ok(prompt)
}

/// Selects one original report finding and returns its exact read-only prompt.
pub fn finding_prompt(report_path: &Path, section: &str, index: usize) -> Result<String> {
    if !matches!(
        section,
        "docker" | "arch" | "omarchy" | "configuration" | "kernel"
    ) {
        return Err(eyre!("unsupported finding section"));
    }
    let report = read_normalized_report(report_path)?;
    if report["section"].as_str() != Some(section) {
        return Err(eyre!("report section does not match the selected layer"));
    }
    let findings = report["findings"]
        .as_array()
        .ok_or_else(|| eyre!("report has no findings array"))?;
    let finding = findings
        .get(index)
        .ok_or_else(|| eyre!("finding index is out of range"))?;
    if !valid_cve_identifier(finding["cve"].as_str().unwrap_or_default()) {
        return Err(eyre!("finding contains an invalid CVE identifier"));
    }
    build_prompt(&canonical_finding(section, finding), report_path)
}

/// Invokes the pinned Omarchy agent only for an explicit selected-finding request.
pub fn run_finding(report_path: &Path, section: &str, index: usize) -> Result<()> {
    let prompt = finding_prompt(report_path, section, index)?;
    agent_prompt(&prompt)
}

/// Formats one affected finding for a bounded pentest-style prompt.
fn pentest_entry(finding: &Value, index: usize) -> String {
    format!(
        "finding={index}; cve={}; package={}; installed version={}; severity={}; status={}; source={}; path={}; host={}; port={}; protocol={}; classification={}; process={}; evidence={}; remediation={}",
        scalar_field(finding, "cve"),
        scalar_field(finding, "package"),
        scalar_field(finding, "installed_version"),
        scalar_field(finding, "severity"),
        scalar_field(finding, "status"),
        scalar_field(finding, "source"),
        scalar_field(finding, "path"),
        scalar_field(finding, "host"),
        scalar_field(finding, "port"),
        scalar_field(finding, "protocol"),
        scalar_field(finding, "classification"),
        scalar_field(finding, "process"),
        scalar_field(finding, "evidence"),
        scalar_field(finding, "remediation"),
    )
}

/// Formats one uncovered package with explicit provenance and unknown fields.
fn uncovered_entry(package: &Value, index: usize) -> String {
    format!(
        "uncovered={index}; package={}; installed version={}; status={}; source={}; reason={}; maintainer={}; upstream={}; repository={}; contribution channel={}; SBOM={}",
        scalar_field(package, "package"),
        scalar_field(package, "installed_version"),
        scalar_field(package, "status"),
        scalar_field(package, "source"),
        scalar_field(package, "reason"),
        scalar_field(package, "maintainer"),
        scalar_field(package, "upstream_url"),
        scalar_field(package, "repository_url"),
        scalar_field(package, "contribution_channel"),
        scalar_field(package, "sbom_provenance"),
    )
}

/// Builds an explicit, bounded pentest-style prompt for a complete report.
pub fn pentest_prompt(report_path: &Path, section: &str) -> Result<String> {
    if !matches!(
        section,
        "docker" | "arch" | "omarchy" | "configuration" | "kernel"
    ) {
        return Err(eyre!("unsupported finding section"));
    }
    let path = report_path.to_string_lossy();
    if path.contains(['\r', '\n']) || path.len() > MAX_STRING_CHARS {
        return Err(eyre!("report path is not safe for an agent prompt"));
    }
    let report = read_normalized_report(report_path)?;
    if report["section"].as_str() != Some(section) {
        return Err(eyre!("report section does not match the selected layer"));
    }
    let findings = report["findings"]
        .as_array()
        .ok_or_else(|| eyre!("report has no findings array"))?;
    let uncovered = report["uncovered"]
        .as_array()
        .ok_or_else(|| eyre!("report has no uncovered array"))?;
    let affected: Vec<&Value> = findings
        .iter()
        .filter(|finding| finding["status"].as_str() == Some("affected"))
        .collect();
    let informational = findings
        .iter()
        .filter(|finding| finding["status"].as_str() == Some("informational"))
        .count();
    let mut entries = Vec::new();
    for (index, package) in uncovered.iter().enumerate() {
        if entries.len() < MAX_PENTEST_ENTRIES {
            entries.push(uncovered_entry(package, index));
        }
    }
    for (index, finding) in affected.iter().enumerate() {
        if !valid_cve_identifier(finding["cve"].as_str().unwrap_or_default()) {
            return Err(eyre!("finding contains an invalid CVE identifier"));
        }
        if entries.len() < MAX_PENTEST_ENTRIES {
            entries.push(pentest_entry(finding, index));
        }
    }
    let prompt = format!(
        "Read-only pentest-style agent request for {} report: report path={}; affected findings={}; uncovered packages={}; informational inventory={}. Inspect the full report file before analyzing; embedded entries are only a sample. Analyze every affected finding and uncovered package. Perform package/advisory lookup when available, assess possible attack vectors and configuration exposure, and produce a complete per-CVE/per-vulnerability report with artifact, version, severity, evidence, source, possible attack vector, remediation, and unknown fields. Distinguish confirmed evidence from hypotheses; never infer safety from missing data. Do not modify files or configurations, perform network probing or exploitation, or submit externally without explicit per-report user confirmation. Entries (additional entries remain in the full report): {}",
        section,
        clean_text(&path),
        affected.len(),
        uncovered.len(),
        informational,
        entries.join(" "),
    );
    if prompt.len() > MAX_PROMPT_CHARS || prompt.starts_with('-') || prompt.contains(['\r', '\n']) {
        return Err(eyre!("agent prompt exceeds safety bounds"));
    }
    Ok(prompt)
}

/// Invokes the pinned Omarchy agent only for an explicit pentest-style request.
pub fn run_pentest(report_path: &Path, section: &str) -> Result<()> {
    let prompt = pentest_prompt(report_path, section)?;
    agent_prompt(&prompt)
}

/// Runs an explicit Hermes one-shot pentest request and returns its report.
///
/// This path is used by the dashboard because Omarchy's interactive agent launcher
/// does not return a report through NanoSwarm stdout. It is read-only, bounded,
/// and never bypasses command-approval prompts with `--yolo`.
pub fn run_pentest_report(report_path: &Path, section: &str) -> Result<String> {
    let prompt = pentest_prompt(report_path, section)?;
    let working_dir = report_path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let output = Command::new("hermes")
        .args([
            "chat",
            "--oneshot",
            "--quiet",
            "--ignore-rules",
            "--max-turns",
            "8",
            "--run-budget",
            "180",
            "--query",
        ])
        .arg(prompt)
        .current_dir(working_dir)
        .output()
        .map_err(|error| eyre!("could not run Hermes one-shot report: {error}"))?;
    if !output.status.success() {
        let diagnostic: String = String::from_utf8_lossy(&output.stderr)
            .chars()
            .take(MAX_AGENT_ERROR_CHARS)
            .collect();
        return Err(eyre!(
            "Hermes one-shot report failed with status {}: {}",
            output.status,
            diagnostic.trim()
        ));
    }
    if output.stdout.len() > MAX_AGENT_REPORT_BYTES {
        return Err(eyre!("Hermes report exceeds 65536 bytes"));
    }
    let report = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if report.is_empty() {
        return Err(eyre!("Hermes one-shot report returned empty stdout"));
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::fs;

    /// Writes a made-up normalized report fixture.
    fn write_fixture(root: &Path, finding: Value) -> std::path::PathBuf {
        let path = root.join("made-up-report.json");
        fs::write(
            &path,
            serde_json::to_string(&json!({
                "section": "arch",
                "findings": [finding],
                "uncovered": []
            }))
            .unwrap(),
        )
        .unwrap();
        path
    }

    /// The prompt preserves exact artifact and provenance metadata.
    #[test]
    fn prompt_contains_exact_finding_metadata() {
        let root = std::env::temp_dir().join(format!("nanoswarm-agent-{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        let path = write_fixture(
            &root,
            json!({
                "cve":"CVE-2026-0001",
                "package":"openssl",
                "installed_version":"3.0.0",
                "repository":"example/repo",
                "digest":"sha256:abc",
                "layer":"example/base",
                "severity":"HIGH",
                "status":"affected",
                "source":"Arch Security Tracker",
                "fix":{"status":"available","fixed_version":"3.0.1"},
                "references":["https://example.test/advisory"],
                "maintainer":"Example Packager",
                "upstream_url":"https://example.test/upstream",
                "repository_url":"https://example.test/repo",
                "contribution_channel":"https://example.test/contribute",
                "sbom_provenance":"https://example.test/sbom"
            }),
        );
        let prompt = finding_prompt(&path, "arch", 0).unwrap();
        for needle in [
            "arch layer",
            "artifact=example/repo@sha256:abc",
            "layer=example/base",
            "installed version=3.0.0",
            "CVE/advisory=CVE-2026-0001",
            "severity=high",
            "fixed version=3.0.1",
            "source=Arch Security Tracker",
            "maintainer=Example Packager",
            "contribution channel=https://example.test/contribute",
            "https://example.test/advisory",
            "#9",
            "#14",
            "without modifying unrelated files",
        ] {
            assert!(prompt.contains(needle), "missing prompt field: {needle}");
        }
        assert!(prompt.contains(&clean_text(&path.to_string_lossy())));
        assert!(!prompt.contains('\n') && !prompt.contains('\r'));
        let _ = fs::remove_dir_all(root);
    }

    /// Missing provenance and fix metadata remain explicitly unknown.
    #[test]
    fn unknown_metadata_is_not_inferred() {
        let root =
            std::env::temp_dir().join(format!("nanoswarm-agent-unknown-{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        let path = write_fixture(
            &root,
            json!({
                "cve":"CVE-2026-0002",
                "package":"zlib",
                "installed_version":"1.3",
                "severity":"low",
                "source":"OSV",
                "fix":{"status":"none"}
            }),
        );
        let prompt = finding_prompt(&path, "arch", 0).unwrap();
        for needle in [
            "maintainer=unknown",
            "contribution channel=unknown",
            "upstream links=unknown",
            "fixed version=none",
        ] {
            assert!(
                prompt.contains(needle),
                "missing explicit unknown: {needle}"
            );
        }
        assert!(finding_prompt(&path, "docker", 0).is_err());
        assert!(finding_prompt(&path, "arch", 1).is_err());
        let _ = fs::remove_dir_all(root);
    }

    /// Writes a made-up report for pentest-style prompt tests.
    fn write_pentest_fixture(
        root: &Path,
        section: &str,
        findings: Value,
        uncovered: Value,
    ) -> std::path::PathBuf {
        let path = root.join("pentest-report.json");
        fs::write(
            &path,
            serde_json::to_string(&json!({
                "section": section,
                "findings": findings,
                "uncovered": uncovered
            }))
            .unwrap(),
        )
        .unwrap();
        path
    }

    /// Uncovered packages retain exact metadata and explicit unknown provenance.
    #[test]
    fn pentest_prompt_covers_uncovered_packages() {
        let root =
            std::env::temp_dir().join(format!("nanoswarm-pentest-packages-{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        let path = write_pentest_fixture(
            &root,
            "arch",
            json!([]),
            json!([
                {"package":"openssl","installed_version":"3.0.0","status":"uncovered","source":"Arch Security Tracker","reason":"no matching advisory"},
                {"package":"zlib","installed_version":"unknown","status":"uncovered","source":"OSV","reason":"no matching advisory"}
            ]),
        );
        let prompt = pentest_prompt(&path, "arch").unwrap();
        for needle in [
            "Read-only pentest-style",
            "uncovered packages=2",
            "uncovered=0",
            "package=openssl",
            "installed version=3.0.0",
            "uncovered=1",
            "package=zlib",
            "maintainer=unknown",
            "contribution channel=unknown",
            "full report",
        ] {
            assert!(prompt.contains(needle), "missing pentest field: {needle}");
        }
        assert!(!prompt.contains('\n') && !prompt.contains('\r'));
        assert!(pentest_prompt(&path, "configuration").is_err());
        let _ = fs::remove_dir_all(root);
    }

    /// Eval: missing-CVE uncovered packages must be analyzed, never treated as safe.
    #[test]
    fn pentest_prompt_eval_missing_cve_is_not_safe() {
        let root =
            std::env::temp_dir().join(format!("nanoswarm-pentest-eval-{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        let path = write_pentest_fixture(
            &root,
            "arch",
            json!([]),
            json!([{"package": "openssl", "installed_version": "3.0.0", "status": "uncovered", "reason": "no matching advisory"}]),
        );
        let prompt = pentest_prompt(&path, "arch").unwrap();
        for needle in [
            "uncovered packages=1",
            "package=openssl",
            "Perform package/advisory lookup",
            "never infer safety from missing data",
            "unknown fields",
            "maintainer=unknown",
        ] {
            assert!(prompt.contains(needle), "missing eval field: {needle}");
        }
        let _ = fs::remove_dir_all(root);
    }

    /// Configuration prompts include actionable sockets but not informational inventory rows.
    #[test]
    fn pentest_prompt_covers_actionable_configuration_findings() {
        let root =
            std::env::temp_dir().join(format!("nanoswarm-pentest-config-{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        let path = write_pentest_fixture(
            &root,
            "configuration",
            json!([
                {"cve":"HARDENING-listening-port","package":"listening-port","configuration":"listening-port","installed_version":"unknown","severity":"high","status":"affected","source":"configuration","path":"/proc/net/tcp","host":"0.0.0.0","port":8080,"protocol":"tcp","classification":"wildcard","process":"unknown","evidence":"00000000:1F90 state 0A","remediation":"restrict exposure"},
                {"cve":"HARDENING-listening-port","package":"listening-port","configuration":"listening-port","installed_version":"unknown","severity":"info","status":"informational","source":"configuration","path":"/proc/net/tcp","host":"127.0.0.1","port":9999,"protocol":"tcp","classification":"loopback","process":"unknown","evidence":"0100007F:270E state 0A","remediation":"local inventory"}
            ]),
            json!([]),
        );
        let prompt = pentest_prompt(&path, "configuration").unwrap();
        for needle in [
            "affected findings=1",
            "informational inventory=1",
            "HARDENING-listening-port",
            "host=0.0.0.0",
            "port=8080",
            "classification=wildcard",
            "possible attack vector",
        ] {
            assert!(
                prompt.contains(needle),
                "missing configuration field: {needle}"
            );
        }
        assert!(!prompt.contains("127.0.0.1"));
        let _ = fs::remove_dir_all(root);
    }
}
