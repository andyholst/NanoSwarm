//! Explicit, read-only agent prompts for one selected normalized finding.
//!
//! The prompt is generated from the original report row so artifact identity,
//! provenance, remediation, and unknown metadata are not inferred from display text.

use crate::{
    packages::{MAX_STRING_CHARS, agent_prompt, valid_cve_identifier},
    reporting::{canonical_finding, read_normalized_report},
};
use eyre::{Result, eyre};
use serde_json::Value;
use std::path::Path;

const MAX_PROMPT_CHARS: usize = 4096;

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
}
