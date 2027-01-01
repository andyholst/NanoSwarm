//! Aggregates NanoSwarm vulnerability reports into one actionable, grouped report.
//!
//! The aggregator preserves normalized Docker, package, and configuration findings, fills missing
//! provenance fields explicitly, records proposed maintainer submissions without
//! ever submitting them automatically, and writes the result below the configured
//! NanoSwarm application storage folder.

use eyre::{Result, eyre};
use serde_json::{Value, json};
use std::{
    fs,
    path::{Path, PathBuf},
};

use crate::{
    Severity,
    packages::{
        MAX_JSON_BYTES, MAX_JSON_ITEMS, MAX_STRING_CHARS, valid_cve_identifier,
        validate_json_bounded,
    },
};

const ACTIONABLE_SCHEMA: &str = "nanoswarm.cve-report.actionable.v1";
const REPORT_MAX_INPUTS: usize = 8;
const MAX_ACTIONABLE_BYTES: usize = 8 * 1024 * 1024;
const MAX_UPSTREAM_LINKS: usize = 16;
const ALLOWED_SECTIONS: [&str; 5] = ["docker", "arch", "omarchy", "configuration", "kernel"];
const GROUP_SEVERITIES: [&str; 5] = ["critical", "high", "medium", "low", "unknown"];

/// Reads a bounded normalized report and rejects malformed or oversized JSON.
pub(crate) fn read_normalized_report(path: &Path) -> Result<Value> {
    let metadata =
        fs::metadata(path).map_err(|error| eyre!("stat report {}: {error}", path.display()))?;
    if metadata.len() > MAX_JSON_BYTES as u64 {
        return Err(eyre!(
            "report {} exceeds {MAX_JSON_BYTES} bytes",
            path.display()
        ));
    }
    let text = fs::read_to_string(path)
        .map_err(|error| eyre!("read report {}: {error}", path.display()))?;
    let value: Value = serde_json::from_str(&text)
        .map_err(|error| eyre!("parse report {}: {error}", path.display()))?;
    validate_json_bounded(&value)?;
    Ok(value)
}

/// Returns bounded display text, substituting an explicit unknown marker.
fn optional_text(value: &Value, key: &str) -> String {
    match value[key].as_str() {
        Some(text) if !text.trim().is_empty() && text.chars().count() <= MAX_STRING_CHARS => {
            text.to_string()
        }
        _ => "unknown".into(),
    }
}

/// Normalizes severity while keeping unrecognized values explicit.
fn normalized_severity(value: &Value) -> &'static str {
    Severity::parse(value["severity"].as_str().unwrap_or_default())
        .map(|severity| severity.label())
        .unwrap_or("unknown")
}

/// Accepts ordinary HTTPS URLs suitable for textual advisory links.
fn valid_advisory_url(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    !rest.is_empty()
        && rest.chars().count() <= MAX_STRING_CHARS
        && rest.contains('.')
        && !rest
            .chars()
            .any(|character| character.is_whitespace() || character.is_control())
}

/// Selects the first trustworthy advisory URL across common report shapes.
fn advisory_url(finding: &Value) -> Option<String> {
    let mut candidates: Vec<&str> = Vec::new();
    if let Some(values) = finding["references"].as_array() {
        candidates.extend(values.iter().filter_map(Value::as_str));
    }
    for key in ["advisory_url", "url"] {
        if let Some(value) = finding[key].as_str() {
            candidates.push(value);
        }
    }
    candidates
        .into_iter()
        .find(|candidate| valid_advisory_url(candidate))
        .map(str::to_string)
}

/// Collects deduplicated sorted HTTPS upstream links from normalized findings.
fn upstream_links(finding: &Value) -> Vec<String> {
    let mut links: Vec<String> = Vec::new();
    for key in ["references", "upstream_links"] {
        if let Some(values) = finding[key].as_array() {
            for value in values.iter().filter_map(Value::as_str) {
                if valid_advisory_url(value) && !links.iter().any(|existing| existing == value) {
                    links.push(value.to_string());
                }
            }
        }
    }
    for key in ["upstream_url", "repository_url", "sbom_provenance"] {
        if let Some(url) = finding[key].as_str()
            && valid_advisory_url(url)
            && !links.iter().any(|existing| existing == url)
        {
            links.push(url.to_string());
        }
    }
    links.truncate(MAX_UPSTREAM_LINKS);
    links.sort();
    links
}

/// Builds reproducible maintainer-issue guidance without submitting it anywhere.
fn maintainer_issue_proposal(finding: &Value) -> Value {
    let target = optional_text(finding, "package");
    let version = optional_text(finding, "installed_version");
    let cve = finding["cve"].as_str().unwrap_or_default();
    let fixed_version = finding["remediation_evidence"]["fixed_version"]
        .as_str()
        .filter(|version| *version != "none" && !version.is_empty())
        .unwrap_or("not published");
    let channel = optional_text(finding, "contribution_channel");
    let body = format!(
        "Summary: {cve} affects {target} version {version}.\n\n\
Affected component:\n- Target: {target}\n- Installed/current version: {version}\n- Advisory: {}\n\n\
Reproduction details:\n1. Inspect the listed artifact with the NanoSwarm scanner.\n2. Compare its current version against the advisory and linked sources.\n3. Record the observed vulnerable version and severity before any change.\n\n\
Expected upstream behavior:\n- Publish a corrected package at version {fixed_version}, or document why no patch or hotfix exists.\n- Provide upgrade guidance and rescan evidence showing the affected artifact no longer matches the advisory.\n\n\
Contribution channel: {channel}\n\n\
Submission control: this proposal must not become an issue, PR, comment, push, or other external submission without explicit per-report user confirmation.",
        advisory_url(finding).unwrap_or_else(|| "unknown".into())
    );
    json!({
        "title": format!("{cve}: update {target}"),
        "body": body,
        "submission_state": {"required_confirmation": true, "submitted": false},
    })
}

/// Converts one normalized finding into the complete actionable shape.
pub(crate) fn canonical_finding(section: &str, finding: &Value) -> Value {
    let repository = optional_text(finding, "repository");
    let digest = optional_text(finding, "digest");
    let layer = optional_text(finding, "layer");
    let package = optional_text(finding, "package");
    let installed_version = optional_text(finding, "installed_version");
    let configuration = optional_text(finding, "configuration");
    let source = optional_text(finding, "source");
    let reason = optional_text(finding, "reason");
    let fix_status = finding["fix_status"]
        .as_str()
        .or_else(|| finding["fix"]["status"].as_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    let fixed_source = finding["fix"]["fixed_version"]
        .as_str()
        .or_else(|| finding["fix"].as_str())
        .or_else(|| finding["fixed_version"].as_str());
    let fixed_version = fixed_source
        .map(str::trim)
        .filter(|version| {
            !version.is_empty()
                && !matches!(*version, "none" | "unknown" | "no fixed version published")
        })
        .map(str::to_string)
        .unwrap_or_else(|| "none".into());
    let remediation_status = if fix_status == "available" || fixed_version != "none" {
        "patch_available"
    } else {
        "no_public_fix"
    };
    let kernel_provenance_known =
        section == "kernel" && valid_advisory_url(&optional_text(finding, "upstream_url"));
    let provenance_known =
        (repository != "unknown" && digest.starts_with("sha256:")) || kernel_provenance_known;
    let origin_reference = if repository != "unknown" && digest != "unknown" {
        format!("{repository}@{digest}")
    } else {
        format!("{package}:{installed_version}")
    };
    let mut canonical = json!({
        "cve": finding["cve"].as_str().unwrap_or_default(),
        "package": package.clone(),
        "installed_version": installed_version.clone(),
        "artifact": {
            "type": if section == "docker" {
                "image"
            } else if section == "kernel" {
                "package"
            } else {
                "package-or-config"
            },
            "section": section,
            "repository": repository.clone(),
            "digest": digest.clone(),
            "layer": layer.clone(),
            "configuration": configuration.clone(),
            "reference": origin_reference,
        },
        "severity": normalized_severity(finding),
        "status": "affected",
        "source": source.clone(),
        "advisory_url": advisory_url(finding).unwrap_or_else(|| "unknown".into()),
        "upstream_links": upstream_links(finding),
        "maintainer": optional_text(finding, "maintainer"),
        "upstream_url": optional_text(finding, "upstream_url"),
        "repository_url": optional_text(finding, "repository_url"),
        "contribution_channel": optional_text(finding, "contribution_channel"),
        "sbom_provenance": optional_text(finding, "sbom_provenance"),
        "provenance": finding.get("provenance").cloned().unwrap_or_else(|| json!({
            "status": "unknown",
            "maintainer": "unknown",
            "upstream_url": "unknown",
            "repository_url": "unknown",
            "contribution_channel": "unknown",
            "sbom_provenance": "unknown"
        })),
        "provenance_status": if provenance_known { "known" } else { "unknown" },
        "remediation_evidence": {
            "status": remediation_status,
            "reason": reason.clone(),
            "fixed_version": fixed_version.clone(),
            "hotfix_rescan_verification": {"status": "pending", "tracked_by": "#14"},
        },
        "submission_policy": {
            "requires_explicit_per_report_confirmation": true,
            "external_submission_allowed_without_confirmation": false,
            "state": "not_submitted",
        },
    });
    for (key, value) in [
        ("path", optional_text(finding, "path")),
        ("evidence", optional_text(finding, "evidence")),
        ("remediation", optional_text(finding, "remediation")),
    ] {
        if value != "unknown" {
            canonical[key] = json!(value);
        }
    }
    canonical["proposal_maintainer_issue"] = maintainer_issue_proposal(&canonical);
    canonical
}

fn sort_key(finding: &Value) -> (u8, String, String, String) {
    let rank = match Severity::parse(finding["severity"].as_str().unwrap_or_default()) {
        Some(Severity::Critical) => 0_u8,
        Some(Severity::High) => 1,
        Some(Severity::Medium) => 2,
        Some(Severity::Low) => 3,
        _ => 4,
    };
    (
        rank,
        finding["artifact"]["reference"]
            .as_str()
            .unwrap_or_default()
            .to_string(),
        finding["package"].as_str().unwrap_or_default().to_string(),
        finding["cve"].as_str().unwrap_or_default().to_string(),
    )
}

/// Aggregates supplied reports into deterministic severity groups.
pub fn build_actionable_report(input_paths: &[PathBuf]) -> Result<Value> {
    if input_paths.is_empty() || input_paths.len() > REPORT_MAX_INPUTS {
        return Err(eyre!(
            "provide between 1 and {REPORT_MAX_INPUTS} normalized reports"
        ));
    }
    let mut sections = Vec::new();
    let mut findings = Vec::new();
    let mut uncovered = Vec::new();
    for path in input_paths {
        let report = read_normalized_report(path)?;
        let section = optional_text(&report, "section");
        if !ALLOWED_SECTIONS.iter().any(|allowed| *allowed == section) {
            return Err(eyre!(
                "report {} has unsupported section '{section}'",
                path.display()
            ));
        }
        if !sections.contains(&section) {
            sections.push(section.clone());
        }
        let report_findings = report["findings"]
            .as_array()
            .ok_or_else(|| eyre!("report {} has no findings array", path.display()))?;
        if report_findings.len() > MAX_JSON_ITEMS {
            return Err(eyre!(
                "report {} exceeds {MAX_JSON_ITEMS} findings",
                path.display()
            ));
        }
        for finding in report_findings {
            let cve = finding["cve"].as_str().unwrap_or_default();
            if !valid_cve_identifier(cve) {
                return Err(eyre!(
                    "report {} contains invalid CVE identifier",
                    path.display()
                ));
            }
            findings.push(canonical_finding(section.as_str(), finding));
        }
        if let Some(entries) = report["uncovered"].as_array() {
            uncovered.extend(entries.iter().cloned());
        }
    }
    findings.sort_by_key(sort_key);
    let groups: Vec<Value> = GROUP_SEVERITIES
        .iter()
        .map(|severity| {
            let grouped: Vec<&Value> = findings
                .iter()
                .filter(|finding| finding["severity"].as_str() == Some(*severity))
                .collect();
            json!({"severity": severity, "count": grouped.len(), "findings": grouped})
        })
        .collect();
    Ok(json!({
        "schema": ACTIONABLE_SCHEMA,
        "sections": sections,
        "groups": groups,
        "total_findings": findings.len(),
        "uncovered_count": uncovered.len(),
        "uncovered": uncovered,
        "policy": {
            "automatic_external_submissions": false,
            "per_report_user_confirmation_required": true,
            "hotfix_rescan_verification_tracked_by": "#14",
        },
    }))
}

/// Writes an aggregated report beneath the selected plugin storage directory.
pub fn write_actionable_report(input_paths: &[PathBuf], output_path: &str) -> Result<()> {
    let report = build_actionable_report(input_paths)?;
    let pretty = serde_json::to_string_pretty(&report)
        .map_err(|error| eyre!("serialize actionable report: {error}"))?;
    if pretty.len() > MAX_ACTIONABLE_BYTES {
        return Err(eyre!(
            "actionable report exceeds {MAX_ACTIONABLE_BYTES} bytes"
        ));
    }
    let destination = Path::new(output_path);
    if let Some(parent) = destination.parent() {
        fs::create_dir_all(parent)
            .map_err(|error| eyre!("create report parent {}: {error}", parent.display()))?;
    }
    fs::write(destination, pretty)
        .map_err(|error| eyre!("write actionable report {}: {error}", destination.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Creates made-up Docker/package fixtures below a fake plugin storage root.
    fn fixture_inputs(root: &Path) -> Vec<PathBuf> {
        let docker_input = root.join("made-up-docker-cve-report.json");
        let arch_input = root.join("made-up-arch-cve-report.json");
        fs::write(
            &docker_input,
            r#"{
              "schema":"nanoswarm.cve-report.v1","section":"docker",
              "findings":[{"cve":"CVE-2026-0001","package":"openssl","installed_version":"3.0.0","repository":"example/image","digest":"sha256:abc123","layer":"example/base","severity":"HIGH","references":["https://example.test/CVE-2026-0001"],"path":"/etc/ssh/sshd_config","evidence":"PermitRootLogin yes","remediation":"Set PermitRootLogin no","fix":{"status":"available","fixed_version":"3.0.1"}}],
              "uncovered":[]
            }"#,
        ).unwrap();
        fs::write(
            &arch_input,
            r#"{
              "schema":"nanoswarm.cve-report.v1","section":"arch",
              "findings":[{"cve":"CVE-2026-0002","package":"zlib","installed_version":"1.3","severity":"low","url":"https://arch.example/advisory"}],
              "uncovered":[{"package":"pacman","installed_version":"6.0","status":"uncovered","reason":"no matching advisory"}]
            }"#,
        ).unwrap();
        vec![docker_input, arch_input]
    }

    /// Proves complete metadata grouping plus explicit approval-safe proposals.
    #[test]
    fn aggregate_contains_metadata_groups_and_approval_policy() {
        let root = std::env::temp_dir().join(format!(
            "nanoswarm-actionable-{}-{:?}",
            std::process::id(),
            std::time::SystemTime::now()
        ));
        let storage = root.join(".local/share/nanoswarm/reports");
        fs::create_dir_all(&storage).unwrap();
        let inputs = fixture_inputs(&storage);
        let output = storage.join("actionable-cve-report.json");
        write_actionable_report(&inputs, output.to_str().unwrap()).unwrap();
        assert!(output.starts_with(&storage));
        let report: Value = serde_json::from_str(&fs::read_to_string(&output).unwrap()).unwrap();
        assert_eq!(report["schema"], ACTIONABLE_SCHEMA);
        assert_eq!(report["sections"], json!(["docker", "arch"]));
        assert_eq!(report["total_findings"], 2);
        assert_eq!(report["uncovered_count"], 1);
        assert_eq!(report["groups"][0]["severity"], "critical");
        assert_eq!(report["groups"][1]["severity"], "high");
        assert_eq!(report["groups"][1]["count"], 1);
        assert_eq!(report["groups"][3]["severity"], "low");
        assert_eq!(report["groups"][3]["count"], 1);
        assert_eq!(report["policy"]["automatic_external_submissions"], false);
        assert_eq!(
            report["policy"]["per_report_user_confirmation_required"],
            true
        );
        assert_eq!(
            report["policy"]["hotfix_rescan_verification_tracked_by"],
            "#14"
        );

        let high = &report["groups"][1]["findings"][0];
        assert_eq!(high["artifact"]["type"], "image");
        assert_eq!(high["artifact"]["repository"], "example/image");
        assert_eq!(high["artifact"]["digest"], "sha256:abc123");
        assert_eq!(high["artifact"]["configuration"], "unknown");
        assert_eq!(high["provenance_status"], "known");
        assert_eq!(high["advisory_url"], "https://example.test/CVE-2026-0001");
        assert_eq!(high["maintainer"], "unknown");
        assert_eq!(high["contribution_channel"], "unknown");
        assert_eq!(high["path"], "/etc/ssh/sshd_config");
        assert_eq!(high["evidence"], "PermitRootLogin yes");
        assert_eq!(high["remediation"], "Set PermitRootLogin no");
        assert_eq!(high["remediation_evidence"]["fixed_version"], "3.0.1");
        assert_eq!(high["submission_policy"]["state"], "not_submitted");
        assert_eq!(
            high["submission_policy"]["requires_explicit_per_report_confirmation"],
            true
        );
        assert!(
            high["proposal_maintainer_issue"]["body"]
                .as_str()
                .unwrap()
                .contains("Reproduction details")
        );
        assert!(
            high["proposal_maintainer_issue"]["body"]
                .as_str()
                .unwrap()
                .contains("Expected upstream behavior")
        );
        assert!(
            high["proposal_maintainer_issue"]["body"]
                .as_str()
                .unwrap()
                .contains("without explicit per-report user confirmation")
        );

        let low = &report["groups"][3]["findings"][0];
        assert_eq!(low["artifact"]["type"], "package-or-config");
        assert_eq!(low["provenance_status"], "unknown");
        assert_eq!(low["remediation_evidence"]["status"], "no_public_fix");
        assert_eq!(
            low["remediation_evidence"]["hotfix_rescan_verification"]["tracked_by"],
            "#14"
        );
        assert_eq!(report["uncovered"][0]["package"], "pacman");
        let _ = fs::remove_dir_all(root);
    }

    /// Rejects malformed identifiers while filtering unsafe advisory links.
    #[test]
    fn aggregates_enforce_bounds_and_https_links() {
        let root = std::env::temp_dir().join(format!(
            "nanoswarm-actionable-invalid-{}",
            std::process::id()
        ));
        fs::create_dir_all(&root).unwrap();
        let bad_cve = root.join("bad-cve.json");
        fs::write(
            &bad_cve,
            r#"{"section":"arch","findings":[{"cve":"../../escape","package":"pkg"}],"uncovered":[]}"#,
        ).unwrap();
        let bad_inputs = vec![bad_cve];
        assert!(build_actionable_report(&bad_inputs).is_err());

        let mixed = root.join("mixed-links.json");
        fs::write(
            &mixed,
            r#"{"section":"arch","findings":[{"cve":"CVE-2026-0003","package":"pkg","references":["javascript:alert(1)","https://good.example/advisory"],"fix":"4.0.0"}],"uncovered":[]}"#,
        ).unwrap();
        let mixed_inputs = vec![mixed];
        let report = build_actionable_report(&mixed_inputs).unwrap();
        assert_eq!(
            report["groups"][4]["findings"][0]["upstream_links"],
            json!(["https://good.example/advisory"])
        );
        assert_eq!(
            report["groups"][4]["findings"][0]["remediation_evidence"]["fixed_version"],
            "4.0.0"
        );
        let _ = fs::remove_dir_all(root);
    }
}
