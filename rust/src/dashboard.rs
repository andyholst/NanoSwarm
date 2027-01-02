//! Read-only unified dashboard data for installed artifacts and vulnerability reports.
//!
//! The module reads normalized reports below the NanoSwarm report directory. It
//! produces severity-sorted, selectable entries with explicit artifact versions,
//! provenance, remediation evidence, and unavailable coverage states.

use crate::{
    packages::{MAX_JSON_BYTES, valid_cve_identifier},
    reporting::{canonical_finding, read_normalized_report},
    view_status,
};
use serde_json::{Value, json};
use std::path::Path;

const MAX_TEXT_CHARS: usize = 256;
/// Maximum dashboard entries rendered per section; totals are always preserved.
const MAX_DASHBOARD_ENTRIES: usize = 256;
const REPORT_SECTIONS: [(&str, &str, &str); 5] = [
    ("omarchy", "Omarchy/AUR packages", "omarchy-cve-report.json"),
    ("arch", "Arch packages", "arch-cve-report.json"),
    ("kernel", "Kernel packages", "kernel-cve.json"),
    (
        "configuration",
        "Configuration files",
        "configuration-cve-report.json",
    ),
    ("docker", "Local Docker images", "docker-cve-report.json"),
];

/// Bounds text included in dashboard lines and details.
fn bounded(value: &str) -> String {
    value.chars().take(MAX_TEXT_CHARS).collect()
}

/// Returns a bounded string field or an explicit unknown marker.
fn text(value: &Value, key: &str) -> String {
    bounded(value[key].as_str().unwrap_or("unknown"))
}

/// Returns the published fixed version or an explicit no-fix marker.
fn fixed_version(finding: &Value) -> String {
    finding["remediation_evidence"]["fixed_version"]
        .as_str()
        .or_else(|| finding["fix"]["fixed_version"].as_str())
        .or_else(|| finding["fixed_version"].as_str())
        .filter(|version| !version.is_empty() && *version != "none")
        .map(bounded)
        .unwrap_or_else(|| "none".into())
}

/// Returns a clear artifact label for packages, images, and configuration entries.
fn artifact_name(finding: &Value) -> String {
    for key in ["artifact", "package", "image", "configuration"] {
        if key == "artifact" {
            if let Some(reference) = finding["artifact"]["reference"].as_str() {
                return bounded(reference);
            }
            continue;
        }
        if let Some(value) = finding[key].as_str() {
            return bounded(value);
        }
    }
    "unknown".into()
}

/// Formats one selectable dashboard line while retaining severity in field three.
fn entry_line(finding: &Value, status: &str) -> String {
    format!(
        "{}|{}|{}|{}|{}|{}|{}",
        text(finding, "cve"),
        artifact_name(finding),
        text(finding, "severity"),
        text(finding, "installed_version"),
        fixed_version(finding),
        text(finding, "source"),
        status,
    )
}

/// Formats readable evidence and provenance instead of exposing raw JSON in QML.
fn finding_detail(finding: &Value, report_path: &Path) -> String {
    let provenance = &finding["provenance"];
    let links = finding["upstream_links"]
        .as_array()
        .map(|values| {
            values
                .iter()
                .filter_map(Value::as_str)
                .map(bounded)
                .collect::<Vec<_>>()
                .join(", ")
        })
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "unknown".into());
    format!(
        "Artifact: {}\nInstalled version: {}\nCVE/advisory: {}\nSeverity: {}\nFixed version: {}\nSource: {}\nEvidence: {}\nRemediation: {}\nProvenance: maintainer={}, upstream={}, repository={}, contribution={}, SBOM={}\nAdvisory: {}\nUpstream links: {}\nReport: {}\nSubmission: explicit per-report confirmation required",
        artifact_name(finding),
        text(finding, "installed_version"),
        text(finding, "cve"),
        text(finding, "severity"),
        fixed_version(finding),
        text(finding, "source"),
        text(finding, "evidence"),
        text(finding, "remediation"),
        text(provenance, "maintainer"),
        text(provenance, "upstream_url"),
        text(provenance, "repository_url"),
        text(provenance, "contribution_channel"),
        text(provenance, "sbom_provenance"),
        text(finding, "advisory_url"),
        links,
        bounded(&report_path.to_string_lossy()),
    )
}

/// Returns an explicit unavailable section without presenting missing data as safe.
fn unavailable_section(section: &str, label: &str, path: &Path, reason: &str) -> Value {
    json!({
        "id": section,
        "label": label,
        "report_path": bounded(&path.to_string_lossy()),
        "status": "unavailable",
        "finding_count": 0,
        "uncovered": 0,
        "unavailable": 1,
        "complete": false,
        "highest_severity": "none",
        "summary": format!("{label}: unavailable; {reason}"),
        "reason": bounded(reason),
        "entries": [],
        "artifacts": [],
        "lines": [],
        "truncated": false,
        "shown": 0,
        "total_entries": 0,
        "quarantined": 0,
    })
}

/// Adds normalized uncovered and unavailable entries with readable details.
fn add_coverage_entries(report: &Value, report_path: &Path, entries: &mut Vec<Value>) {
    for entry in report["uncovered"].as_array().into_iter().flatten() {
        let status = entry["status"].as_str().unwrap_or("uncovered");
        let mut item = entry.clone();
        item["cve"] = json!(status);
        item["severity"] = json!("unknown");
        item["dashboard_status"] = json!(status);
        item["line"] = json!(entry_line(&item, status));
        item["detail"] = json!(format!(
            "Artifact: {}\nInstalled version: {}\nStatus: {}\nReason: {}\nSource: {}\nProvenance: maintainer={}, upstream={}, repository={}, contribution={}\nReport: {}",
            artifact_name(&item),
            text(&item, "installed_version"),
            status,
            text(&item, "reason"),
            text(&item, "source"),
            text(&item["provenance"], "maintainer"),
            text(&item["provenance"], "upstream_url"),
            text(&item["provenance"], "repository_url"),
            text(&item["provenance"], "contribution_channel"),
            bounded(&report_path.to_string_lossy()),
        ));
        entries.push(item);
    }
    for key in ["unavailable_sources", "sources", "checks"] {
        for entry in report[key].as_array().into_iter().flatten() {
            if entry["status"].as_str() != Some("unavailable") {
                continue;
            }
            let name = entry["source"]
                .as_str()
                .or_else(|| entry["check"].as_str())
                .unwrap_or("unknown");
            let reason = entry["reason"].as_str().unwrap_or("unavailable");
            let item = json!({
                "cve": "unavailable",
                "package": name,
                "installed_version": "unknown",
                "severity": "unknown",
                "source": name,
                "status": "unavailable",
                "reason": reason,
                "dashboard_status": "unavailable",
            });
            entries.push(json!({
                "cve": "unavailable",
                "package": name,
                "installed_version": "unknown",
                "severity": "unknown",
                "source": name,
                "status": "unavailable",
                "reason": reason,
                "dashboard_status": "unavailable",
                "line": format!("unavailable|{}|unknown|unknown|none|{}|unavailable", bounded(name), bounded(name)),
                "detail": format!("Artifact: {}\nStatus: unavailable\nReason: {}\nReport: {}", bounded(name), bounded(reason), bounded(&report_path.to_string_lossy())),
                "finding": item,
            }));
        }
    }
}

/// Builds one per-layer dashboard section from a normalized report.
fn section_dashboard(section: &str, label: &str, path: &Path) -> Value {
    let report = match read_normalized_report(path) {
        Ok(report) => report,
        Err(error) => return unavailable_section(section, label, path, &error.to_string()),
    };
    let findings = match report["findings"].as_array() {
        Some(findings) => findings,
        None => {
            return unavailable_section(section, label, path, "report has no findings array");
        }
    };
    let status = view_status::package_status(path);
    let mut entries = Vec::new();
    let mut quarantined = 0usize;
    for (index, finding) in findings.iter().enumerate() {
        let cve = finding["cve"].as_str().unwrap_or_default();
        if !valid_cve_identifier(cve) {
            // Quarantine the invalid entry instead of discarding the section.
            quarantined += 1;
            continue;
        }
        let mut entry = canonical_finding(section, finding);
        entry["dashboard_status"] = json!("vulnerable");
        entry["finding_index"] = json!(index);
        entry["report_path"] = json!(bounded(&path.to_string_lossy()));
        entry["section"] = json!(section);
        entry["line"] = json!(entry_line(&entry, "vulnerable"));
        entry["detail"] = json!(finding_detail(&entry, path));
        entries.push(entry);
    }
    add_coverage_entries(&report, path, &mut entries);
    for entry in &mut entries {
        if entry["report_path"].is_null() {
            entry["report_path"] = json!(bounded(&path.to_string_lossy()));
            entry["section"] = json!(section);
        }
    }
    entries.sort_by_key(|entry| {
        let severity = entry["severity"].as_str().unwrap_or("unknown");
        let rank = match severity {
            "critical" => 0,
            "high" => 1,
            "medium" => 2,
            "low" => 3,
            _ => 4,
        };
        (rank, artifact_name(entry), text(entry, "cve"))
    });
    let total_entries = entries.len();
    let truncated = total_entries > MAX_DASHBOARD_ENTRIES;
    entries.truncate(MAX_DASHBOARD_ENTRIES);
    let mut artifacts: Vec<Value> = entries
        .iter()
        .map(|entry| {
            json!({
                "name": artifact_name(entry),
                "version": text(entry, "installed_version"),
                "status": entry["dashboard_status"].as_str().unwrap_or("unknown"),
                "highest_severity": text(entry, "severity"),
            })
        })
        .collect();
    let highest = entries
        .iter()
        .filter(|entry| entry["dashboard_status"].as_str() == Some("vulnerable"))
        .map(|entry| text(entry, "severity"))
        .next()
        .unwrap_or_else(|| "none".into());
    let finding_count = status["findings"].as_u64().unwrap_or(0);
    let uncovered = status["uncovered"].as_u64().unwrap_or(0);
    // Quarantined (invalid) entries count as unavailable, never as clean.
    let unavailable = status["unavailable"].as_u64().unwrap_or(0) + quarantined as u64;
    let summary = format!(
        "{label}: {finding_count} findings; highest {highest}; uncovered {uncovered}; unavailable {unavailable}"
    );
    let build_value = |entries: &[Value], artifacts: &[Value], truncated: bool| {
        json!({
            "id": section,
            "label": label,
            "report_path": bounded(&path.to_string_lossy()),
            "status": status["status"],
            "finding_count": finding_count,
            "uncovered": uncovered,
            "unavailable": unavailable,
            "complete": status["complete"],
            "highest_severity": highest,
            "summary": bounded(&summary),
            "reason": status["reason"].as_str().unwrap_or(""),
            "entries": entries,
            "artifacts": artifacts,
            "inventory": report.get("inventory").cloned().unwrap_or_else(|| json!([])),
            "lines": entries.iter().map(|entry| entry["line"].clone()).collect::<Vec<_>>(),
            "truncated": truncated,
            "shown": entries.len(),
            "total_entries": total_entries,
            "quarantined": quarantined,
        })
    };
    // Bound the serialized section without ever discarding it: drop
    // lowest-severity entries until it fits, preserving totals.
    let mut value = build_value(&entries, &artifacts, truncated);
    while serde_json::to_string(&value)
        .map(|text| text.len())
        .unwrap_or(usize::MAX)
        > MAX_JSON_BYTES
        && !entries.is_empty()
    {
        entries.pop();
        artifacts.pop();
        value = build_value(&entries, &artifacts, true);
    }
    value
}

/// Returns whether an entry represents a listening-port hardening finding.
fn is_port_entry(entry: &Value) -> bool {
    entry["configuration"].as_str() == Some("listening-port")
        || entry["package"].as_str() == Some("listening-port")
}

/// Derives the open-ports view from the configuration report without another scan.
///
/// Includes both listening-port findings and inventory-only sockets (loopback,
/// tailnet, local, mDNS), so inventory sockets do not vanish when they stop
/// being findings. The section is always derived, never an independent scan.
fn ports_section(configuration: &Value) -> Value {
    let mut entries: Vec<Value> = configuration["entries"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|entry| is_port_entry(entry))
        .cloned()
        .collect();
    for item in configuration["inventory"].as_array().into_iter().flatten() {
        let mut entry = item.clone();
        entry["dashboard_status"] = json!("inventory");
        entry["cve"] = json!("inventory");
        entry["package"] = json!("listening-port");
        entry["configuration"] = json!("listening-port");
        entry["severity"] = json!("unknown");
        entry["installed_version"] = json!("unknown");
        entry["source"] = json!("configuration");
        entry["derived"] = json!(true);
        entry["line"] = json!(format!(
            "inventory|{}|{}|unknown|unknown|configuration|inventory",
            bounded(entry["host"].as_str().unwrap_or("unknown")),
            entry["port"]
        ));
        entries.push(entry);
    }
    let status = if configuration["status"].as_str() == Some("unavailable") {
        "unavailable"
    } else if entries
        .iter()
        .any(|entry| entry["dashboard_status"].as_str() == Some("vulnerable"))
    {
        "vulnerable"
    } else if entries
        .iter()
        .any(|entry| entry["dashboard_status"].as_str() == Some("uncovered"))
    {
        "uncovered"
    } else {
        "no-known-vulnerability"
    };
    let total_entries = entries.len();
    let truncated = total_entries > MAX_DASHBOARD_ENTRIES;
    entries.truncate(MAX_DASHBOARD_ENTRIES);
    let artifacts: Vec<Value> = entries
        .iter()
        .map(|entry| {
            json!({
                "name": artifact_name(entry),
                "version": text(entry, "installed_version"),
                "status": entry["dashboard_status"],
                "highest_severity": text(entry, "severity"),
            })
        })
        .collect();
    let finding_count = entries
        .iter()
        .filter(|entry| entry["dashboard_status"].as_str() == Some("vulnerable"))
        .count();
    json!({
        "id": "ports",
        "label": "Open ports",
        "derived": true,
        "source": "configuration",
        "report_path": configuration["report_path"],
        "status": status,
        "finding_count": finding_count,
        "uncovered": entries.iter().filter(|entry| entry["dashboard_status"].as_str() == Some("uncovered")).count(),
        "unavailable": entries.iter().filter(|entry| entry["dashboard_status"].as_str() == Some("unavailable")).count(),
        "complete": configuration["complete"].as_bool().unwrap_or(false) && status != "unavailable",
        "highest_severity": entries.iter().map(|entry| text(entry, "severity")).find(|severity| severity != "unknown").unwrap_or_else(|| "none".into()),
        "summary": format!("Open ports: {} entries; status {status}", entries.len()),
        "reason": configuration["reason"],
        "entries": entries,
        "artifacts": artifacts,
        "lines": entries.iter().map(|entry| entry["line"].clone()).collect::<Vec<_>>(),
        "truncated": truncated,
        "shown": entries.len(),
        "total_entries": total_entries,
        "quarantined": 0,
    })
}

/// Reads all normalized reports and returns a unified dashboard JSON value.
pub fn dashboard_status(report_dir: &Path) -> Value {
    let mut sections = Vec::new();
    let mut configuration = None;
    for (section, label, filename) in REPORT_SECTIONS {
        let path = report_dir.join(filename);
        let value = section_dashboard(section, label, &path);
        if section == "configuration" {
            configuration = Some(value.clone());
        }
        sections.push(value);
    }
    if let Some(configuration) = configuration {
        sections.push(ports_section(&configuration));
    } else {
        sections.push(unavailable_section(
            "ports",
            "Open ports",
            &report_dir.join("configuration-cve-report.json"),
            "configuration report unavailable",
        ));
    }
    json!({
        "schema": "nanoswarm.dashboard.v1",
        "report_directory": bounded(&report_dir.to_string_lossy()),
        "sections": sections,
        "policy": {
            "read_only": true,
            "external_submissions": false,
            "unknown_is_not_safe": true,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    /// Writes a made-up normalized report fixture.
    fn write_report(root: &Path, filename: &str, report: Value) -> PathBuf {
        let path = root.join(filename);
        fs::write(&path, serde_json::to_string(&report).unwrap()).unwrap();
        path
    }

    /// Created made-up reports verify severity ordering and detailed provenance.
    #[test]
    fn dashboard_entries_are_sorted_and_detailed() {
        let root = std::env::temp_dir().join(format!("nanoswarm-dashboard-{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        let path = write_report(
            &root,
            "omarchy-cve-report.json",
            json!({
                "section": "omarchy",
                "findings": [
                    {"cve":"CVE-2026-0001","package":"openssl","installed_version":"3.0.0","severity":"high","status":"affected","fix":{"status":"available","fixed_version":"3.0.1"},"source":"Arch Security Tracker","provenance":{"maintainer":"Example Packager","upstream_url":"https://example.test/openssl","repository_url":"https://example.test/repo","contribution_channel":"unknown","sbom_provenance":"unknown"}},
                    {"cve":"CVE-2026-0002","package":"zlib","installed_version":"1.3","severity":"critical","status":"affected","fix":{"status":"none"},"source":"OSV"}
                ],
                "uncovered": [{"package":"pacman","installed_version":"6.0","status":"uncovered","reason":"no matching advisory"}]
            }),
        );
        let section = section_dashboard("omarchy", "Omarchy/AUR packages", &path);
        assert_eq!(section["status"], "vulnerable");
        assert_eq!(section["highest_severity"], "critical");
        assert_eq!(section["entries"][0]["severity"], "critical");
        assert!(
            section["entries"][0]["detail"]
                .as_str()
                .unwrap()
                .contains("Fixed version: none")
        );
        assert!(
            section["entries"][1]["detail"]
                .as_str()
                .unwrap()
                .contains("Example Packager")
        );
        assert!(
            section["entries"][1]["detail"]
                .as_str()
                .unwrap()
                .contains("Report:")
        );
        assert_eq!(section["artifacts"].as_array().unwrap().len(), 3);
        let _ = fs::remove_dir_all(root);
    }

    /// Missing reports produce explicit unavailable sections and ports state.
    #[test]
    fn missing_reports_remain_unavailable() {
        let root = std::env::temp_dir().join(format!(
            "nanoswarm-dashboard-missing-{}",
            std::process::id()
        ));
        fs::create_dir_all(&root).unwrap();
        let dashboard = dashboard_status(&root);
        assert!(
            dashboard["sections"]
                .as_array()
                .unwrap()
                .iter()
                .all(|section| section["status"] == "unavailable")
        );
        assert_eq!(dashboard["sections"].as_array().unwrap().len(), 6);
        let _ = fs::remove_dir_all(root);
    }

    /// Open ports are derived only from listening-port findings.
    #[test]
    fn ports_are_filtered_from_configuration() {
        let root =
            std::env::temp_dir().join(format!("nanoswarm-dashboard-ports-{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        write_report(
            &root,
            "configuration-cve-report.json",
            json!({
                "section": "configuration",
                "findings": [
                    {"cve":"HARDENING-firewall","package":"firewall","configuration":"firewall","severity":"high","status":"affected"},
                    {"cve":"HARDENING-listening-port","package":"listening-port","configuration":"listening-port","severity":"high","status":"affected"}
                ],
                "uncovered": [],
                "checks": [{"check":"listening-port","status":"available"}]
            }),
        );
        let dashboard = dashboard_status(&root);
        let ports = dashboard["sections"]
            .as_array()
            .unwrap()
            .iter()
            .find(|section| section["id"] == "ports")
            .unwrap();
        assert_eq!(ports["entries"].as_array().unwrap().len(), 1);
        assert_eq!(ports["entries"][0]["package"], "listening-port");
        let _ = fs::remove_dir_all(root);
    }

    /// Ports view includes inventory-only sockets and is marked derived.
    #[test]
    fn ports_include_inventory_and_are_derived() {
        let root = std::env::temp_dir().join(format!(
            "nanoswarm-dashboard-ports-inventory-{}",
            std::process::id()
        ));
        fs::create_dir_all(&root).unwrap();
        write_report(
            &root,
            "configuration-cve-report.json",
            json!({
                "section": "configuration",
                "findings": [],
                "uncovered": [],
                "checks": [{"check":"listening-port","status":"available"}],
                "inventory": [
                    {"host":"127.0.0.1","port":8080,"protocol":"tcp","kind":"listening","scope":"loopback","process":"unknown"}
                ]
            }),
        );
        let dashboard = dashboard_status(&root);
        let ports = dashboard["sections"]
            .as_array()
            .unwrap()
            .iter()
            .find(|section| section["id"] == "ports")
            .unwrap();
        assert_eq!(ports["derived"], true);
        assert_eq!(ports["entries"].as_array().unwrap().len(), 1);
        assert_eq!(ports["entries"][0]["dashboard_status"], "inventory");
        assert_eq!(ports["entries"][0]["scope"], "loopback");
        let _ = fs::remove_dir_all(root);
    }

    /// Oversized sections are capped and marked truncated, never discarded.
    #[test]
    fn large_sections_are_capped_not_discarded() {
        let root =
            std::env::temp_dir().join(format!("nanoswarm-dashboard-cap-{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        let findings: Vec<Value> = (0..300)
            .map(|index| {
                json!({
                    "cve": format!("CVE-2026-{:04}", index),
                    "package": format!("pkg-{index}"),
                    "installed_version": "1.0",
                    "severity": "low",
                    "status": "affected",
                    "source": "OSV"
                })
            })
            .collect();
        let path = write_report(
            &root,
            "arch-cve-report.json",
            json!({"section": "arch", "findings": findings, "uncovered": []}),
        );
        let section = section_dashboard("arch", "Arch packages", &path);
        assert_eq!(section["status"], "vulnerable");
        assert_eq!(section["truncated"], true);
        assert_eq!(section["total_entries"], 300);
        assert_eq!(section["shown"], 256);
        assert_eq!(section["entries"].as_array().unwrap().len(), 256);
        assert_eq!(section["finding_count"], 300);
        let _ = fs::remove_dir_all(root);
    }

    /// One invalid CVE entry is quarantined, not fatal to the section.
    #[test]
    fn invalid_cve_is_quarantined_not_fatal() {
        let root = std::env::temp_dir().join(format!(
            "nanoswarm-dashboard-quarantine-{}",
            std::process::id()
        ));
        fs::create_dir_all(&root).unwrap();
        let path = write_report(
            &root,
            "arch-cve-report.json",
            json!({
                "section": "arch",
                "findings": [
                    {"cve": "not a valid id!", "package": "bad", "installed_version": "1", "severity": "high", "status": "affected"},
                    {"cve": "CVE-2026-0001", "package": "openssl", "installed_version": "3.0", "severity": "high", "status": "affected"}
                ],
                "uncovered": []
            }),
        );
        let section = section_dashboard("arch", "Arch packages", &path);
        assert_eq!(section["entries"].as_array().unwrap().len(), 1);
        assert_eq!(section["entries"][0]["package"], "openssl");
        assert_eq!(section["quarantined"], 1);
        assert!(section["unavailable"].as_u64().unwrap() >= 1);
        let _ = fs::remove_dir_all(root);
    }

    /// Zero findings with uncovered artifacts is not a clean/safe section.
    #[test]
    fn zero_findings_with_uncovered_is_not_clean() {
        let root = std::env::temp_dir().join(format!(
            "nanoswarm-dashboard-uncovered-{}",
            std::process::id()
        ));
        fs::create_dir_all(&root).unwrap();
        let path = write_report(
            &root,
            "omarchy-cve-report.json",
            json!({
                "section": "omarchy",
                "findings": [],
                "uncovered": [{"package": "pacman", "installed_version": "6.0", "status": "uncovered", "reason": "no matching advisory"}]
            }),
        );
        let section = section_dashboard("omarchy", "Omarchy/AUR packages", &path);
        assert_eq!(section["status"], "uncovered");
        assert_eq!(section["complete"], false);
        assert_eq!(section["uncovered"], 1);
        let _ = fs::remove_dir_all(root);
    }

    /// Long report paths are bounded and do not discard the section.
    #[test]
    fn long_report_path_is_bounded_and_kept() {
        let root = std::env::temp_dir().join(format!(
            "nanoswarm-dashboard-longpath-{}",
            std::process::id()
        ));
        fs::create_dir_all(&root).unwrap();
        let mut deep = root.clone();
        for _ in 0..8 {
            deep = deep.join(&"a".repeat(40));
        }
        deep = deep.join("arch-cve-report.json");
        fs::create_dir_all(deep.parent().unwrap()).unwrap();
        fs::write(&deep, r#"{"section":"arch","findings":[],"uncovered":[]}"#).unwrap();
        let section = section_dashboard("arch", "Arch packages", &deep);
        assert!(section["report_path"].as_str().unwrap().len() <= 256);
        assert_ne!(section["status"], "unavailable");
        let _ = fs::remove_dir_all(root);
    }

    /// Permutation: every affected/uncovered/unavailable combination keeps
    /// status, completeness, and totals invariants.
    #[test]
    fn status_permutations_keep_invariants() {
        for affected in [0usize, 1, 3] {
            for uncovered_count in [0usize, 1, 2] {
                for unavailable_count in [0usize, 1] {
                    let root = std::env::temp_dir().join(format!(
                        "nanoswarm-dashboard-perm-{}-{}-{}-{}",
                        std::process::id(),
                        affected,
                        uncovered_count,
                        unavailable_count
                    ));
                    fs::create_dir_all(&root).unwrap();
                    let findings: Vec<Value> = (0..affected)
                        .map(|index| {
                            json!({
                                "cve": format!("CVE-2026-{:04}", index),
                                "package": format!("pkg-{index}"),
                                "installed_version": "1.0",
                                "severity": "high",
                                "status": "affected",
                                "source": "OSV"
                            })
                        })
                        .collect();
                    let uncovered: Vec<Value> = (0..uncovered_count)
                        .map(|index| {
                            json!({
                                "package": format!("uncovered-{index}"),
                                "installed_version": "1.0",
                                "status": "uncovered",
                                "reason": "no matching advisory"
                            })
                        })
                        .collect();
                    let checks: Vec<Value> = (0..unavailable_count)
                        .map(|index| {
                            json!({
                                "check": format!("source-{index}"),
                                "status": "unavailable",
                                "reason": "source unavailable"
                            })
                        })
                        .collect();
                    let path = write_report(
                        &root,
                        "arch-cve-report.json",
                        json!({
                            "section": "arch",
                            "findings": findings,
                            "uncovered": uncovered,
                            "checks": checks
                        }),
                    );
                    let section = section_dashboard("arch", "Arch packages", &path);
                    let expected_status = if unavailable_count > 0 {
                        "unavailable"
                    } else if affected > 0 {
                        "vulnerable"
                    } else if uncovered_count > 0 {
                        "uncovered"
                    } else {
                        "no-known-vulnerability"
                    };
                    assert_eq!(
                        section["status"], expected_status,
                        "affected={affected} uncovered={uncovered_count} unavailable={unavailable_count}"
                    );
                    assert_eq!(
                        section["complete"],
                        uncovered_count == 0 && unavailable_count == 0
                    );
                    assert_eq!(section["finding_count"], affected as u64);
                    assert_eq!(section["uncovered"], uncovered_count as u64);
                    assert_eq!(
                        section["total_entries"],
                        affected + uncovered_count + unavailable_count
                    );
                    assert_eq!(section["shown"], section["total_entries"]);
                    assert_eq!(section["truncated"], false);
                    let _ = fs::remove_dir_all(root);
                }
            }
        }
    }

    /// Permutation: entry counts around the cap keep shown/total invariants.
    #[test]
    fn cap_permutations_keep_invariants() {
        for count in [0usize, 1, 255, 256, 257, 300, 512] {
            let root = std::env::temp_dir().join(format!(
                "nanoswarm-dashboard-capperm-{}-{}",
                std::process::id(),
                count
            ));
            fs::create_dir_all(&root).unwrap();
            let findings: Vec<Value> = (0..count)
                .map(|index| {
                    json!({
                        "cve": format!("CVE-2026-{:04}", index),
                        "package": format!("pkg-{index}"),
                        "installed_version": "1.0",
                        "severity": "low",
                        "status": "affected",
                        "source": "OSV"
                    })
                })
                .collect();
            let path = write_report(
                &root,
                "arch-cve-report.json",
                json!({"section": "arch", "findings": findings, "uncovered": []}),
            );
            let section = section_dashboard("arch", "Arch packages", &path);
            assert_eq!(section["total_entries"], count);
            assert_eq!(section["finding_count"], count as u64);
            assert_eq!(section["shown"], count.min(256));
            assert_eq!(section["truncated"], count > 256);
            assert_eq!(section["entries"].as_array().unwrap().len(), count.min(256));
            let _ = fs::remove_dir_all(root);
        }
    }
}
