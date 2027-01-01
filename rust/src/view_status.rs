//! Explicit per-view status summaries for normalized NanoSwarm reports.
//!
//! The module reads existing JSON reports without changing packages, images,
//! configurations, or external targets. Vulnerable, uncovered, unavailable, and
//! no-known-vulnerability states remain distinct; incomplete evidence is never safe.

use crate::reporting::read_normalized_report;
use serde_json::{Value, json};
use std::path::Path;

const MAX_TEXT_CHARS: usize = 256;

/// Bounds text included in a display line or error reason.
fn bounded(value: &str) -> String {
    value.chars().take(MAX_TEXT_CHARS).collect()
}

/// Returns an explicit unavailable summary for an unreadable or malformed report.
fn unavailable_summary(reason: &str) -> Value {
    json!({
        "schema": "nanoswarm.package-status.v1",
        "status": "unavailable",
        "findings": 0,
        "uncovered": 0,
        "unavailable": 1,
        "complete": false,
        "lines": [],
        "reason": bounded(reason),
    })
}

/// Summarizes one normalized report while preserving incomplete coverage.
fn summarize_report(report: &Value) -> Value {
    let Some(findings) = report["findings"].as_array() else {
        return unavailable_summary("findings array missing");
    };
    let Some(uncovered) = report["uncovered"].as_array() else {
        return unavailable_summary("uncovered array missing");
    };

    let mut affected = 0;
    let mut uncovered_count = 0;
    let mut unavailable_count = 0;
    let mut lines = Vec::new();

    for finding in findings {
        let status = finding["status"].as_str().unwrap_or("unknown");
        if status == "affected" {
            affected += 1;
            lines.push(format!(
                "{}|{}|{}|affected",
                bounded(finding["cve"].as_str().unwrap_or("unknown")),
                bounded(finding["package"].as_str().unwrap_or("unknown")),
                bounded(finding["severity"].as_str().unwrap_or("unknown"))
            ));
        } else if status == "resolved" || status == "no_vulnerability" {
            // Resolved and explicitly clean entries are not unresolved findings.
        } else {
            unavailable_count += 1;
        }
    }

    for entry in uncovered {
        let package = bounded(entry["package"].as_str().unwrap_or("unknown"));
        match entry["status"].as_str() {
            Some("uncovered") => {
                uncovered_count += 1;
                lines.push(format!("{package}|uncovered"));
            }
            Some("unavailable") => {
                unavailable_count += 1;
                lines.push(format!("{package}|unavailable"));
            }
            _ => unavailable_count += 1,
        }
    }

    if let Some(sources) = report["unavailable_sources"].as_array() {
        for source in sources {
            unavailable_count += 1;
            lines.push(format!(
                "{}|unavailable",
                bounded(source["source"].as_str().unwrap_or("unknown"))
            ));
        }
    }
    for key in ["sources", "checks"] {
        if let Some(entries) = report[key].as_array() {
            for entry in entries {
                if entry["status"].as_str() != Some("unavailable") {
                    continue;
                }
                unavailable_count += 1;
                let name = entry["source"]
                    .as_str()
                    .or_else(|| entry["check"].as_str())
                    .unwrap_or("unknown");
                lines.push(format!("{}|unavailable", bounded(name)));
            }
        }
    }

    let status = if unavailable_count > 0 {
        "unavailable"
    } else if affected > 0 {
        "vulnerable"
    } else if uncovered_count > 0 {
        "uncovered"
    } else {
        "no-known-vulnerability"
    };

    json!({
        "schema": "nanoswarm.package-status.v1",
        "status": status,
        "findings": affected,
        "uncovered": uncovered_count,
        "unavailable": unavailable_count,
        "complete": uncovered_count == 0 && unavailable_count == 0,
        "lines": lines,
    })
}

/// Reads one report and returns a bounded JSON status summary.
pub fn package_status(path: &Path) -> Value {
    match read_normalized_report(path) {
        Ok(report) => summarize_report(&report),
        Err(error) => unavailable_summary(&error.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, path::PathBuf};

    /// Creates a unique made-up report directory for one test.
    fn fixture_root(name: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "nanoswarm-package-status-{name}-{}",
            std::process::id()
        ));
        fs::create_dir_all(&root).unwrap();
        root
    }

    /// Writes one normalized report fixture.
    fn write_report(root: &Path, report: Value) {
        fs::write(
            root.join("report.json"),
            serde_json::to_string(&report).unwrap(),
        )
        .unwrap();
    }

    /// An affected finding produces the vulnerable state and a display line.
    #[test]
    fn affected_findings_are_vulnerable() {
        let root = fixture_root("vulnerable");
        write_report(
            &root,
            json!({
                "findings": [{"cve": "CVE-2026-0001", "package": "openssl", "severity": "high", "status": "affected"}],
                "uncovered": []
            }),
        );
        let summary = package_status(&root.join("report.json"));
        assert_eq!(summary["status"], "vulnerable");
        assert_eq!(summary["findings"], 1);
        assert_eq!(summary["lines"][0], "CVE-2026-0001|openssl|high|affected");
        let _ = fs::remove_dir_all(root);
    }

    /// Packages without matching advisories remain explicitly uncovered.
    #[test]
    fn uncovered_packages_are_not_clean() {
        let root = fixture_root("uncovered");
        write_report(
            &root,
            json!({
                "findings": [],
                "uncovered": [{"package": "zlib", "status": "uncovered"}]
            }),
        );
        let summary = package_status(&root.join("report.json"));
        assert_eq!(summary["status"], "uncovered");
        assert_eq!(summary["uncovered"], 1);
        assert_eq!(summary["complete"], false);
        let _ = fs::remove_dir_all(root);
    }

    /// Unavailable advisory sources prevent a safe result.
    #[test]
    fn unavailable_sources_are_explicit() {
        let root = fixture_root("unavailable");
        write_report(
            &root,
            json!({
                "findings": [],
                "uncovered": [],
                "unavailable_sources": [{"source": "OSV", "status": "unavailable"}]
            }),
        );
        let summary = package_status(&root.join("report.json"));
        assert_eq!(summary["status"], "unavailable");
        assert_eq!(summary["unavailable"], 1);
        let _ = fs::remove_dir_all(root);
    }

    /// A complete report with no affected or uncovered entries is clean.
    #[test]
    fn complete_clean_report_has_no_known_vulnerabilities() {
        let root = fixture_root("clean");
        write_report(&root, json!({"findings": [], "uncovered": []}));
        let summary = package_status(&root.join("report.json"));
        assert_eq!(summary["status"], "no-known-vulnerability");
        assert_eq!(summary["complete"], true);
        let _ = fs::remove_dir_all(root);
    }

    /// Missing and malformed reports are unavailable, never safe.
    #[test]
    fn missing_and_malformed_reports_are_unavailable() {
        let root = fixture_root("missing");
        assert_eq!(
            package_status(&root.join("missing.json"))["status"],
            "unavailable"
        );
        fs::write(root.join("bad.json"), "not JSON").unwrap();
        assert_eq!(
            package_status(&root.join("bad.json"))["status"],
            "unavailable"
        );
        let _ = fs::remove_dir_all(root);
    }
}
