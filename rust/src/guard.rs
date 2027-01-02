//! Aggregates normalized NanoSwarm reports into one conservative guard-icon state.
//!
//! The module reads only existing JSON reports. Critical and high findings dominate the
//! display, while missing, malformed, uncovered, or unavailable inputs prevent a green
//! result. It never modifies packages, images, configurations, or external targets.

use crate::{Severity, reporting::read_normalized_report};
use eyre::Report;
use serde_json::{Value, json};
use std::path::Path;

/// Normalized report filenames aggregated by the guard icon.
const REPORT_FILES: [&str; 5] = [
    "docker-cve-report.json",
    "arch-cve-report.json",
    "omarchy-cve-report.json",
    "configuration-cve-report.json",
    "kernel-cve.json",
];
const MAX_ERROR_CHARS: usize = 512;
/// Reports older than this are stale and must not render green.
const STALE_SECONDS: u64 = 24 * 60 * 60;
const CRITICAL_COLOR: &str = "#ff4d4d";
const HIGH_COLOR: &str = "#ff9f43";
const GREEN_COLOR: &str = "#8ef0c0";
const UNKNOWN_COLOR: &str = "#8ec9ff";

/// Mutable counts accumulated while reading the normalized reports.
#[derive(Default)]
struct Counts {
    critical: usize,
    high: usize,
    uncovered: usize,
    unavailable: usize,
}

/// Bounds error text included in the JSON summary.
fn bounded_error(error: &Report) -> String {
    error.to_string().chars().take(MAX_ERROR_CHARS).collect()
}

/// Adds one normalized report's unresolved findings to the aggregate counts.
fn summarize_report(file: &str, report: &Value, counts: &mut Counts) -> Value {
    let Some(findings) = report["findings"].as_array() else {
        counts.unavailable += 1;
        return json!({"file": file, "status": "unavailable", "reason": "findings array missing"});
    };
    for finding in findings {
        let finding_status = finding["status"].as_str().unwrap_or("affected");
        if matches!(finding_status, "resolved" | "no_vulnerability") {
            continue;
        }
        if finding_status != "affected" {
            counts.unavailable += 1;
            continue;
        }
        match Severity::parse(finding["severity"].as_str().unwrap_or_default()) {
            Some(Severity::Critical) => counts.critical += 1,
            Some(Severity::High) => counts.high += 1,
            Some(Severity::Medium | Severity::Low) => {}
            Some(Severity::Unknown) | None => counts.unavailable += 1,
        }
    }
    let uncovered_entries = report["uncovered"].as_array();
    if uncovered_entries.is_none() {
        counts.unavailable += 1;
    }
    for entry in uncovered_entries.into_iter().flatten() {
        if entry["status"].as_str() == Some("uncovered") {
            counts.uncovered += 1;
        } else {
            counts.unavailable += 1;
        }
    }
    json!({
        "file": file,
        "status": "available",
        "findings": findings.len(),
        "uncovered": uncovered_entries.map_or(0, Vec::len),
    })
}

/// Reads the report directory and returns one bounded JSON guard summary.
///
/// Red means unresolved critical findings, yellow means high-only findings, green
/// means complete coverage with no critical/high/uncovered/unavailable input, and
/// neutral unavailable means the evidence is incomplete.
pub fn guard_status(report_dir: &Path) -> Value {
    let mut counts = Counts::default();
    let mut reports = Vec::new();
    let mut oldest_age_seconds: Option<u64> = None;
    for file in REPORT_FILES {
        let path = report_dir.join(file);
        if !path.is_file() {
            counts.unavailable += 1;
            reports
                .push(json!({"file": file, "status": "unavailable", "reason": "report missing"}));
            continue;
        }
        let age_seconds = std::fs::metadata(&path)
            .and_then(|metadata| metadata.modified())
            .ok()
            .and_then(|modified| std::time::SystemTime::now().duration_since(modified).ok())
            .map(|duration| duration.as_secs());
        if let Some(age) = age_seconds {
            oldest_age_seconds = Some(oldest_age_seconds.map_or(age, |oldest| oldest.max(age)));
        }
        match read_normalized_report(&path) {
            Ok(report) => {
                let mut entry = summarize_report(file, &report, &mut counts);
                entry["age_seconds"] = json!(age_seconds);
                reports.push(entry);
            }
            Err(error) => {
                counts.unavailable += 1;
                reports.push(json!({
                    "file": file,
                    "status": "unavailable",
                    "reason": bounded_error(&error),
                    "age_seconds": age_seconds,
                }));
            }
        }
    }
    let stale = oldest_age_seconds.is_some_and(|age| age > STALE_SECONDS);
    let (status, color) = if counts.critical > 0 {
        ("critical", CRITICAL_COLOR)
    } else if counts.high > 0 {
        ("high", HIGH_COLOR)
    } else if counts.uncovered > 0 || counts.unavailable > 0 || stale {
        ("unavailable", UNKNOWN_COLOR)
    } else {
        ("green", GREEN_COLOR)
    };
    json!({
        "schema": "nanoswarm.guard-status.v1",
        "status": status,
        "color": color,
        "critical": counts.critical,
        "high": counts.high,
        "uncovered": counts.uncovered,
        "unavailable": counts.unavailable,
        "stale": stale,
        "age_seconds": oldest_age_seconds,
        "reason": if stale && status == "unavailable" { "stale" } else { "" },
        "complete": counts.uncovered == 0 && counts.unavailable == 0 && !stale,
        "reports": reports,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, path::PathBuf};

    /// Creates a unique made-up report directory for one test.
    fn fixture_root(name: &str) -> PathBuf {
        let root =
            std::env::temp_dir().join(format!("nanoswarm-guard-{name}-{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        root
    }

    /// Writes one normalized report fixture.
    fn write_report(root: &Path, file: &str, findings: Value, uncovered: Value) {
        let report = json!({
            "schema": "nanoswarm.cve-report.v1",
            "section": file,
            "findings": findings,
            "uncovered": uncovered,
        });
        fs::write(root.join(file), serde_json::to_string(&report).unwrap()).unwrap();
    }

    /// Writes five clean normalized reports for a complete scan.
    fn write_clean_reports(root: &Path) {
        for file in REPORT_FILES {
            write_report(root, file, json!([]), json!([]));
        }
    }

    /// An unresolved critical finding selects the red aggregate state.
    #[test]
    fn critical_finding_is_red() {
        let root = fixture_root("critical");
        write_clean_reports(&root);
        write_report(
            &root,
            "docker-cve-report.json",
            json!([{"cve": "CVE-2026-0001", "severity": "critical", "status": "affected"}]),
            json!([]),
        );
        let summary = guard_status(&root);
        assert_eq!(summary["status"], "critical");
        assert_eq!(summary["color"], CRITICAL_COLOR);
        assert_eq!(summary["critical"], 1);
    }

    /// A high finding without critical findings selects the yellow state.
    #[test]
    fn high_finding_is_yellow() {
        let root = fixture_root("high");
        write_clean_reports(&root);
        write_report(
            &root,
            "arch-cve-report.json",
            json!([{"cve": "CVE-2026-0002", "severity": "high", "status": "affected"}]),
            json!([]),
        );
        let summary = guard_status(&root);
        assert_eq!(summary["status"], "high");
        assert_eq!(summary["color"], HIGH_COLOR);
        assert_eq!(summary["high"], 1);
    }

    /// Complete clean coverage selects green.
    #[test]
    fn complete_clean_reports_are_green() {
        let root = fixture_root("green");
        write_clean_reports(&root);
        let summary = guard_status(&root);
        assert_eq!(summary["status"], "green");
        assert_eq!(summary["color"], GREEN_COLOR);
        assert_eq!(summary["complete"], true);
    }

    /// Missing reports never produce a safe green state.
    #[test]
    fn missing_reports_are_unavailable() {
        let root = fixture_root("missing");
        let summary = guard_status(&root);
        assert_eq!(summary["status"], "unavailable");
        assert_eq!(summary["color"], UNKNOWN_COLOR);
        assert_eq!(summary["complete"], false);
    }

    /// Clean reports older than the staleness threshold are not green.
    #[test]
    fn stale_clean_reports_are_unavailable() {
        let root = fixture_root("stale");
        write_clean_reports(&root);
        let stale_time = std::time::SystemTime::now()
            .checked_sub(std::time::Duration::from_secs(STALE_SECONDS + 3600))
            .unwrap();
        let file = fs::File::open(root.join("arch-cve-report.json")).unwrap();
        file.set_modified(stale_time).unwrap();
        let summary = guard_status(&root);
        assert_eq!(summary["status"], "unavailable");
        assert_eq!(summary["stale"], true);
        assert_eq!(summary["reason"], "stale");
        assert_eq!(summary["complete"], false);
        assert!(summary["age_seconds"].as_u64().unwrap() > STALE_SECONDS);
        let _ = fs::remove_dir_all(root);
    }

    /// Fresh clean reports remain green and are not stale.
    #[test]
    fn fresh_clean_reports_are_green_and_not_stale() {
        let root = fixture_root("fresh");
        write_clean_reports(&root);
        let summary = guard_status(&root);
        assert_eq!(summary["status"], "green");
        assert_eq!(summary["stale"], false);
        assert_eq!(summary["complete"], true);
        let _ = fs::remove_dir_all(root);
    }

    /// Uncovered entries and resolved findings are handled explicitly.
    #[test]
    fn uncovered_is_not_safe_and_resolved_is_not_unresolved() {
        let root = fixture_root("uncovered");
        write_clean_reports(&root);
        write_report(
            &root,
            "arch-cve-report.json",
            json!([{"cve": "CVE-2026-0003", "severity": "critical", "status": "resolved"}]),
            json!([{"package": "zlib", "status": "uncovered"}]),
        );
        let summary = guard_status(&root);
        assert_eq!(summary["status"], "unavailable");
        assert_eq!(summary["critical"], 0);
        assert_eq!(summary["uncovered"], 1);
    }
}
