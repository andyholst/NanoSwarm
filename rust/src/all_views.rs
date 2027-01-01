//! Direct read-only scanning for every NanoSwarm view.
//!
//! The global scan invokes the existing package, kernel, hardening, and local-image
//! scanners without Make or Dagger. Each view has an explicit result; failed scans
//! replace stale reports with normalized unavailable evidence, and ports derive from
//! the configuration report without a second scan.

use crate::{dashboard, hardening, kernel, local_scan, packages};
use serde_json::{Value, json};
use std::{fs, path::Path};

const MAX_ERROR_CHARS: usize = 512;

/// Bounds error text written into reports and display summaries.
fn bounded(text: &str) -> String {
    text.chars().take(MAX_ERROR_CHARS).collect()
}

/// Converts a report path to a bounded CLI argument.
fn path_arg(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

/// Writes one bounded JSON report.
fn write_json(path: &Path, value: &Value) -> Result<(), String> {
    let text = serde_json::to_string_pretty(value).map_err(|error| error.to_string())?;
    fs::write(path, text).map_err(|error| format!("write {}: {error}", path.display()))
}

/// Builds a normalized report that cannot be mistaken for safe coverage.
fn unavailable_report(section: &str, error: &str) -> Value {
    json!({
        "schema": "nanoswarm.cve-report.v1",
        "section": section,
        "findings": [],
        "uncovered": [],
        "unavailable_sources": [{
            "source": section,
            "status": "unavailable",
            "reason": bounded(error),
        }],
    })
}

/// Replaces a failed view's old report with explicit unavailable evidence.
fn write_unavailable_report(
    report_dir: &Path,
    section: &str,
    filename: &str,
    error: &str,
) -> Result<(), String> {
    write_json(
        &report_dir.join(filename),
        &unavailable_report(section, error),
    )
}

/// Appends one view result and prevents stale findings after a failed scan.
fn record_view(
    views: &mut Vec<Value>,
    section: &str,
    report_dir: &Path,
    filename: &str,
    result: Result<(), String>,
) {
    let report_path = report_dir.join(filename);
    match result {
        Ok(()) => views.push(json!({
            "id": section,
            "status": "complete",
            "report_path": bounded(&path_arg(&report_path)),
            "error": "",
        })),
        Err(error) => {
            let error = bounded(&error);
            let write_error = write_unavailable_report(report_dir, section, filename, &error).err();
            let error = match write_error {
                Some(write_error) => format!("{error}; {write_error}"),
                None => error,
            };
            views.push(json!({
                "id": section,
                "status": "unavailable",
                "report_path": bounded(&path_arg(&report_path)),
                "error": bounded(&error),
            }));
        }
    }
}

/// Summarizes all view results without hiding partial coverage.
fn summarize_views(views: Vec<Value>) -> Value {
    let complete = views.iter().all(|view| {
        let scan_complete = view["status"].as_str() == Some("complete")
            || view["status"].as_str() == Some("derived");
        scan_complete && view["coverage"].as_str() != Some("unavailable")
    });
    json!({
        "schema": "nanoswarm.all-views-status.v1",
        "status": if complete { "complete" } else { "partial" },
        "views": views,
    })
}

/// Scans all six views directly and writes an explicit per-view summary.
///
/// Configuration and ports share `configuration-cve-report.json`; a ports entry is
/// derived from that report rather than launched as another scan. Docker failures
/// are recorded and do not prevent the other views from being scanned.
pub async fn scan_all_views(report_dir: &Path) -> Result<Value, String> {
    fs::create_dir_all(report_dir)
        .map_err(|error| format!("create report directory {}: {error}", report_dir.display()))?;
    let mut views = Vec::new();
    let tracker = report_dir.join("arch-tracker.json");

    let omarchy_path = report_dir.join("omarchy-cve-report.json");
    let omarchy = packages::write_omarchy_report(&path_arg(&tracker), &path_arg(&omarchy_path))
        .map_err(|error| error.to_string());
    record_view(
        &mut views,
        "omarchy",
        report_dir,
        "omarchy-cve-report.json",
        omarchy,
    );

    let arch_path = report_dir.join("arch-cve-report.json");
    let arch = packages::write_arch_report(&path_arg(&tracker), &path_arg(&arch_path))
        .map_err(|error| error.to_string());
    record_view(&mut views, "arch", report_dir, "arch-cve-report.json", arch);

    let kernel = kernel::scan_kernel_view(&path_arg(report_dir)).map_err(|error| error.to_string());
    record_view(&mut views, "kernel", report_dir, "kernel-cve.json", kernel);

    let configuration_path = report_dir.join("configuration-cve-report.json");
    let configuration = hardening::write_hardening_report(&path_arg(&configuration_path))
        .map_err(|error| error.to_string());
    let configuration_ok = configuration.is_ok();
    let configuration_error = configuration.as_ref().err().cloned().unwrap_or_default();
    record_view(
        &mut views,
        "configuration",
        report_dir,
        "configuration-cve-report.json",
        configuration,
    );

    if configuration_ok {
        views.push(json!({
            "id": "ports",
            "status": "derived",
            "report_path": bounded(&path_arg(&configuration_path)),
            "error": "",
        }));
    } else {
        views.push(json!({
            "id": "ports",
            "status": "unavailable",
            "report_path": bounded(&path_arg(&configuration_path)),
            "error": bounded(&configuration_error),
        }));
    }

    let docker = local_scan::scan_local_images(&path_arg(report_dir)).await;
    record_view(
        &mut views,
        "docker",
        report_dir,
        "docker-cve-report.json",
        docker,
    );

    let dashboard = dashboard::dashboard_status(report_dir);
    let sections = dashboard["sections"].as_array();
    for view in &mut views {
        view["coverage"] = json!("unavailable");
        let id = view["id"].as_str().unwrap_or_default();
        if let Some(section) = sections
            .into_iter()
            .flatten()
            .find(|section| section["id"].as_str() == Some(id))
        {
            view["coverage"] = section["status"].clone();
            view["summary"] = section["summary"].clone();
        }
    }

    let summary = summarize_views(views);
    write_json(&report_dir.join("all-views-status.json"), &summary)?;
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::view_status;
    use std::path::PathBuf;

    /// Creates a unique made-up report directory for one test.
    fn fixture_root(name: &str) -> PathBuf {
        let root =
            std::env::temp_dir().join(format!("nanoswarm-all-views-{name}-{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        root
    }

    /// A failed scan produces an unavailable report rather than stale safe findings.
    #[test]
    fn failed_view_writes_explicit_unavailable_evidence() {
        let root = fixture_root("failure");
        let mut views = Vec::new();
        record_view(
            &mut views,
            "arch",
            &root,
            "arch-cve-report.json",
            Err("made-up scan failure".into()),
        );
        assert_eq!(views[0]["status"], "unavailable");
        let status = view_status::package_status(&root.join("arch-cve-report.json"));
        assert_eq!(status["status"], "unavailable");
        assert_eq!(status["unavailable"], 1);
        let report: Value =
            serde_json::from_str(&fs::read_to_string(root.join("arch-cve-report.json")).unwrap())
                .unwrap();
        assert!(
            report["unavailable_sources"][0]["reason"]
                .as_str()
                .unwrap()
                .contains("made-up scan failure")
        );
        let _ = fs::remove_dir_all(root);
    }

    /// The summary distinguishes complete, derived, and failed views.
    #[test]
    fn summary_preserves_partial_and_derived_states() {
        let complete = summarize_views(vec![
            json!({"id":"omarchy","status":"complete","coverage":"no-known-vulnerability"}),
            json!({"id":"ports","status":"derived","coverage":"no-known-vulnerability"}),
        ]);
        assert_eq!(complete["status"], "complete");
        let partial = summarize_views(vec![
            json!({"id":"docker","status":"unavailable","coverage":"unavailable"}),
        ]);
        assert_eq!(partial["status"], "partial");
        let partial_coverage = summarize_views(vec![
            json!({"id":"kernel","status":"complete","coverage":"unavailable"}),
        ]);
        assert_eq!(partial_coverage["status"], "partial");
        assert_eq!(partial["views"][0]["status"], "unavailable");
    }
}
