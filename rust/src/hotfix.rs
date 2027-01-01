//! Before/after hotfix rescan verification using current advisory data.

use crate::{
    advisories::{AdvisoryInputs, match_advisories, read_json},
    packages::{ArchAdvisory, MAX_JSON_ITEMS, MAX_STRING_CHARS, Package, parse_arch_tracker},
    reporting::write_actionable_report,
};
use eyre::{Result, eyre};
use serde_json::{Value, json};
use std::{collections::BTreeSet, fs, path::Path};

const MAX_REPORT_BYTES: usize = 8 * 1024 * 1024;
const MAX_COMPARISONS: usize = 256;

/// Package inventory entry with optional artifact and maintainer provenance.
#[derive(Clone, Debug)]
struct HotfixPackage {
    name: String,
    version: String,
    source: String,
    repository: String,
    digest: String,
    layer: String,
    maintainer: String,
    contribution_channel: String,
}

/// Current advisory data shared by the before and after rescans.
struct CurrentData {
    arch_advisories: Vec<ArchAdvisory>,
    osv_records: Vec<Value>,
    nvd_records: Vec<Value>,
}

/// CLI inputs for one before/after hotfix rescan.
pub struct HotfixRequest {
    pub section: String,
    pub package_name: String,
    pub before_path: String,
    pub after_path: String,
    pub tracker_path: String,
    pub osv_path: String,
    pub nvd_path: String,
    pub hotfix_version: String,
    pub output_dir: String,
}

/// Returns bounded required text from a package inventory entry.
fn required_text(value: &Value, key: &str) -> Result<String> {
    let text = value[key]
        .as_str()
        .filter(|text| !text.trim().is_empty() && text.chars().count() <= MAX_STRING_CHARS)
        .ok_or_else(|| eyre!("package inventory entry has invalid {key}"))?;
    Ok(text.to_string())
}

/// Returns bounded optional provenance text with an explicit unknown marker.
fn optional_text(value: &Value, key: &str) -> String {
    value[key]
        .as_str()
        .filter(|text| !text.trim().is_empty() && text.chars().count() <= MAX_STRING_CHARS)
        .unwrap_or("unknown")
        .to_string()
}

/// Reads a bounded before/after package inventory JSON array.
fn parse_packages(path: &Path) -> Result<Vec<HotfixPackage>> {
    let value = read_json(path)?;
    let entries = value
        .as_array()
        .ok_or_else(|| eyre!("package inventory {}: expected an array", path.display()))?;
    if entries.len() > MAX_JSON_ITEMS {
        return Err(eyre!(
            "package inventory {}: too many entries",
            path.display()
        ));
    }
    entries
        .iter()
        .map(|entry| {
            Ok(HotfixPackage {
                name: required_text(entry, "name")?,
                version: required_text(entry, "version")?,
                source: required_text(entry, "source")?,
                repository: optional_text(entry, "repository"),
                digest: optional_text(entry, "digest"),
                layer: optional_text(entry, "layer"),
                maintainer: optional_text(entry, "maintainer"),
                contribution_channel: optional_text(entry, "contribution_channel"),
            })
        })
        .collect()
}

/// Loads current Arch, OSV, and NVD data for both rescans.
fn load_current_data(tracker_path: &str, osv_path: &str, nvd_path: &str) -> Result<CurrentData> {
    let tracker = read_json(Path::new(tracker_path))?;
    let arch_advisories = parse_arch_tracker(&tracker.to_string())?;
    let osv = read_json(Path::new(osv_path))?;
    let osv_records = osv
        .as_array()
        .cloned()
        .ok_or_else(|| eyre!("OSV JSON must be an array"))?;
    let nvd = read_json(Path::new(nvd_path))?;
    if !nvd["vulnerabilities"].is_array() {
        return Err(eyre!("NVD JSON has no vulnerabilities array"));
    }
    Ok(CurrentData {
        arch_advisories,
        osv_records,
        nvd_records: vec![nvd],
    })
}

/// Converts a hotfix package to the existing package matcher input.
fn package_value(package: &HotfixPackage) -> Package {
    Package {
        name: package.name.clone(),
        version: package.version.clone(),
        source: package.source.clone(),
        ..Default::default()
    }
}

/// Builds an advisory input for one inventory snapshot.
fn advisory_inputs(packages: &[HotfixPackage], current: &CurrentData) -> AdvisoryInputs {
    AdvisoryInputs {
        packages: packages.iter().map(package_value).collect(),
        arch_advisories: current.arch_advisories.clone(),
        osv_records: current.osv_records.clone(),
        nvd_records: current.nvd_records.clone(),
        unavailable_sources: Default::default(),
    }
}

/// Returns package artifact identity and provenance.
fn package_artifact(package: &HotfixPackage) -> Value {
    json!({
        "type": "package",
        "name": package.name,
        "version": package.version,
        "source": package.source,
        "repository": package.repository,
        "digest": package.digest,
        "layer": package.layer,
    })
}

/// Adds artifact, provenance, and fixed-version metadata to normalized findings.
fn enrich_report(mut report: Value, packages: &[HotfixPackage]) -> Value {
    if let Some(findings) = report["findings"].as_array_mut() {
        for finding in findings {
            let package = packages.iter().find(|package| {
                package.name == finding["package"].as_str().unwrap_or_default()
                    && package.version == finding["installed_version"].as_str().unwrap_or_default()
                    && package.source == finding["package_source"].as_str().unwrap_or_default()
            });
            let Some(package) = package else {
                continue;
            };
            let provenance_status =
                if package.repository != "unknown" && package.digest.starts_with("sha256:") {
                    "known"
                } else {
                    "unknown"
                };
            finding["artifact"] = package_artifact(package);
            finding["repository"] = json!(package.repository);
            finding["digest"] = json!(package.digest);
            finding["layer"] = json!(package.layer);
            finding["maintainer"] = json!(package.maintainer);
            finding["contribution_channel"] = json!(package.contribution_channel);
            finding["provenance"] = json!({
                "status": provenance_status,
                "maintainer": package.maintainer,
                "contribution_channel": package.contribution_channel,
            });
            let fixed_version = finding["fix"]["fixed_version"]
                .as_str()
                .unwrap_or("none")
                .to_string();
            finding["fixed_version"] = json!(fixed_version);
        }
    }
    report
}

/// Returns whether both current Arch and OSV sources were available for rescanning.
fn current_data_available(report: &Value) -> bool {
    let Some(sources) = report["sources"].as_array() else {
        return false;
    };
    ["Arch Security Tracker", "OSV"].iter().all(|name| {
        sources.iter().any(|source| {
            source["source"].as_str() == Some(*name)
                && source["status"].as_str() == Some("available")
        })
    })
}

/// Rescans before/after inventories and verifies closure only from current evidence.
fn verify_hotfix(
    section: &str,
    package_name: &str,
    before_packages: &[HotfixPackage],
    after_packages: &[HotfixPackage],
    current: &CurrentData,
    hotfix_version: &str,
) -> Result<Value> {
    if !matches!(section, "arch" | "omarchy") {
        return Err(eyre!("package section must be arch or omarchy"));
    }
    if package_name.is_empty() || hotfix_version.is_empty() {
        return Err(eyre!("package name and hotfix version are required"));
    }
    let before_report = enrich_report(
        match_advisories(section, &advisory_inputs(before_packages, current)),
        before_packages,
    );
    let after_report = enrich_report(
        match_advisories(section, &advisory_inputs(after_packages, current)),
        after_packages,
    );
    let target_before: Vec<&HotfixPackage> = before_packages
        .iter()
        .filter(|package| package.name == package_name && package.source == section)
        .collect();
    let target_after: Vec<&HotfixPackage> = after_packages
        .iter()
        .filter(|package| package.name == package_name && package.source == section)
        .collect();
    let before_versions: BTreeSet<&str> = target_before
        .iter()
        .map(|package| package.version.as_str())
        .collect();
    let hotfix_present = target_after
        .iter()
        .any(|package| package.version == hotfix_version);
    let old_version_absent = !target_after
        .iter()
        .any(|package| before_versions.contains(package.version.as_str()));
    let current_available =
        current_data_available(&before_report) && current_data_available(&after_report);
    let before_findings: Vec<&Value> = before_report["findings"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|finding| {
            finding["package"].as_str() == Some(package_name)
                && finding["package_source"].as_str() == Some(section)
        })
        .collect();
    if before_findings.len() > MAX_COMPARISONS {
        return Err(eyre!("hotfix comparison limit {MAX_COMPARISONS} exceeded"));
    }
    let after_findings: Vec<&Value> = after_report["findings"]
        .as_array()
        .into_iter()
        .flatten()
        .collect();
    let after_version = target_after
        .first()
        .map(|package| package.version.as_str())
        .unwrap_or("absent");
    let mut comparisons = Vec::new();
    for before in before_findings {
        let cve = before["cve"].as_str().unwrap_or_default();
        let cleared = !after_findings.iter().any(|after| {
            after["cve"].as_str() == Some(cve)
                && after["package"].as_str() == Some(package_name)
                && after["package_source"].as_str() == Some(section)
        });
        let closed = cleared && hotfix_present && old_version_absent && current_available;
        comparisons.push(json!({
            "cve": cve,
            "advisory": before["url"],
            "package": package_name,
            "source": before["package_source"],
            "severity": before["severity"],
            "fixed_version": before["fixed_version"],
            "before_version": before["installed_version"],
            "after_version": after_version,
            "before_status": "open",
            "after_status": if closed { "closed" } else { "open" },
            "status": if closed { "closed" } else { "open" },
            "before_artifact": before["artifact"],
            "after_artifact": target_after.first().map(|package| package_artifact(package)).unwrap_or(json!("absent")),
            "provenance": before["provenance"],
        }));
    }
    comparisons.sort_by_key(|comparison| {
        (
            comparison["cve"].as_str().unwrap_or_default().to_string(),
            comparison["package"]
                .as_str()
                .unwrap_or_default()
                .to_string(),
        )
    });
    let closed_count = comparisons
        .iter()
        .filter(|comparison| comparison["status"] == "closed")
        .count();
    let verified = !comparisons.is_empty()
        && closed_count == comparisons.len()
        && hotfix_present
        && old_version_absent
        && current_available;
    let reason = if verified {
        "hotfix version present, old version absent, and current rescan cleared all target findings"
    } else if comparisons.is_empty() {
        "no before target finding; closure not verified"
    } else if !hotfix_present {
        "hotfix version is not present in the after artifact"
    } else if !old_version_absent {
        "old vulnerable version remains in the after artifact"
    } else if !current_available {
        "current Arch or OSV data is unavailable"
    } else {
        "after rescan still contains target findings"
    };
    Ok(json!({
        "schema": "nanoswarm.hotfix-rescan.v1",
        "section": section,
        "package": package_name,
        "hotfix_version": hotfix_version,
        "verification": {
            "status": if verified { "verified" } else { "open" },
            "hotfix_version_present": hotfix_present,
            "old_version_absent": old_version_absent,
            "current_data_available": current_available,
            "closed_findings": closed_count,
            "open_findings": comparisons.len() - closed_count,
            "reason": reason,
        },
        "artifacts": {
            "before": target_before.iter().map(|package| package_artifact(package)).collect::<Vec<_>>(),
            "after": target_after.iter().map(|package| package_artifact(package)).collect::<Vec<_>>(),
        },
        "comparisons": comparisons,
        "before": before_report,
        "after": after_report,
    }))
}

/// Writes bounded JSON beneath the selected output directory.
fn write_json(path: &Path, value: &Value) -> Result<()> {
    let pretty = serde_json::to_string_pretty(value)
        .map_err(|error| eyre!("serialize {}: {error}", path.display()))?;
    if pretty.len() > MAX_REPORT_BYTES {
        return Err(eyre!(
            "report {}: exceeds {MAX_REPORT_BYTES} bytes",
            path.display()
        ));
    }
    fs::write(path, pretty).map_err(|error| eyre!("write {}: {error}", path.display()))
}

/// Rescans both snapshots and writes normalized, actionable, and comparison reports.
pub fn write_hotfix_report(request: HotfixRequest) -> Result<()> {
    let before_packages = parse_packages(Path::new(&request.before_path))?;
    let after_packages = parse_packages(Path::new(&request.after_path))?;
    let current = load_current_data(&request.tracker_path, &request.osv_path, &request.nvd_path)?;
    let mut report = verify_hotfix(
        &request.section,
        &request.package_name,
        &before_packages,
        &after_packages,
        &current,
        &request.hotfix_version,
    )?;
    report["current_data"] = json!({
        "arch_tracker": request.tracker_path,
        "osv": request.osv_path,
        "nvd": request.nvd_path,
    });
    let output = Path::new(&request.output_dir);
    fs::create_dir_all(output).map_err(|error| eyre!("create {}: {error}", output.display()))?;
    let before_normalized = output.join("before.json");
    let after_normalized = output.join("after.json");
    write_json(&before_normalized, &report["before"])?;
    write_json(&after_normalized, &report["after"])?;
    write_actionable_report(
        &[before_normalized],
        &output.join("before-actionable.json").to_string_lossy(),
    )?;
    write_actionable_report(
        &[after_normalized],
        &output.join("after-actionable.json").to_string_lossy(),
    )?;
    write_json(&output.join("hotfix-rescan.json"), &report)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Creates a made-up package inventory entry with provenance.
    fn package(version: &str, digest: &str) -> HotfixPackage {
        HotfixPackage {
            name: "openssl".into(),
            version: version.into(),
            source: "arch".into(),
            repository: "example/openssl".into(),
            digest: digest.into(),
            layer: "example/base".into(),
            maintainer: "Example Maintainer".into(),
            contribution_channel: "https://example.test/contribute".into(),
        }
    }

    /// Creates current made-up Arch and OSV data with a fixed hotfix version.
    fn current_data() -> CurrentData {
        CurrentData {
            arch_advisories: vec![ArchAdvisory {
                name: "CVE-2026-0001".into(),
                packages: vec!["openssl".into()],
                severity: "high".into(),
                status: "affected".into(),
                fixed_version: Some("3.0.1-1".into()),
                issues: vec![],
            }],
            osv_records: vec![json!({
                "id": "CVE-2026-0001",
                "database_specific": {"severity": "HIGH"},
                "affected": [{
                    "package": {"name": "openssl", "ecosystem": "Arch"},
                    "ranges": [{"events": [{"introduced": "0"}, {"fixed": "3.0.1-1"}]}]
                }]
            })],
            nvd_records: vec![],
        }
    }

    /// Older packages verify a CVE before the hotfix and closure after the hotfix.
    #[test]
    fn older_package_hotfix_verifies_closure() {
        let before = vec![package("3.0.0-1", "sha256:old")];
        let after = vec![package("3.0.1-1", "sha256:new")];
        let report = verify_hotfix(
            "arch",
            "openssl",
            &before,
            &after,
            &current_data(),
            "3.0.1-1",
        )
        .unwrap();
        assert_eq!(report["verification"]["status"], "verified");
        assert_eq!(report["verification"]["hotfix_version_present"], true);
        assert_eq!(report["verification"]["old_version_absent"], true);
        assert_eq!(report["verification"]["current_data_available"], true);
        assert_eq!(report["before"]["findings"].as_array().unwrap().len(), 1);
        assert!(report["after"]["findings"].as_array().unwrap().is_empty());
        assert_eq!(report["artifacts"]["after"][0]["version"], "3.0.1-1");
        let comparisons = report["comparisons"].as_array().unwrap();
        assert_eq!(comparisons.len(), 1);
        assert_eq!(comparisons[0]["status"], "closed");
        for key in [
            "cve",
            "advisory",
            "severity",
            "fixed_version",
            "source",
            "provenance",
        ] {
            assert!(
                !comparisons[0][key].is_null(),
                "missing comparison metadata: {key}"
            );
        }
    }

    /// An old after version remains open despite a merged patch claim.
    #[test]
    fn old_after_version_stays_open() {
        let before = vec![package("3.0.0-1", "sha256:old")];
        let after = vec![package("3.0.0-1", "sha256:old")];
        let report = verify_hotfix(
            "arch",
            "openssl",
            &before,
            &after,
            &current_data(),
            "3.0.1-1",
        )
        .unwrap();
        assert_eq!(report["verification"]["status"], "open");
        assert_eq!(report["verification"]["hotfix_version_present"], false);
        assert_eq!(report["verification"]["old_version_absent"], false);
        assert_eq!(report["comparisons"][0]["status"], "open");
    }

    /// A different after version does not confirm the requested hotfix.
    #[test]
    fn missing_hotfix_version_stays_open() {
        let before = vec![package("3.0.0-1", "sha256:old")];
        let after = vec![package("3.0.2-1", "sha256:new")];
        let report = verify_hotfix(
            "arch",
            "openssl",
            &before,
            &after,
            &current_data(),
            "3.0.1-1",
        )
        .unwrap();
        assert_eq!(report["verification"]["status"], "open");
        assert_eq!(report["verification"]["hotfix_version_present"], false);
        assert_eq!(report["verification"]["old_version_absent"], true);
        assert_eq!(report["comparisons"][0]["status"], "open");
    }

    /// Missing current data cannot verify closure.
    #[test]
    fn missing_current_data_stays_open() {
        let before = vec![package("3.0.0-1", "sha256:old")];
        let after = vec![package("3.0.1-1", "sha256:new")];
        let empty = CurrentData {
            arch_advisories: vec![],
            osv_records: vec![],
            nvd_records: vec![],
        };
        let report = verify_hotfix("arch", "openssl", &before, &after, &empty, "3.0.1-1").unwrap();
        assert_eq!(report["verification"]["status"], "open");
        assert_eq!(report["verification"]["current_data_available"], false);
    }
}
