//! Package advisory matching across Arch, OSV, and NVD data.

use crate::packages::{
    ArchAdvisory, Package, arch_version_less, enumerate_arch_packages, enumerate_omarchy_packages,
    parse_arch_tracker, scan_packages, valid_cve_identifier, validate_json_bounded,
};
use eyre::{Result, eyre};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};

const MAX_ERROR_CHARS: usize = 512;

/// Bounded inputs for one package advisory scan.
#[derive(Debug, Default)]
pub struct AdvisoryInputs {
    pub packages: Vec<Package>,
    pub arch_advisories: Vec<ArchAdvisory>,
    pub osv_records: Vec<Value>,
    pub nvd_records: Vec<Value>,
    pub unavailable_sources: BTreeMap<String, String>,
}

/// A matched OSV range and its published fixed version, when available.
struct OsvMatch {
    fixed_version: Option<String>,
}

/// Reads bounded JSON from an explicit local path.
pub(crate) fn read_json(path: &Path) -> Result<Value> {
    let text =
        fs::read_to_string(path).map_err(|error| eyre!("read {}: {error}", path.display()))?;
    let value: Value =
        serde_json::from_str(&text).map_err(|error| eyre!("parse {}: {error}", path.display()))?;
    validate_json_bounded(&value)?;
    Ok(value)
}

/// Bounds an error string written into a report.
fn bounded_error(text: &str) -> String {
    text.chars().take(MAX_ERROR_CHARS).collect()
}

/// Normalizes advisory severity to the report's stable labels.
fn normalize_severity(text: &str) -> String {
    match text.to_ascii_lowercase().as_str() {
        "critical" => "critical".into(),
        "high" => "high".into(),
        "medium" => "medium".into(),
        "low" => "low".into(),
        _ => "unknown".into(),
    }
}

/// Converts a CVSS base score to a normalized severity label.
fn severity_from_score(score: f64) -> String {
    if score >= 9.0 {
        "critical".into()
    } else if score >= 7.0 {
        "high".into()
    } else if score >= 4.0 {
        "medium".into()
    } else {
        "low".into()
    }
}

/// Parses the numeric component of a CVSS vector string.
fn cvss_score(text: &str) -> Option<f64> {
    text.rsplit('/').next()?.parse().ok()
}

/// Extracts OSV severity from database metadata or CVSS vectors.
pub(crate) fn osv_severity(record: &Value) -> String {
    if let Some(severity) = record["database_specific"]["severity"].as_str() {
        let normalized = normalize_severity(severity);
        if normalized != "unknown" {
            return normalized;
        }
    }
    if let Some(values) = record["severity"].as_array() {
        for value in values {
            if let Some(score) = value["score"].as_str().and_then(cvss_score) {
                return severity_from_score(score);
            }
        }
    }
    "unknown".into()
}

/// Extracts NVD severity from the first available CVSS metric.
fn nvd_severity(cve: &Value) -> String {
    for key in ["cvssMetricV31", "cvssMetricV30", "cvssMetricV2"] {
        if let Some(metric) = cve["metrics"][key]
            .as_array()
            .and_then(|values| values.first())
        {
            let data = &metric["cvssData"];
            let normalized = normalize_severity(data["baseSeverity"].as_str().unwrap_or_default());
            if normalized != "unknown" {
                return normalized;
            }
            if let Some(score) = data["baseScore"].as_f64() {
                return severity_from_score(score);
            }
        }
    }
    "unknown".into()
}

/// Returns a safe advisory identifier from an OSV record or its aliases.
fn osv_identifier(record: &Value) -> Option<String> {
    if let Some(id) = record["id"].as_str()
        && valid_cve_identifier(id)
    {
        return Some(id.to_string());
    }
    record["aliases"].as_array()?.iter().find_map(|alias| {
        alias
            .as_str()
            .filter(|id| valid_cve_identifier(id))
            .map(str::to_string)
    })
}

/// Returns whether an OSV ecosystem applies to the package source.
fn ecosystem_matches(package: &Package, affected: &Value) -> bool {
    let ecosystem = affected["package"]["ecosystem"]
        .as_str()
        .unwrap_or_default()
        .to_ascii_lowercase();
    match package.source.as_str() {
        "arch" => ecosystem.contains("arch"),
        "omarchy" => ecosystem.contains("omarchy"),
        _ => false,
    }
}

/// Matches an installed package against an OSV affected version range.
fn osv_match(package: &Package, record: &Value) -> Option<OsvMatch> {
    for affected in record["affected"].as_array()? {
        if affected["package"]["name"].as_str() != Some(package.name.as_str())
            || !ecosystem_matches(package, affected)
        {
            continue;
        }
        for range in affected["ranges"].as_array()? {
            let mut introduced = None;
            let mut fixed = None;
            let mut last_affected = None;
            for event in range["events"].as_array()? {
                if let Some(version) = event["introduced"].as_str() {
                    introduced = Some(version);
                }
                if let Some(version) = event["fixed"].as_str() {
                    fixed = Some(version);
                }
                if let Some(version) = event["last_affected"].as_str() {
                    last_affected = Some(version);
                }
            }
            let introduced_ok = introduced
                .map(|version| !arch_version_less(&package.version, version))
                .unwrap_or(true);
            let fixed_ok = fixed
                .map(|version| arch_version_less(&package.version, version))
                .unwrap_or(true);
            let last_ok = last_affected
                .map(|version| !arch_version_less(version, &package.version))
                .unwrap_or(true);
            if introduced_ok && fixed_ok && last_ok {
                return Some(OsvMatch {
                    fixed_version: fixed.map(str::to_string),
                });
            }
        }
    }
    None
}

/// Normalizes one finding with package origin and advisory source kept separate.
fn finding_value(
    package: &Package,
    cve: &str,
    severity: &str,
    fixed_version: Option<&str>,
    source: &str,
    url: &str,
) -> Value {
    let fix = match fixed_version {
        Some(version) => json!({"status": "available", "fixed_version": version}),
        None => json!({"status": "none", "reason": "no fixed version published"}),
    };
    json!({
        "cve": cve,
        "package": package.name,
        "installed_version": package.version,
        "package_source": package.source,
        "severity": normalize_severity(severity),
        "fix": fix,
        "url": url,
        "source": source,
    })
}

/// Returns a stable severity rank for report ordering.
fn severity_rank(severity: &str) -> u8 {
    match normalize_severity(severity).as_str() {
        "critical" => 0,
        "high" => 1,
        "medium" => 2,
        "low" => 3,
        _ => 4,
    }
}

/// Builds explicit source statuses, including unavailable version-matching data.
fn source_statuses(inputs: &AdvisoryInputs) -> Vec<Value> {
    let mut sources = Vec::new();
    for (source, empty) in [
        ("Arch Security Tracker", inputs.arch_advisories.is_empty()),
        ("OSV", inputs.osv_records.is_empty()),
    ] {
        if let Some(reason) = inputs.unavailable_sources.get(source) {
            sources.push(json!({"source": source, "status": "unavailable", "reason": reason}));
        } else if empty {
            sources.push(json!({
                "source": source,
                "status": "unavailable",
                "reason": "no records supplied",
            }));
        } else {
            sources.push(json!({"source": source, "status": "available"}));
        }
    }
    let nvd_reason = inputs
        .unavailable_sources
        .get("NVD")
        .cloned()
        .unwrap_or_else(|| {
            if inputs.nvd_records.is_empty() {
                "no NVD records supplied; package-version matching unavailable".into()
            } else {
                "NVD package-version matching unavailable; CVE detail enrichment only".into()
            }
        });
    sources.push(json!({"source": "NVD", "status": "unavailable", "reason": nvd_reason}));
    if inputs.packages.is_empty()
        && !inputs
            .unavailable_sources
            .contains_key("Installed packages")
    {
        sources.push(json!({
            "source": "Installed packages",
            "status": "unavailable",
            "reason": "no installed packages supplied",
        }));
    }
    for (source, reason) in &inputs.unavailable_sources {
        if !matches!(source.as_str(), "Arch Security Tracker" | "OSV" | "NVD") {
            sources.push(json!({"source": source, "status": "unavailable", "reason": reason}));
        }
    }
    sources
}

/// Matches package versions against Arch and OSV advisories and enriches CVEs with NVD data.
pub fn match_advisories(section: &str, inputs: &AdvisoryInputs) -> Value {
    let nvd_details = nvd_details(&inputs.nvd_records);
    let (arch_findings, _) = scan_packages(&inputs.packages, &inputs.arch_advisories);
    let mut findings: BTreeMap<(String, String, String), Value> = BTreeMap::new();

    for finding in arch_findings {
        let package = &finding.package;
        let cve = finding.cve.clone();
        let url = format!("https://nvd.nist.gov/vuln/{cve}");
        let value = finding_value(
            package,
            &cve,
            &finding.severity,
            finding.fixed_version.as_deref(),
            "Arch Security Tracker",
            &url,
        );
        findings.insert((package.source.clone(), package.name.clone(), cve), value);
    }

    for record in &inputs.osv_records {
        let Some(identifier) = osv_identifier(record) else {
            continue;
        };
        let severity = osv_severity(record);
        let url = format!("https://api.osv.dev/v1/vulns/{identifier}");
        for package in &inputs.packages {
            let Some(matched) = osv_match(package, record) else {
                continue;
            };
            let value = finding_value(
                package,
                &identifier,
                &severity,
                matched.fixed_version.as_deref(),
                "OSV",
                &url,
            );
            findings.insert(
                (
                    package.source.clone(),
                    package.name.clone(),
                    identifier.clone(),
                ),
                value,
            );
        }
    }

    for ((_, _, cve), finding) in &mut findings {
        if let Some((severity, url)) = nvd_details.get(cve) {
            finding["severity"] = json!(severity);
            finding["url"] = json!(url);
        }
    }

    let matched_packages: BTreeSet<(String, String)> = findings
        .keys()
        .map(|(source, package, _)| (source.clone(), package.clone()))
        .collect();
    let mut finding_values: Vec<Value> = findings.into_values().collect();
    finding_values.sort_by_key(|finding| {
        (
            severity_rank(finding["severity"].as_str().unwrap_or_default()),
            finding["package"].as_str().unwrap_or_default().to_string(),
            finding["cve"].as_str().unwrap_or_default().to_string(),
        )
    });

    let uncovered: Vec<Value> = inputs
        .packages
        .iter()
        .filter(|package| {
            !matched_packages.contains(&(package.source.clone(), package.name.clone()))
        })
        .map(|package| {
            json!({
                "package": package.name,
                "installed_version": package.version,
                "status": "uncovered",
                "source": package.source,
                "reason": "no matching advisory",
            })
        })
        .collect();

    json!({
        "schema": "nanoswarm.cve-report.v1",
        "section": section,
        "sources": source_statuses(inputs),
        "findings": finding_values,
        "uncovered": uncovered,
    })
}

/// Extracts NVD CVE identifiers, severities, and advisory URLs.
fn nvd_details(records: &[Value]) -> BTreeMap<String, (String, String)> {
    let mut details = BTreeMap::new();
    for record in records {
        for vulnerability in record["vulnerabilities"].as_array().into_iter().flatten() {
            let cve = &vulnerability["cve"];
            let Some(identifier) = cve["id"].as_str() else {
                continue;
            };
            if !valid_cve_identifier(identifier) {
                continue;
            }
            let severity = nvd_severity(cve);
            let url = format!("https://nvd.nist.gov/vuln/{identifier}");
            details.insert(identifier.to_string(), (severity, url));
        }
    }
    details
}

/// Reads local advisory fixtures and writes a normalized package report.
pub fn write_advisory_report(
    section: &str,
    tracker_path: &str,
    osv_path: &str,
    nvd_path: &str,
    output_path: &str,
) -> Result<()> {
    if !matches!(section, "arch" | "omarchy") {
        return Err(eyre!("package section must be arch or omarchy"));
    }
    let mut inputs = AdvisoryInputs::default();
    let packages = if section == "arch" {
        enumerate_arch_packages()
    } else {
        enumerate_omarchy_packages()
    };
    match packages {
        Ok(packages) => inputs.packages = packages,
        Err(error) => {
            inputs.unavailable_sources.insert(
                "Installed packages".into(),
                bounded_error(&error.to_string()),
            );
        }
    }

    match read_json(Path::new(tracker_path))
        .and_then(|value| parse_arch_tracker(&value.to_string()))
    {
        Ok(advisories) => inputs.arch_advisories = advisories,
        Err(error) => {
            inputs.unavailable_sources.insert(
                "Arch Security Tracker".into(),
                bounded_error(&error.to_string()),
            );
        }
    }
    match read_json(Path::new(osv_path)).and_then(|value| {
        value
            .as_array()
            .cloned()
            .ok_or_else(|| eyre!("OSV JSON must be an array"))
    }) {
        Ok(records) => inputs.osv_records = records,
        Err(error) => {
            inputs
                .unavailable_sources
                .insert("OSV".into(), bounded_error(&error.to_string()));
        }
    }
    match read_json(Path::new(nvd_path)) {
        Ok(record) if record["vulnerabilities"].is_array() => inputs.nvd_records = vec![record],
        Ok(_) => {
            inputs
                .unavailable_sources
                .insert("NVD".into(), "NVD JSON has no vulnerabilities array".into());
        }
        Err(error) => {
            inputs
                .unavailable_sources
                .insert("NVD".into(), bounded_error(&error.to_string()));
        }
    }

    let report = match_advisories(section, &inputs);
    let pretty = serde_json::to_string_pretty(&report)
        .map_err(|error| eyre!("serialize advisory report: {error}"))?;
    fs::write(output_path, pretty).map_err(|error| eyre!("write {output_path}: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Arch version comparison follows epoch, numeric runs, and package release semantics.
    #[test]
    fn arch_version_semantics() {
        assert!(arch_version_less("1.9-1", "1.10-1"));
        assert!(arch_version_less("2.0-1", "1:2.0-1"));
        assert!(!arch_version_less("1.2-2", "1.2-1"));
        assert!(!arch_version_less("1.2-1", "1.2-1"));
    }

    /// Severity ordering and exact package filtering are covered with made-up Arch fixtures.
    #[test]
    fn severity_ordering_and_package_filtering() {
        let packages = vec![
            Package {
                name: "openssl".into(),
                version: "3.0.0-1".into(),
                source: "arch".into(),
                ..Default::default()
            },
            Package {
                name: "zlib".into(),
                version: "1.2-1".into(),
                source: "arch".into(),
                ..Default::default()
            },
        ];
        let advisories = vec![
            ArchAdvisory {
                name: "CVE-2026-0001".into(),
                packages: vec!["openssl".into()],
                severity: "high".into(),
                status: "affected".into(),
                fixed_version: Some("3.0.1-1".into()),
                issues: vec![],
            },
            ArchAdvisory {
                name: "CVE-2026-0002".into(),
                packages: vec!["openssl".into()],
                severity: "critical".into(),
                status: "affected".into(),
                fixed_version: None,
                issues: vec![],
            },
            ArchAdvisory {
                name: "CVE-2026-0003".into(),
                packages: vec!["zlib".into()],
                severity: "low".into(),
                status: "Not affected".into(),
                fixed_version: Some("1.2-1".into()),
                issues: vec![],
            },
        ];
        let inputs = AdvisoryInputs {
            packages,
            arch_advisories: advisories,
            ..AdvisoryInputs::default()
        };
        let report = match_advisories("arch", &inputs);
        let findings = report["findings"].as_array().unwrap();
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0]["severity"], "critical");
        assert_eq!(findings[1]["severity"], "high");
        assert!(
            findings
                .iter()
                .all(|finding| finding["package"] == "openssl")
        );
        assert_eq!(report["uncovered"].as_array().unwrap().len(), 1);
        assert_eq!(report["uncovered"][0]["package"], "zlib");
    }

    /// Made-up vulnerable Omarchy and Arch fixtures verify OSV/NVD detection.
    #[test]
    fn made_up_omarchy_and_arch_fixtures_detect_cves() {
        let packages = vec![
            Package {
                name: "example.plugin".into(),
                version: "1.0.0".into(),
                source: "omarchy".into(),
                ..Default::default()
            },
            Package {
                name: "openssl".into(),
                version: "3.0.0-1".into(),
                source: "arch".into(),
                ..Default::default()
            },
        ];
        let osv_records = vec![
            json!({
                "id": "CVE-2026-0003",
                "database_specific": {"severity": "HIGH"},
                "affected": [{
                    "package": {"name": "example.plugin", "ecosystem": "omarchy"},
                    "ranges": [{"events": [{"introduced": "0.9.0"}, {"fixed": "1.1.0"}]}]
                }]
            }),
            json!({
                "id": "CVE-2026-0004",
                "severity": [{"score": "CVSS:3.1/9.8"}],
                "affected": [{
                    "package": {"name": "openssl", "ecosystem": "arch"},
                    "ranges": [{"events": [{"introduced": "2.0-1"}, {"fixed": "3.0.1-1"}]}]
                }]
            }),
        ];
        let nvd_records = vec![json!({
            "vulnerabilities": [
                {"cve": {"id": "CVE-2026-0003", "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 7.5, "baseSeverity": "HIGH"}}]}}},
                {"cve": {"id": "CVE-2026-0004", "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}]}}}
            ]
        })];
        let inputs = AdvisoryInputs {
            packages,
            osv_records,
            nvd_records,
            ..AdvisoryInputs::default()
        };
        let report = match_advisories("packages", &inputs);
        let findings = report["findings"].as_array().unwrap();
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0]["cve"], "CVE-2026-0004");
        assert_eq!(findings[0]["severity"], "critical");
        assert_eq!(findings[0]["fix"]["fixed_version"], "3.0.1-1");
        assert_eq!(findings[1]["cve"], "CVE-2026-0003");
        assert_eq!(findings[1]["severity"], "high");
        assert_eq!(findings[1]["fix"]["fixed_version"], "1.1.0");
        assert!(findings.iter().all(|finding| finding["source"] == "OSV"));
        assert!(findings.iter().all(|finding| {
            finding["url"]
                .as_str()
                .is_some_and(|url| url.starts_with("https://nvd.nist.gov/"))
        }));
        assert!(
            findings
                .iter()
                .any(|finding| finding["package_source"] == "omarchy")
        );
        assert!(
            findings
                .iter()
                .any(|finding| finding["package_source"] == "arch")
        );
    }

    /// Missing and detail-only sources are explicit rather than treated as safe.
    #[test]
    fn unavailable_sources_are_explicit() {
        let packages = vec![Package {
            name: "openssl".into(),
            version: "3.0.0-1".into(),
            source: "arch".into(),
            ..Default::default()
        }];
        let mut unavailable_sources = BTreeMap::new();
        unavailable_sources.insert("OSV".into(), "missing OSV fixture".into());
        let inputs = AdvisoryInputs {
            packages,
            unavailable_sources,
            ..AdvisoryInputs::default()
        };
        let report = match_advisories("arch", &inputs);
        let sources = report["sources"].as_array().unwrap();
        assert!(
            sources
                .iter()
                .any(|source| source["source"] == "OSV" && source["status"] == "unavailable")
        );
        assert!(
            sources
                .iter()
                .any(|source| source["source"] == "NVD" && source["status"] == "unavailable")
        );
        assert!(
            sources
                .iter()
                .any(|source| source["source"] == "Arch Security Tracker"
                    && source["status"] == "unavailable")
        );
        assert_eq!(report["uncovered"].as_array().unwrap().len(), 1);
    }
}
