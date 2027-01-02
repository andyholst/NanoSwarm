//! Package, advisory, and normalized CVE report handling.

use crate::provenance::{Provenance, parse_pacman_provenance, parse_plugin_provenance};
use eyre::{Result, eyre};
use serde_json::{Value, json};
use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

pub(crate) const MAX_JSON_BYTES: usize = 2 * 1024 * 1024;
pub(crate) const MAX_JSON_ITEMS: usize = 4096;
pub(crate) const MAX_STRING_CHARS: usize = 4096;
pub(crate) const MAX_IDENTIFIER_CHARS: usize = 64;
pub(crate) const MAX_TIMESTAMP_CHARS: usize = 64;
const OMARCHY_AGENT_CLI: &str = "/usr/share/omarchy/bin/omarchy";
const OMARCHY_AGENT_SHA256: &str =
    "40b9a78de09c1d9769fff5c29d9218a72c7cbf92e8ad1143aac611d6c1dd0d3d";

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Package {
    pub name: String,
    pub version: String,
    pub source: String,
    pub provenance: Provenance,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PackageFinding {
    pub package: Package,
    pub cve: String,
    pub severity: String,
    pub fixed_version: Option<String>,
    pub source: String,
}

#[derive(Clone, Debug)]
pub struct ArchAdvisory {
    pub name: String,
    pub packages: Vec<String>,
    pub severity: String,
    pub status: String,
    pub fixed_version: Option<String>,
    pub issues: Vec<String>,
}

pub fn parse_arch_tracker(text: &str) -> Result<Vec<ArchAdvisory>> {
    let value: Value =
        serde_json::from_str(text).map_err(|error| eyre!("invalid Arch tracker JSON: {error}"))?;
    let entries = value
        .as_array()
        .ok_or_else(|| eyre!("Arch tracker JSON must be an array"))?;
    let mut advisories = Vec::new();
    for entry in entries {
        let packages = entry["packages"]
            .as_array()
            .ok_or_else(|| eyre!("Arch tracker entry has no packages array"))?
            .iter()
            .map(|value| value.as_str().unwrap_or_default().to_string())
            .collect();
        let issues = entry["issues"]
            .as_array()
            .map(|values| {
                values
                    .iter()
                    .map(|value| value.as_str().unwrap_or_default().to_string())
                    .collect()
            })
            .unwrap_or_default();
        advisories.push(ArchAdvisory {
            name: entry["name"].as_str().unwrap_or_default().to_string(),
            packages,
            severity: entry["severity"].as_str().unwrap_or("Unknown").to_string(),
            status: entry["status"].as_str().unwrap_or("Unknown").to_string(),
            fixed_version: entry["fixed"].as_str().map(str::to_string),
            issues,
        });
    }
    Ok(advisories)
}

/// Compares Arch version strings closely enough for tracker fixed-version checks.
/// Numeric runs are compared numerically and alphabetic runs lexicographically.
pub fn arch_version_less(left: &str, right: &str) -> bool {
    compare_arch_versions(left, right) == Ordering::Less
}

fn compare_arch_versions(left: &str, right: &str) -> Ordering {
    let (left_epoch, left_rest) = split_epoch(left);
    let (right_epoch, right_rest) = split_epoch(right);
    let epoch_order = left_epoch.cmp(&right_epoch);
    if epoch_order != Ordering::Equal {
        return epoch_order;
    }
    let (left_upstream, left_pkgrel) = split_pkgrel(left_rest);
    let (right_upstream, right_pkgrel) = split_pkgrel(right_rest);
    let upstream_order = compare_version_segment(left_upstream, right_upstream);
    if upstream_order != Ordering::Equal {
        return upstream_order;
    }
    compare_version_segment(left_pkgrel, right_pkgrel)
}

fn split_epoch(version: &str) -> (u64, &str) {
    if let Some((epoch, rest)) = version.split_once(':') {
        (epoch.parse().unwrap_or(0), rest)
    } else {
        (0, version)
    }
}

fn split_pkgrel(version: &str) -> (&str, &str) {
    if let Some(index) = version.rfind('-') {
        (&version[..index], &version[index + 1..])
    } else {
        (version, "0")
    }
}

fn compare_version_segment(left: &str, right: &str) -> Ordering {
    let left_chars: Vec<char> = left.chars().collect();
    let right_chars: Vec<char> = right.chars().collect();
    let (mut i, mut j) = (0, 0);
    while i < left_chars.len() && j < right_chars.len() {
        let left_digit = left_chars[i].is_ascii_digit();
        let right_digit = right_chars[j].is_ascii_digit();
        if left_digit != right_digit {
            return if left_digit {
                Ordering::Greater
            } else {
                Ordering::Less
            };
        }
        let left_end = run_end(&left_chars, i, left_digit);
        let right_end = run_end(&right_chars, j, right_digit);
        let left_run: String = left_chars[i..left_end].iter().collect();
        let right_run: String = right_chars[j..right_end].iter().collect();
        let order = if left_digit {
            compare_numeric_run(&left_run, &right_run)
        } else {
            left_run.cmp(&right_run)
        };
        if order != Ordering::Equal {
            return order;
        }
        i = left_end;
        j = right_end;
    }
    if i < left_chars.len() {
        return if left_chars[i].is_ascii_digit() {
            Ordering::Greater
        } else {
            Ordering::Less
        };
    }
    if j < right_chars.len() {
        return if right_chars[j].is_ascii_digit() {
            Ordering::Less
        } else {
            Ordering::Greater
        };
    }
    Ordering::Equal
}

fn run_end(chars: &[char], start: usize, digit: bool) -> usize {
    let mut end = start;
    while end < chars.len() && chars[end].is_ascii_digit() == digit {
        end += 1;
    }
    end
}

fn compare_numeric_run(left: &str, right: &str) -> Ordering {
    let left = left.trim_start_matches('0');
    let right = right.trim_start_matches('0');
    left.len().cmp(&right.len()).then_with(|| left.cmp(right))
}

pub fn scan_packages(
    packages: &[Package],
    advisories: &[ArchAdvisory],
) -> (Vec<PackageFinding>, Vec<Package>) {
    let mut findings = Vec::new();
    let mut uncovered = Vec::new();
    for package in packages {
        let mut matched = false;
        for advisory in advisories {
            if advisory.status == "Not affected" || !advisory.packages.contains(&package.name) {
                continue;
            }
            if let Some(fixed) = &advisory.fixed_version
                && !arch_version_less(&package.version, fixed)
            {
                continue;
            }
            matched = true;
            let cves = if advisory.issues.is_empty() {
                vec![advisory.name.clone()]
            } else {
                advisory.issues.clone()
            };
            for cve in cves {
                findings.push(PackageFinding {
                    package: package.clone(),
                    cve,
                    severity: advisory.severity.clone(),
                    fixed_version: advisory.fixed_version.clone(),
                    source: package.source.clone(),
                });
            }
        }
        if !matched {
            uncovered.push(package.clone());
        }
    }
    (findings, uncovered)
}

/// Parses the name and version fields from a pacman `desc` file.
fn parse_pacman_desc(text: &str) -> Option<(String, String)> {
    let mut section = "";
    let mut name = None;
    let mut version = None;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('%') && line.ends_with('%') {
            section = line;
            continue;
        }
        if line.is_empty() {
            continue;
        }
        if section == "%NAME%" && name.is_none() {
            name = Some(line.to_string());
        }
        if section == "%VERSION%" && version.is_none() {
            version = Some(line.to_string());
        }
        if name.is_some() && version.is_some() {
            break;
        }
    }
    Some((name?, version?))
}

/// Enumerates Arch packages directly from the pacman local database.
pub fn enumerate_arch_packages() -> Result<Vec<Package>> {
    let root = Path::new("/var/lib/pacman/local");
    let entries = fs::read_dir(root)
        .map_err(|error| eyre!("read Arch package database {}: {error}", root.display()))?;
    let mut packages = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|error| eyre!("read Arch package entry: {error}"))?;
        let desc = entry.path().join("desc");
        if !desc.is_file() {
            continue;
        }
        let text =
            fs::read_to_string(&desc).map_err(|error| eyre!("read {}: {error}", desc.display()))?;
        if let Some((name, version)) = parse_pacman_desc(&text) {
            packages.push(Package {
                name,
                version,
                source: "arch".into(),
                provenance: parse_pacman_provenance(&text),
            });
        }
    }
    packages.sort_by(|left, right| {
        left.name
            .cmp(&right.name)
            .then_with(|| left.version.cmp(&right.version))
    });
    Ok(packages)
}

/// Recursively reads plugin manifests without invoking the Omarchy CLI.
fn collect_plugin_packages(
    root: &Path,
    packages: &mut Vec<Package>,
    seen: &mut BTreeSet<String>,
) -> Result<()> {
    if !root.is_dir() {
        return Ok(());
    }
    for entry in fs::read_dir(root)
        .map_err(|error| eyre!("read plugin directory {}: {error}", root.display()))?
    {
        let entry = entry.map_err(|error| eyre!("read plugin entry: {error}"))?;
        let file_type = entry
            .file_type()
            .map_err(|error| eyre!("inspect plugin entry: {error}"))?;
        let path = entry.path();
        if file_type.is_dir() {
            collect_plugin_packages(&path, packages, seen)?;
            continue;
        }
        if !file_type.is_file() {
            continue;
        }
        let file_name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or_default();
        if file_name != "manifest.json" && !file_name.ends_with(".manifest.json") {
            continue;
        }
        let text =
            fs::read_to_string(&path).map_err(|error| eyre!("read {}: {error}", path.display()))?;
        let manifest: Value = serde_json::from_str(&text)
            .map_err(|error| eyre!("parse {}: {error}", path.display()))?;
        let id = manifest["id"].as_str().unwrap_or_default();
        if id.is_empty() || !seen.insert(id.to_string()) {
            continue;
        }
        let version = manifest["version"].as_str().unwrap_or("unknown");
        packages.push(Package {
            name: id.to_string(),
            version: version.to_string(),
            source: "omarchy".into(),
            provenance: parse_plugin_provenance(&manifest),
        });
    }
    Ok(())
}

/// Enumerates user and first-party Omarchy plugins from their manifests.
pub fn enumerate_omarchy_packages() -> Result<Vec<Package>> {
    let home = std::env::var("HOME").map_err(|error| eyre!("HOME is not set: {error}"))?;
    let mut packages = Vec::new();
    let mut seen = BTreeSet::new();
    collect_plugin_packages(
        &Path::new(&home).join(".config/omarchy/plugins"),
        &mut packages,
        &mut seen,
    )?;
    collect_plugin_packages(
        Path::new("/usr/share/omarchy/shell/plugins"),
        &mut packages,
        &mut seen,
    )?;
    packages.sort_by(|left, right| left.name.cmp(&right.name));
    Ok(packages)
}

/// Verifies that the Omarchy agent CLI matches its immutable digest pin.
pub(crate) fn verify_omarchy_agent_cli() -> Result<()> {
    let path = Path::new(OMARCHY_AGENT_CLI);
    let actual = crate::pins::sha256_file(path).map_err(|error| eyre!("{error}"))?;
    if actual != OMARCHY_AGENT_SHA256 {
        return Err(eyre!(
            "Omarchy agent CLI digest mismatch at {}: expected {OMARCHY_AGENT_SHA256}, got {actual}",
            path.display()
        ));
    }
    Ok(())
}

/// Returns whether an agent prompt is safe to pass as one CLI argument.
fn valid_agent_prompt(prompt: &str) -> bool {
    !prompt.trim().is_empty()
        && prompt.len() <= 4096
        && !prompt.starts_with('-')
        && !prompt.contains('\n')
        && !prompt.contains('\r')
}

/// Invokes the digest-pinned Omarchy agent CLI directly as a runtime fallback.
pub fn agent_prompt(prompt: &str) -> Result<()> {
    if !valid_agent_prompt(prompt) {
        return Err(eyre!("invalid agent prompt"));
    }
    verify_omarchy_agent_cli()?;
    let status = Command::new(OMARCHY_AGENT_CLI)
        .args(["agent", "prompt", prompt])
        .status()?;
    if !status.success() {
        return Err(eyre!("omarchy agent prompt failed"));
    }
    Ok(())
}

/// Returns normalized provenance with fixed source defaults where available.
fn provenance_for_package(package: &Package) -> Provenance {
    package
        .provenance
        .with_source_defaults(&package.source, &package.name)
}

pub fn normalized_package_report(
    section: &str,
    findings: &[PackageFinding],
    uncovered: &[Package],
) -> Value {
    let finding_values: Vec<Value> = findings
        .iter()
        .map(|finding| {
            let provenance = provenance_for_package(&finding.package);
            let provenance_json = provenance.to_json();
            let fix = match &finding.fixed_version {
                Some(version) => json!({
                    "status": "available",
                    "fixed_version": version,
                }),
                None => json!({
                    "status": "none",
                    "reason": "no fixed version published",
                }),
            };
            json!({
                "cve": finding.cve,
                "package": finding.package.name,
                "installed_version": finding.package.version,
                "severity": finding.severity,
                "status": "affected",
                "fix": fix,
                "url": format!("https://nvd.nist.gov/vuln/{}", finding.cve),
                "source": finding.source,
                "provenance": provenance_json,
                "maintainer": provenance.maintainer.clone(),
                "upstream_url": provenance.upstream_url.clone(),
                "repository_url": provenance.repository_url.clone(),
                "contribution_channel": provenance.contribution_channel.clone(),
                "sbom_provenance": provenance.sbom_provenance.clone(),
            })
        })
        .collect();
    let uncovered_values: Vec<Value> = uncovered
        .iter()
        .map(|package| {
            let provenance = provenance_for_package(package);
            let provenance_json = provenance.to_json();
            json!({
                "package": package.name,
                "installed_version": package.version,
                "status": "uncovered",
                "source": package.source,
                "reason": "no matching advisory",
                "provenance": provenance_json,
                "maintainer": provenance.maintainer.clone(),
                "upstream_url": provenance.upstream_url.clone(),
                "repository_url": provenance.repository_url.clone(),
                "contribution_channel": provenance.contribution_channel.clone(),
                "sbom_provenance": provenance.sbom_provenance.clone(),
            })
        })
        .collect();
    json!({
        "schema": "nanoswarm.cve-report.v1",
        "section": section,
        "findings": finding_values,
        "uncovered": uncovered_values,
    })
}

pub fn write_arch_report(tracker_path: &str, output_path: &str) -> Result<()> {
    let tracker = fs::read_to_string(tracker_path)
        .map_err(|error| eyre!("read Arch tracker {tracker_path}: {error}"))?;
    let advisories = parse_arch_tracker(&tracker)?;
    let packages = enumerate_arch_packages()?;
    let (findings, uncovered) = scan_packages(&packages, &advisories);
    let report = normalized_package_report("arch", &findings, &uncovered);
    let pretty = serde_json::to_string_pretty(&report)
        .map_err(|error| eyre!("serialize Arch report: {error}"))?;
    fs::write(output_path, pretty).map_err(|error| eyre!("write {output_path}: {error}"))
}

pub fn write_omarchy_report(tracker_path: &str, output_path: &str) -> Result<()> {
    let tracker = fs::read_to_string(tracker_path)
        .map_err(|error| eyre!("read Arch tracker {tracker_path}: {error}"))?;
    let advisories = parse_arch_tracker(&tracker)?;
    let packages = enumerate_omarchy_packages()?;
    let (findings, uncovered) = scan_packages(&packages, &advisories);
    let report = normalized_package_report("omarchy", &findings, &uncovered);
    let pretty = serde_json::to_string_pretty(&report)
        .map_err(|error| eyre!("serialize Omarchy report: {error}"))?;
    fs::write(output_path, pretty).map_err(|error| eyre!("write Omarchy report: {error}"))
}

pub fn list_cves(report_path: &str) -> Result<String> {
    let text = fs::read_to_string(report_path)
        .map_err(|error| eyre!("read CVE report {report_path}: {error}"))?;
    let value: Value =
        serde_json::from_str(&text).map_err(|error| eyre!("invalid CVE report JSON: {error}"))?;
    let mut lines = Vec::new();
    if let Some(findings) = value["findings"].as_array() {
        for finding in findings {
            let cve = finding["cve"].as_str().unwrap_or_default();
            let package = finding["package"].as_str().unwrap_or_default();
            let severity = finding["severity"].as_str().unwrap_or_default();
            let fix_status = finding["fix"]["status"].as_str().unwrap_or("unknown");
            let fixed_version = finding["fix"]["fixed_version"].as_str().unwrap_or("none");
            lines.push(format!(
                "{cve}|{package}|{severity}|{fix_status}|{fixed_version}"
            ));
        }
    }
    if let Some(uncovered) = value["uncovered"].as_array() {
        for entry in uncovered {
            let package = entry["package"].as_str().unwrap_or_default();
            lines.push(format!("uncovered|{package}|no matching advisory"));
        }
    }
    Ok(if lines.is_empty() {
        "No CVE findings.\n".into()
    } else {
        lines.join("\n") + "\n"
    })
}

pub fn cve_detail(report_path: &str, index: usize) -> Result<String> {
    let text = fs::read_to_string(report_path)
        .map_err(|error| eyre!("read CVE report {report_path}: {error}"))?;
    let value: Value =
        serde_json::from_str(&text).map_err(|error| eyre!("invalid CVE report JSON: {error}"))?;
    let findings = value["findings"]
        .as_array()
        .ok_or_else(|| eyre!("CVE report has no findings array"))?;
    let finding = findings
        .get(index)
        .ok_or_else(|| eyre!("CVE index {index} is out of range"))?;
    serde_json::to_string_pretty(finding).map_err(|error| eyre!("serialize CVE detail: {error}"))
}

pub fn cve_detail_by_id(report_path: &str, cve: &str) -> Result<String> {
    let text = fs::read_to_string(report_path)
        .map_err(|error| eyre!("read CVE report {report_path}: {error}"))?;
    let value: Value =
        serde_json::from_str(&text).map_err(|error| eyre!("invalid CVE report JSON: {error}"))?;
    let findings = value["findings"]
        .as_array()
        .ok_or_else(|| eyre!("CVE report has no findings array"))?;
    let finding = findings
        .iter()
        .find(|finding| finding["cve"].as_str() == Some(cve))
        .ok_or_else(|| eyre!("CVE {cve} is not present in the report"))?;
    serde_json::to_string_pretty(finding).map_err(|error| eyre!("serialize CVE detail: {error}"))
}

/// Returns whether a string is a safe CVE identifier for an HTTPS URL.
pub(crate) fn valid_cve_identifier(cve: &str) -> bool {
    !cve.is_empty()
        && cve.len() <= MAX_IDENTIFIER_CHARS
        && cve
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || character == '-')
}

/// Returns whether a timestamp string is bounded and ISO-style.
fn valid_timestamp_text(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= MAX_TIMESTAMP_CHARS
        && text.chars().all(|character| {
            character.is_ascii_digit() || matches!(character, '-' | 'T' | 'Z' | ':' | '.' | '+')
        })
}

/// Validates a parsed JSON collection against byte-independent item/string bounds.
pub(crate) fn validate_json_bounded(value: &Value) -> Result<()> {
    match value {
        Value::Array(values) => {
            if values.len() > MAX_JSON_ITEMS {
                return Err(eyre!("JSON collection exceeds {MAX_JSON_ITEMS} items"));
            }
            for entry in values {
                validate_json_bounded(entry)?;
            }
        }
        Value::Object(entries) => {
            for (key, entry) in entries {
                if matches!(
                    key.as_str(),
                    "published" | "lastModified" | "modified" | "publishedAt"
                ) && let Some(text) = entry.as_str()
                    && !valid_timestamp_text(text)
                {
                    return Err(eyre!("invalid or oversized timestamp field {key}"));
                }
                validate_json_bounded(entry)?;
            }
        }
        Value::String(text) if text.chars().count() > MAX_STRING_CHARS => {
            return Err(eyre!("JSON string exceeds {MAX_STRING_CHARS} characters"));
        }
        _ => {}
    }
    Ok(())
}

/// Fetches a bounded JSON response from an explicit HTTPS endpoint.
fn fetch_json(url: &str) -> Result<Value> {
    if !url.starts_with("https://") {
        return Err(eyre!("CVE lookup URL must use HTTPS"));
    }
    let config = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(30)))
        .https_only(true)
        .max_redirects(2)
        .build();
    let agent = ureq::Agent::new_with_config(config);
    let mut http_response = agent
        .get(url)
        .header("Accept", "application/json")
        .header(
            "User-Agent",
            &format!("NanoSwarm/{}", env!("CARGO_PKG_VERSION")),
        )
        .call()
        .map_err(|error| eyre!("HTTPS request failed: {error}"))?;
    let bytes = http_response
        .body_mut()
        .with_config()
        .limit(MAX_JSON_BYTES as u64 + 1)
        .read_to_vec()
        .map_err(|error| eyre!("could not read HTTPS response: {error}"))?;
    if bytes.len() > MAX_JSON_BYTES {
        return Err(eyre!("JSON response exceeds {MAX_JSON_BYTES} bytes"));
    }
    let value: Value =
        serde_json::from_slice(&bytes).map_err(|error| eyre!("parse JSON response: {error}"))?;
    validate_json_bounded(&value)?;
    Ok(value)
}

/// Returns a bounded string field for human-readable display.
fn detail_text(value: &Value, key: &str) -> Option<String> {
    value[key]
        .as_str()
        .map(|text| text.chars().take(MAX_STRING_CHARS).collect())
}

/// Formats a local report finding as readable text, including its fix.
fn format_local_finding(finding: &Value) -> String {
    let cve = detail_text(finding, "cve").unwrap_or_else(|| "Unknown CVE".into());
    let package = detail_text(finding, "package").unwrap_or_else(|| "unknown".into());
    let mut lines = vec![cve, format!("Package: {package}")];
    for (key, label) in [
        ("image", "Image/target"),
        ("installed_version", "Installed version"),
        ("severity", "Severity"),
        ("source", "Source"),
    ] {
        if let Some(value) = detail_text(finding, key) {
            lines.push(format!("{label}: {value}"));
        }
    }
    let fix = &finding["fix"];
    let status = detail_text(fix, "status").unwrap_or_else(|| "unknown".into());
    if let Some(version) = detail_text(fix, "fixed_version") {
        lines.push(format!("Fix: {status}; fixed version: {version}"));
    } else {
        lines.push(format!("Fix: {status}; no fixed version published"));
    }
    if let Some(url) = detail_text(finding, "url") {
        lines.push(format!("NVD: {url}"));
    }
    lines.join("\n")
}

/// Formats the first NVD vulnerability record as readable text.
fn format_nvd_record(record: &Value) -> String {
    let vulnerability = record["vulnerabilities"]
        .as_array()
        .and_then(|values| values.first());
    let Some(vulnerability) = vulnerability else {
        return "NVD detail: no vulnerability record returned".into();
    };
    let cve = &vulnerability["cve"];
    let mut lines = vec!["NVD detail:".into()];
    let description = cve["descriptions"]
        .as_array()
        .and_then(|values| {
            values
                .iter()
                .find(|value| value["lang"].as_str() == Some("en"))
                .or_else(|| values.first())
        })
        .and_then(|value| detail_text(value, "value"));
    if let Some(description) = description {
        lines.push(format!("Description: {description}"));
    }
    for key in ["cvssMetricV31", "cvssMetricV30"] {
        if let Some(metric) = cve["metrics"][key]
            .as_array()
            .and_then(|values| values.first())
            && let Some(score) = metric["cvssData"]["baseScore"].as_f64()
        {
            let severity = metric["cvssData"]["baseSeverity"]
                .as_str()
                .unwrap_or("unknown");
            lines.push(format!("CVSS: {score} ({severity})"));
            break;
        }
    }
    if let Some(status) = detail_text(cve, "vulnStatus") {
        lines.push(format!("Status: {status}"));
    }
    if let Some(values) = cve["references"].as_array() {
        let references: Vec<String> = values
            .iter()
            .take(5)
            .filter_map(|value| detail_text(value, "url"))
            .collect();
        if !references.is_empty() {
            lines.push("References:".into());
            for url in references {
                lines.push(format!("- {url}"));
            }
        }
    }
    lines.join("\n")
}

/// Formats an OSV record as readable text for the IPC fallback.
fn format_osv_record(cve: &str, record: &Value, url: &str) -> String {
    let mut lines = vec![format!("{cve} (OSV)")];
    if let Some(summary) = detail_text(record, "summary") {
        lines.push(format!("Summary: {summary}"));
    }
    if let Some(description) = detail_text(record, "details") {
        lines.push(format!("Description: {description}"));
    }
    if let Some(values) = record["severity"].as_array()
        && let Some(score) = values.first().and_then(|value| detail_text(value, "score"))
    {
        lines.push(format!("Severity: {score}"));
    }
    if let Some(values) = record["references"].as_array() {
        let references: Vec<String> = values
            .iter()
            .take(5)
            .filter_map(|value| detail_text(value, "url"))
            .collect();
        if !references.is_empty() {
            lines.push("References:".into());
            for url in references {
                lines.push(format!("- {url}"));
            }
        }
    }
    lines.push(format!("OSV: {url}"));
    lines.push(format!("NVD: https://nvd.nist.gov/vuln/detail/{cve}"));
    lines.join("\n")
}

/// Fetches live OSV detail for a CVE.
pub fn cve_live_detail(cve: &str) -> Result<String> {
    if !valid_cve_identifier(cve) {
        return Err(eyre!("invalid CVE identifier"));
    }
    let url = format!("https://api.osv.dev/v1/vulns/{cve}");
    let record = fetch_json(&url).map_err(|error| eyre!("OSV lookup failed: {error}"))?;
    Ok(format_osv_record(cve, &record, &url))
}

/// Maximum length of a package or version supplied to advisory lookup.
const MAX_LOOKUP_INPUT_CHARS: usize = 128;

/// Returns whether a package or version is safe to send to an advisory source.
fn valid_lookup_input(value: &str) -> bool {
    !value.is_empty()
        && value.chars().count() <= MAX_LOOKUP_INPUT_CHARS
        && value.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '.' | '_' | '+' | '-' | '/')
        })
}

/// Extracts the first published fixed version from an OSV record, if any.
fn osv_fixed_version(record: &Value) -> String {
    record["affected"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|affected| affected["ranges"].as_array().into_iter().flatten())
        .flat_map(|range| range["events"].as_array().into_iter().flatten())
        .filter_map(|event| event["fixed"].as_str())
        .find(|version| !version.is_empty())
        .map(|version| version.chars().take(MAX_STRING_CHARS).collect())
        .unwrap_or_else(|| "unknown".into())
}

/// Classifies an OSV response for one package/version without inferring safety.
fn classify_osv_response(record: &Value, package: &str, version: &str, source_url: &str) -> Value {
    let vulns = record["vulns"].as_array();
    let Some(vulns) = vulns.filter(|values| !values.is_empty()) else {
        return json!({
            "schema": "nanoswarm.lookup.v1",
            "package": package,
            "version": version,
            "status": "no-match",
            "severity": "unknown",
            "fixed_version": "unknown",
            "source": source_url,
            "evidence": "no advisory matched this package and version",
            "advisories": [],
            "advisory_details": [],
        });
    };
    let first = &vulns[0];
    // Highest severity and first published fixed version across all
    // advisories, not only the first record returned.
    let severity_rank = |severity: &str| match severity {
        "critical" => 4,
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0,
    };
    let severity = vulns
        .iter()
        .map(crate::advisories::osv_severity)
        .max_by_key(|severity| severity_rank(severity))
        .unwrap_or_else(|| "unknown".into());
    let fixed_version = vulns
        .iter()
        .map(osv_fixed_version)
        .find(|version| *version != "unknown")
        .unwrap_or_else(|| "unknown".into());
    json!({
        "schema": "nanoswarm.lookup.v1",
        "package": package,
        "version": version,
        "status": "found",
        "id": first["id"].as_str().unwrap_or("unknown"),
        "severity": severity,
        "fixed_version": fixed_version,
        "advisory_count": vulns.len(),
        "source": source_url,
        "evidence": first["summary"].as_str().unwrap_or("unknown"),
        "advisories": vulns.iter().take(10).filter_map(|value| value["id"].as_str()).collect::<Vec<_>>(),
        "advisory_details": vulns.iter().take(10).map(|vuln| json!({
            "id": vuln["id"].as_str().unwrap_or("unknown"),
            "severity": crate::advisories::osv_severity(vuln),
            "fixed_version": osv_fixed_version(vuln),
        })).collect::<Vec<_>>(),
    })
}

/// Builds an explicit unavailable lookup result without fabricating findings.
fn unavailable_lookup(package: &str, version: &str, source_url: &str, error: &str) -> Value {
    json!({
        "schema": "nanoswarm.lookup.v1",
        "package": package,
        "version": version,
        "status": "unavailable",
        "severity": "unknown",
        "fixed_version": "unknown",
        "source": source_url,
        "evidence": error.chars().take(MAX_STRING_CHARS).collect::<String>(),
        "advisories": [],
        "advisory_details": [],
    })
}

/// Looks up known advisories for one package/version, read-only and bounded.
///
/// Invalid input fails before any network access. Fetch failures return a
/// JSON result with `status: "unavailable"`; an empty match returns
/// `status: "no-match"` with unknown severity and fixed version. Neither is
/// treated as proof the package is safe.
pub fn lookup(package: &str, version: &str, cve: Option<&str>) -> Result<Value> {
    if !valid_lookup_input(package) || !valid_lookup_input(version) {
        return Err(eyre!("invalid package or version for advisory lookup"));
    }
    if let Some(cve) = cve {
        if !valid_cve_identifier(cve) {
            return Err(eyre!("invalid CVE identifier"));
        }
        let url = format!("https://api.osv.dev/v1/vulns/{cve}");
        return match fetch_json(&url) {
            Ok(record) => Ok(classify_osv_response(
                &json!({"vulns": [record]}),
                package,
                version,
                &url,
            )),
            Err(error) => Ok(unavailable_lookup(
                package,
                version,
                &url,
                &error.to_string(),
            )),
        };
    }
    let url = "https://api.osv.dev/v1/query";
    let config = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(30)))
        .https_only(true)
        .max_redirects(2)
        .build();
    let agent = ureq::Agent::new_with_config(config);
    // Scope to the Debian ecosystem: an unscoped query returns every
    // ecosystem's advisories and exceeds the 2 MiB response bound for
    // common packages. Results are advisory discovery, not Arch
    // applicability proof.
    let body = serde_json::to_vec(&json!({
        "package": {"name": package, "ecosystem": "Debian"},
        "version": version
    }))
    .unwrap_or_default();
    let response = agent
        .post(url)
        .header("Accept", "application/json")
        .header("Content-Type", "application/json")
        .header(
            "User-Agent",
            &format!("NanoSwarm/{}", env!("CARGO_PKG_VERSION")),
        )
        .send(body)
        .map_err(|error| eyre!("OSV lookup failed: {error}"));
    let mut http_response = match response {
        Ok(response) => response,
        Err(error) => {
            return Ok(unavailable_lookup(
                package,
                version,
                url,
                &error.to_string(),
            ));
        }
    };
    let bytes = match http_response
        .body_mut()
        .with_config()
        .limit(MAX_JSON_BYTES as u64 + 1)
        .read_to_vec()
    {
        Ok(bytes) => bytes,
        Err(_) => {
            return Ok(unavailable_lookup(
                package,
                version,
                url,
                "OSV response exceeds size limit",
            ));
        }
    };
    if bytes.len() > MAX_JSON_BYTES {
        return Ok(unavailable_lookup(
            package,
            version,
            url,
            "JSON response exceeds size limit",
        ));
    }
    let record: Value = match serde_json::from_slice(&bytes) {
        Ok(record) => record,
        Err(error) => {
            return Ok(unavailable_lookup(
                package,
                version,
                url,
                &format!("parse JSON response: {error}"),
            ));
        }
    };
    if let Err(error) = validate_json_bounded(&record) {
        return Ok(unavailable_lookup(
            package,
            version,
            url,
            &error.to_string(),
        ));
    }
    Ok(classify_osv_response(&record, package, version, url))
}

/// Combines the selected local report finding with live NVD detail.
pub fn cve_detail_live(report_path: &str, index: usize) -> Result<String> {
    let local_text = cve_detail(report_path, index)?;
    let local_finding: Value = serde_json::from_str(&local_text)
        .map_err(|error| eyre!("parse local CVE detail: {error}"))?;
    let cve = local_finding["cve"]
        .as_str()
        .ok_or_else(|| eyre!("CVE report finding has no CVE identifier"))?;
    if !valid_cve_identifier(cve) {
        return Err(eyre!("invalid CVE identifier"));
    }
    let database_url = format!("https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve}");
    let mut detail = format_local_finding(&local_finding);
    detail.push_str(&format!(
        "\n\nNVD page: https://nvd.nist.gov/vuln/detail/{cve}\n"
    ));
    match fetch_json(&database_url) {
        Ok(record) => detail.push_str(&format_nvd_record(&record)),
        Err(error) => detail.push_str(&format!("NVD lookup failed: {error}")),
    }
    Ok(detail)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detail_by_id_returns_full_json_with_url() {
        let dir = std::env::temp_dir().join(format!("nanoswarm-detail-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("report.json");
        let report = json!({
            "schema": "nanoswarm.cve-report.v1",
            "section": "arch",
            "findings": [{
                "cve": "CVE-2026-0001",
                "package": "openssl",
                "severity": "high",
                "fix": {"status": "available", "fixed_version": "3.0.1"},
                "url": "https://nvd.nist.gov/vuln/CVE-2026-0001"
            }],
            "uncovered": []
        });
        fs::write(&path, serde_json::to_string_pretty(&report).unwrap()).unwrap();
        let detail = cve_detail_by_id(path.to_str().unwrap(), "CVE-2026-0001").unwrap();
        assert!(detail.contains("\"package\": \"openssl\""));
        assert!(detail.contains("\"url\": \"https://nvd.nist.gov/vuln/CVE-2026-0001\""));
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Selects the exact finding index when a report contains duplicate CVEs.
    #[test]
    fn detail_by_index_selects_exact_finding() {
        let dir = std::env::temp_dir().join(format!("nanoswarm-index-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("report.json");
        let report = json!({
            "schema": "nanoswarm.cve-report.v1",
            "section": "docker",
            "findings": [
                {"cve": "CVE-2026-0001", "package": "openssl"},
                {"cve": "CVE-2026-0001", "package": "zlib"}
            ],
            "uncovered": []
        });
        fs::write(&path, serde_json::to_string_pretty(&report).unwrap()).unwrap();
        let detail = cve_detail(path.to_str().unwrap(), 1).unwrap();
        assert!(detail.contains("\"package\": \"zlib\""));
        assert!(!detail.contains("\"package\": \"openssl\""));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn live_detail_rejects_invalid_cve_without_network() {
        let error = cve_live_detail("bad/cve").unwrap_err();
        assert!(error.to_string().contains("invalid CVE identifier"));
    }

    /// Local findings are displayed as labeled text with the published fix.
    #[test]
    fn local_detail_is_readable_and_includes_fix() {
        let finding = json!({
            "cve": "CVE-2026-0001",
            "package": "openssl",
            "installed_version": "3.0.0",
            "severity": "critical",
            "fix": {"status": "available", "fixed_version": "3.0.1"}
        });
        let detail = format_local_finding(&finding);
        assert!(detail.contains("Package: openssl"));
        assert!(detail.contains("Installed version: 3.0.0"));
        assert!(detail.contains("Fix: available; fixed version: 3.0.1"));
        assert!(!detail.contains("\"fix\""));
    }

    /// NVD records are summarized without exposing raw JSON to the UI.
    #[test]
    fn nvd_detail_is_readable_text() {
        let record = json!({
            "vulnerabilities": [{
                "cve": {
                    "descriptions": [{"lang": "en", "value": "Example description"}],
                    "metrics": {
                        "cvssMetricV31": [{
                            "cvssData": {"baseScore": 6.8, "baseSeverity": "MEDIUM"}
                        }]
                    },
                    "references": [{"url": "https://example.invalid/reference"}]
                }
            }]
        });
        let detail = format_nvd_record(&record);
        assert!(detail.contains("Description: Example description"));
        assert!(detail.contains("CVSS: 6.8 (MEDIUM)"));
        assert!(detail.contains("- https://example.invalid"));
        assert!(!detail.contains("\"descriptions\""));
    }

    /// Non-HTTPS lookup URLs are rejected before any network access.
    #[test]
    fn fetch_json_rejects_non_https() {
        let error = fetch_json("http://example.invalid").unwrap_err();
        assert!(error.to_string().contains("must use HTTPS"));
    }

    /// Downloaded JSON is bounded by collection, string, identifier, and timestamp limits.
    #[test]
    fn downloaded_data_bounds_are_enforced() {
        assert!(validate_json_bounded(&json!({"published": "2026-12-31T22:00:00Z"})).is_ok());
        assert!(validate_json_bounded(&json!({"published": "not a timestamp"})).is_err());
        assert!(validate_json_bounded(&Value::String("x".repeat(MAX_STRING_CHARS + 1))).is_err());
        let oversized = Value::Array(vec![Value::Null; MAX_JSON_ITEMS + 1]);
        assert!(validate_json_bounded(&oversized).is_err());
        assert!(valid_cve_identifier("CVE-2026-0001"));
        assert!(!valid_cve_identifier(&"A".repeat(MAX_IDENTIFIER_CHARS + 1)));
    }

    /// Agent prompts reject unsafe input before invoking the Omarchy CLI.
    #[test]
    fn agent_prompt_validation_rejects_unsafe_input() {
        assert!(valid_agent_prompt("Inspect the selected NanoSwarm CVE."));
        assert!(!valid_agent_prompt(""));
        assert!(!valid_agent_prompt("-option"));
        assert!(!valid_agent_prompt("bad\nprompt"));
    }

    /// Parses pacman metadata without invoking the pacman CLI.
    #[test]
    fn parses_pacman_desc_fields() {
        let desc = "%NAME%\nexample\n\n%VERSION%\n1.2-1\n\n%DESC%\nExample package\n";
        assert_eq!(
            parse_pacman_desc(desc),
            Some(("example".to_string(), "1.2-1".to_string()))
        );
    }

    /// Reads plugin manifests directly and deduplicates plugin IDs.
    #[test]
    fn reads_plugin_manifests_directly() {
        let dir = std::env::temp_dir().join(format!("nanoswarm-plugins-{}", std::process::id()));
        let plugin = dir.join("example");
        fs::create_dir_all(&plugin).unwrap();
        fs::write(
            plugin.join("manifest.json"),
            r#"{"id":"example.plugin","name":"Example","version":"1.0.0"}"#,
        )
        .unwrap();
        let mut packages = Vec::new();
        let mut seen = BTreeSet::new();
        collect_plugin_packages(&dir, &mut packages, &mut seen).unwrap();
        assert_eq!(packages.len(), 1);
        assert_eq!(packages[0].name, "example.plugin");
        assert_eq!(packages[0].version, "1.0.0");
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Normalized package reports expose provenance and safe upstream links.
    #[test]
    fn normalized_report_exposes_provenance() {
        let package = Package {
            name: "openssl".into(),
            version: "3.0.0-1".into(),
            source: "arch".into(),
            provenance: parse_pacman_provenance(
                "%PACKAGER%\nExample Packager\n%URL%\nhttps://example.test/openssl\n%REPOSITORY%\nhttps://example.test/repo\n",
            ),
        };
        let findings = vec![PackageFinding {
            package: package.clone(),
            cve: "CVE-2026-0001".into(),
            severity: "high".into(),
            fixed_version: None,
            source: "arch".into(),
        }];
        let report = normalized_package_report("arch", &findings, &[package]);
        let finding = &report["findings"][0];
        assert_eq!(finding["maintainer"].as_str(), Some("Example Packager"));
        assert_eq!(
            finding["upstream_url"].as_str(),
            Some("https://example.test/openssl")
        );
        assert_eq!(
            finding["repository_url"].as_str(),
            Some("https://example.test/repo")
        );
        assert_eq!(
            report["uncovered"][0]["provenance"]["status"].as_str(),
            Some("partial")
        );
    }

    /// Lookup classification permutation: found, no-match, and missing keys.
    #[test]
    fn lookup_classification_permutations() {
        let found = classify_osv_response(
            &json!({"vulns": [{"id": "GHSA-1", "summary": "desc", "severity": [{"score": "9.8"}], "affected": [{"ranges": [{"events": [{"fixed": "3.0.1"}]}]}]}]}),
            "openssl",
            "3.0.0",
            "https://api.osv.dev/v1/query",
        );
        assert_eq!(found["status"], "found");
        assert_eq!(found["severity"], "critical");
        assert_eq!(found["fixed_version"], "3.0.1");
        assert_eq!(found["id"], "GHSA-1");

        let empty = classify_osv_response(
            &json!({"vulns": []}),
            "openssl",
            "3.0.0",
            "https://api.osv.dev/v1/query",
        );
        assert_eq!(empty["status"], "no-match");
        assert_eq!(empty["severity"], "unknown");
        assert_eq!(empty["fixed_version"], "unknown");

        let missing = classify_osv_response(
            &json!({}),
            "openssl",
            "3.0.0",
            "https://api.osv.dev/v1/query",
        );
        assert_eq!(missing["status"], "no-match");

        // Found but unknown severity and fixed version stay explicit.
        let partial = classify_osv_response(
            &json!({"vulns": [{"id": "GHSA-2"}]}),
            "openssl",
            "3.0.0",
            "https://api.osv.dev/v1/query",
        );
        assert_eq!(partial["status"], "found");
        assert_eq!(partial["severity"], "unknown");
        assert_eq!(partial["fixed_version"], "unknown");
    }

    /// Severity and fixed version aggregate across all advisories, not the first.
    #[test]
    fn lookup_aggregates_across_advisories() {
        let record = json!({"vulns": [
            {"id": "GHSA-1", "severity": [{"score": "4.0"}], "affected": []},
            {"id": "GHSA-2", "severity": [{"score": "9.8"}], "affected": [{"ranges": [{"events": [{"fixed": "3.0.1"}]}]}]},
            {"id": "GHSA-3", "severity": [{"score": "7.0"}], "affected": []}
        ]});
        let result =
            classify_osv_response(&record, "openssl", "3.0.0", "https://api.osv.dev/v1/query");
        assert_eq!(result["status"], "found");
        assert_eq!(result["severity"], "critical");
        assert_eq!(result["fixed_version"], "3.0.1");
        assert_eq!(result["advisory_count"], 3);
        assert_eq!(result["advisories"], json!(["GHSA-1", "GHSA-2", "GHSA-3"]));
        assert_eq!(
            result["advisory_details"],
            json!([
                {"id": "GHSA-1", "severity": "medium", "fixed_version": "unknown"},
                {"id": "GHSA-2", "severity": "critical", "fixed_version": "3.0.1"},
                {"id": "GHSA-3", "severity": "high", "fixed_version": "unknown"},
            ])
        );

        // Details are capped at 10 while advisory_count reports the total.
        let many: Vec<Value> = (0..12)
            .map(|index| json!({"id": format!("GHSA-{index}"), "severity": [{"score": "5.0"}]}))
            .collect();
        let capped = classify_osv_response(
            &json!({"vulns": many}),
            "openssl",
            "3.0.0",
            "https://api.osv.dev/v1/query",
        );
        assert_eq!(capped["advisory_count"], 12);
        assert_eq!(capped["advisory_details"].as_array().unwrap().len(), 10);
        assert_eq!(capped["advisory_details"][9]["id"], "GHSA-9");

        // Order does not matter: highest severity wins from any position.
        let reversed = json!({"vulns": [
            {"id": "GHSA-2", "severity": [{"score": "9.8"}], "affected": []},
            {"id": "GHSA-1", "severity": [{"score": "4.0"}], "affected": []}
        ]});
        assert_eq!(
            classify_osv_response(
                &reversed,
                "openssl",
                "3.0.0",
                "https://api.osv.dev/v1/query"
            )["severity"],
            "critical"
        );

        // All unknown stays unknown.
        let all_unknown = json!({"vulns": [{"id": "GHSA-1"}, {"id": "GHSA-2"}]});
        let result = classify_osv_response(
            &all_unknown,
            "openssl",
            "3.0.0",
            "https://api.osv.dev/v1/query",
        );
        assert_eq!(result["severity"], "unknown");
        assert_eq!(result["fixed_version"], "unknown");
        assert_eq!(result["advisory_count"], 2);
    }

    /// Lookup input validation permutation rejects unsafe input before network.
    #[test]
    fn lookup_input_validation_permutations() {
        for valid in ["openssl", "3.0.0-1", "pkg_name+1", "a/b", "1.2.3"] {
            assert!(valid_lookup_input(valid), "{valid} should be valid");
        }
        for invalid in [
            "", "bad name", "a;b", "a|b", "a\nb", "a&b", "a$b", "http://x",
        ] {
            assert!(!valid_lookup_input(invalid), "{invalid} should be invalid");
        }
        assert!(!valid_lookup_input(&"a".repeat(129)));
        assert!(lookup("bad name", "1.0", None).is_err());
        assert!(lookup("openssl", "1.0", Some("not a cve!")).is_err());
    }

    /// Unavailable lookups never fabricate findings or claim safety.
    #[test]
    fn unavailable_lookup_is_explicit() {
        let value = unavailable_lookup(
            "openssl",
            "3.0.0",
            "https://api.osv.dev/v1/query",
            "timeout",
        );
        assert_eq!(value["status"], "unavailable");
        assert_eq!(value["severity"], "unknown");
        assert_eq!(value["fixed_version"], "unknown");
        assert_eq!(value["advisories"], json!([]));
    }
}
