//! Read-only running-kernel and installed-kernel-package inventory and advisory scanning.

use crate::{
    advisories::{AdvisoryInputs, match_advisories, read_json},
    packages::{MAX_JSON_BYTES, MAX_STRING_CHARS, Package, parse_arch_tracker},
    provenance::Provenance,
    reporting,
};
use eyre::{Result, eyre};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

const MAX_ERROR_CHARS: usize = 512;

/// Kernel package metadata collected from an Arch pacman `desc` file.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KernelPackage {
    pub name: String,
    pub version: String,
    pub source: String,
    pub upstream_url: String,
    pub maintainer: String,
    pub contribution_channel: String,
}

/// Returns whether an Arch package name represents a kernel rather than headers or documentation.
fn is_kernel_package(name: &str) -> bool {
    if name == "linux"
        || matches!(
            name,
            "linux-lts" | "linux-zen" | "linux-hardened" | "linux-rt" | "linux-tp"
        )
    {
        return true;
    }
    name.strip_prefix("linux-").is_some_and(|suffix| {
        suffix
            .chars()
            .next()
            .is_some_and(|character| character.is_ascii_digit())
    })
}

/// Bounds error text written into an inventory report.
fn short_error(error: &eyre::Report) -> String {
    error.to_string().chars().take(MAX_ERROR_CHARS).collect()
}

/// Parses kernel name, version, upstream URL, and packager from a pacman description.
fn parse_kernel_desc(text: &str) -> Option<KernelPackage> {
    let mut section = "";
    let mut name = None;
    let mut version = None;
    let mut upstream_url = None;
    let mut maintainer = None;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('%') && line.ends_with('%') {
            section = line;
            continue;
        }
        if line.is_empty() {
            continue;
        }
        match section {
            "%NAME%" if name.is_none() => name = Some(line.to_string()),
            "%VERSION%" if version.is_none() => version = Some(line.to_string()),
            "%URL%" if upstream_url.is_none() => upstream_url = Some(line.to_string()),
            "%PACKAGER%" if maintainer.is_none() => maintainer = Some(line.to_string()),
            _ => {}
        }
    }
    let name = name?;
    if !is_kernel_package(&name) {
        return None;
    }
    Some(KernelPackage {
        name,
        version: version.unwrap_or_else(|| "unknown".into()),
        source: "arch".into(),
        upstream_url: upstream_url.unwrap_or_else(|| "unknown".into()),
        maintainer: maintainer.unwrap_or_else(|| "unknown".into()),
        contribution_channel: "unknown".into(),
    })
}

/// Reads package entries from a normalized kernel inventory, recording malformed entries explicitly.
fn inventory_packages(inventory: &Value) -> (Vec<KernelPackage>, BTreeMap<String, String>) {
    let mut packages = Vec::new();
    let mut unavailable = BTreeMap::new();
    for entry in inventory["packages"].as_array().into_iter().flatten() {
        let name = entry["package"].as_str().unwrap_or_default();
        let version = entry["installed_version"].as_str().unwrap_or_default();
        let source = entry["source"].as_str().unwrap_or_default();
        if name.is_empty() || version.is_empty() || source.is_empty() {
            unavailable.insert(
                "Installed kernel packages".into(),
                "kernel package metadata unavailable".into(),
            );
            continue;
        }
        packages.push(KernelPackage {
            name: name.into(),
            version: version.into(),
            source: source.into(),
            upstream_url: entry["upstream_url"].as_str().unwrap_or("unknown").into(),
            maintainer: entry["maintainer"].as_str().unwrap_or("unknown").into(),
            contribution_channel: entry["contribution_channel"]
                .as_str()
                .unwrap_or("unknown")
                .into(),
        });
    }
    (packages, unavailable)
}

/// Adds running-kernel and provenance metadata to one finding or uncovered entry.
fn enrich_kernel_entry(entry: &mut Value, package: &KernelPackage, running_version: &str) {
    entry["kernel_version"] = json!(running_version);
    entry["kernel_package"] = json!(package.name);
    entry["installed_version"] = json!(package.version);
    entry["upstream_url"] = json!(package.upstream_url);
    entry["maintainer"] = json!(package.maintainer);
    entry["contribution_channel"] = json!(package.contribution_channel);
    entry["repository"] = json!(if package.source == "arch" {
        "archlinux"
    } else {
        "unknown"
    });
    if entry["fix"]["fixed_version"].is_string() {
        entry["fixed_version"] = entry["fix"]["fixed_version"].clone();
    } else {
        entry["fixed_version"] = json!("none");
    }
}

/// Reuses package advisory matching and returns an enriched kernel report.
pub fn build_kernel_cve_report(
    inventory: &Value,
    packages: &[KernelPackage],
    inputs: &AdvisoryInputs,
) -> Value {
    let running_version = inventory["running_kernel"]["version"]
        .as_str()
        .unwrap_or("unknown");
    let mut scan_inputs = AdvisoryInputs {
        packages: packages
            .iter()
            .filter(|package| !package.version.is_empty() && package.version != "unknown")
            .map(|package| Package {
                name: package.name.clone(),
                version: package.version.clone(),
                source: package.source.clone(),
                provenance: Provenance {
                    maintainer: package.maintainer.clone(),
                    upstream_url: package.upstream_url.clone(),
                    repository_url: if package.source == "arch" {
                        format!("https://archlinux.org/packages/?q={}", package.name)
                    } else {
                        "unknown".into()
                    },
                    contribution_channel: package.contribution_channel.clone(),
                    sbom_provenance: "unknown".into(),
                    ..Provenance::default()
                },
            })
            .collect(),
        arch_advisories: inputs.arch_advisories.clone(),
        osv_records: inputs.osv_records.clone(),
        nvd_records: inputs.nvd_records.clone(),
        unavailable_sources: inputs.unavailable_sources.clone(),
    };
    for entry in inventory["unavailable_sources"]
        .as_array()
        .into_iter()
        .flatten()
    {
        if let (Some(source), Some(reason)) = (entry["source"].as_str(), entry["reason"].as_str()) {
            scan_inputs
                .unavailable_sources
                .insert(source.into(), reason.into());
        }
    }
    let mut report = match_advisories("kernel", &scan_inputs);
    for finding in report["findings"].as_array_mut().into_iter().flatten() {
        let name = finding["package"].as_str().unwrap_or_default();
        let source = finding["package_source"].as_str().unwrap_or_default();
        if let Some(package) = packages
            .iter()
            .find(|package| package.name == name && package.source == source)
        {
            enrich_kernel_entry(finding, package, running_version);
        }
    }
    for entry in report["uncovered"].as_array_mut().into_iter().flatten() {
        let name = entry["package"].as_str().unwrap_or_default();
        let source = entry["source"].as_str().unwrap_or_default();
        if let Some(package) = packages
            .iter()
            .find(|package| package.name == name && package.source == source)
        {
            enrich_kernel_entry(entry, package, running_version);
        }
    }
    for package in packages
        .iter()
        .filter(|package| package.version.is_empty() || package.version == "unknown")
    {
        report["uncovered"].as_array_mut().unwrap().push(json!({
            "package": package.name,
            "kernel_package": package.name,
            "installed_version": package.version,
            "kernel_version": running_version,
            "status": "unavailable",
            "source": package.source,
            "reason": "installed kernel version unavailable",
            "upstream_url": package.upstream_url,
            "maintainer": package.maintainer,
            "contribution_channel": package.contribution_channel,
            "repository": if package.source == "arch" { "archlinux" } else { "unknown" },
            "fixed_version": "none",
        }));
    }
    report["running_kernel"] = inventory["running_kernel"].clone();
    report["kernel_package_count"] = json!(packages.len());
    report
}

/// Writes normalized JSON with an explicit size bound.
fn write_json(path: &Path, value: &Value) -> Result<()> {
    let pretty = serde_json::to_string_pretty(value)
        .map_err(|error| eyre!("serialize {}: {error}", path.display()))?;
    if pretty.len() > MAX_JSON_BYTES {
        return Err(eyre!(
            "report {} exceeds {MAX_JSON_BYTES} bytes",
            path.display()
        ));
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|error| eyre!("create report parent {}: {error}", parent.display()))?;
    }
    fs::write(path, pretty).map_err(|error| eyre!("write {}: {error}", path.display()))
}

/// Collects running-kernel and installed-kernel-package metadata without modifying either source.
pub fn write_kernel_inventory(
    osrelease_path: &str,
    pacman_root: &str,
    output_path: &str,
) -> Result<()> {
    let mut unavailable_sources: BTreeMap<String, String> = BTreeMap::new();
    let running_kernel = match fs::read_to_string(osrelease_path) {
        Ok(text) if !text.trim().is_empty() && text.trim().chars().count() <= MAX_STRING_CHARS => {
            json!({
                "version": text.trim(),
                "status": "available",
                "source": osrelease_path,
            })
        }
        Ok(_) => json!({
            "version": "unknown",
            "status": "unavailable",
            "source": osrelease_path,
            "reason": "running kernel version unavailable",
        }),
        Err(error) => {
            unavailable_sources.insert(
                "Running kernel".into(),
                format!("read {osrelease_path}: {error}")
                    .chars()
                    .take(MAX_ERROR_CHARS)
                    .collect(),
            );
            json!({
                "version": "unknown",
                "status": "unavailable",
                "source": osrelease_path,
                "reason": "running kernel version unavailable",
            })
        }
    };
    let mut packages = Vec::new();
    match fs::read_dir(pacman_root) {
        Ok(entries) => {
            for entry in entries {
                let entry = entry.map_err(|error| eyre!("read pacman entry: {error}"))?;
                let desc = entry.path().join("desc");
                if !desc.is_file() {
                    continue;
                }
                match fs::read_to_string(&desc) {
                    Ok(text) => {
                        if let Some(package) = parse_kernel_desc(&text) {
                            if package.version.is_empty() || package.version == "unknown" {
                                unavailable_sources.insert(
                                    "Installed kernel packages".into(),
                                    format!("{} installed version unavailable", package.name),
                                );
                            }
                            packages.push(package);
                        }
                    }
                    Err(error) => {
                        unavailable_sources.insert(
                            "Installed kernel packages".into(),
                            format!("read {}: {error}", desc.display())
                                .chars()
                                .take(MAX_ERROR_CHARS)
                                .collect(),
                        );
                    }
                }
            }
        }
        Err(error) => {
            unavailable_sources.insert(
                "Installed kernel packages".into(),
                format!("read {pacman_root}: {error}")
                    .chars()
                    .take(MAX_ERROR_CHARS)
                    .collect(),
            );
        }
    }
    packages.sort_by(|left, right| (&left.name, &left.version).cmp(&(&right.name, &right.version)));
    let package_values: Vec<Value> = packages
        .iter()
        .map(|package| {
            let unavailable = package.version.is_empty() || package.version == "unknown";
            json!({
                "package": package.name,
                "installed_version": package.version,
                "source": package.source,
                "status": if unavailable { "unavailable" } else { "uncovered" },
                "reason": if unavailable { "installed kernel version unavailable" } else { "no kernel vulnerability scan performed" },
                "upstream_url": package.upstream_url,
                "maintainer": package.maintainer,
                "contribution_channel": package.contribution_channel,
            })
        })
        .collect();
    let unavailable_values: Vec<Value> = unavailable_sources
        .into_iter()
        .map(
            |(source, reason)| json!({"source": source, "status": "unavailable", "reason": reason}),
        )
        .collect();
    write_json(
        Path::new(output_path),
        &json!({
            "schema": "nanoswarm.kernel-inventory.v1",
            "running_kernel": running_kernel,
            "packages": package_values,
            "unavailable_sources": unavailable_values,
        }),
    )
}

/// Reads an inventory and advisory fixtures, writes a kernel CVE report and actionable report.
pub fn scan_kernel(
    inventory_path: &str,
    tracker_path: &str,
    osv_path: &str,
    nvd_path: &str,
    output_dir: &str,
) -> Result<()> {
    let inventory = read_json(Path::new(inventory_path))?;
    let (packages, malformed_sources) = inventory_packages(&inventory);
    let mut inputs = AdvisoryInputs {
        unavailable_sources: malformed_sources,
        ..AdvisoryInputs::default()
    };
    match read_json(Path::new(tracker_path))
        .and_then(|value| parse_arch_tracker(&value.to_string()))
    {
        Ok(advisories) => inputs.arch_advisories = advisories,
        Err(error) => {
            inputs
                .unavailable_sources
                .insert("Arch Security Tracker".into(), short_error(&error));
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
                .insert("OSV".into(), short_error(&error));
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
                .insert("NVD".into(), short_error(&error));
        }
    }
    let report = build_kernel_cve_report(&inventory, &packages, &inputs);
    let output = PathBuf::from(output_dir);
    let cve_path = output.join("kernel-cve.json");
    write_json(&cve_path, &report)?;
    reporting::write_actionable_report(
        &[cve_path],
        output.join("kernel-actionable.json").to_str().unwrap(),
    )
}

/// Collects kernel metadata and writes a kernel CVE report in one read-only view scan.
///
/// The report directory is the only output location. Host kernel and pacman inputs are read,
/// while unavailable tracker, OSV, or NVD inputs remain explicit in the generated report.
pub fn scan_kernel_view(report_dir: &str) -> Result<()> {
    let output = Path::new(report_dir);
    let inventory = output.join("kernel-inventory.json");
    let tracker = output.join("arch-tracker.json");
    let osv = output.join("osv.json");
    let nvd = output.join("nvd.json");
    write_kernel_inventory(
        "/proc/sys/kernel/osrelease",
        "/var/lib/pacman/local",
        inventory.to_str().unwrap(),
    )?;
    scan_kernel(
        inventory.to_str().unwrap(),
        tracker.to_str().unwrap(),
        osv.to_str().unwrap(),
        nvd.to_str().unwrap(),
        report_dir,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packages::ArchAdvisory;

    /// Writes one made-up pacman package description.
    fn package_desc(root: &Path, name: &str, version: &str) {
        let directory = root.join(format!("{name}-{version}"));
        fs::create_dir_all(&directory).unwrap();
        fs::write(
            directory.join("desc"),
            format!(
                "%NAME%\n{name}\n%VERSION%\n{version}\n%URL%\nhttps://example.test/{name}\n%PACKAGER%\nExample Packager\n"
            ),
        )
        .unwrap();
    }

    /// Made-up pacman fixtures verify read-only collection and explicit inventory statuses.
    #[test]
    fn kernel_inventory_collects_kernel_packages_and_metadata() {
        let root =
            std::env::temp_dir().join(format!("nanoswarm-kernel-inventory-{}", std::process::id()));
        let pacman = root.join("pacman");
        fs::create_dir_all(&pacman).unwrap();
        let osrelease = root.join("osrelease");
        fs::write(&osrelease, "6.12.0-arch1-1\n").unwrap();
        package_desc(&pacman, "linux", "6.12.0-arch1-1");
        package_desc(&pacman, "linux-api-headers", "6.12.0-1");
        let output = root.join("inventory.json");
        write_kernel_inventory(
            osrelease.to_str().unwrap(),
            pacman.to_str().unwrap(),
            output.to_str().unwrap(),
        )
        .unwrap();
        let inventory: Value = serde_json::from_str(&fs::read_to_string(&output).unwrap()).unwrap();
        assert_eq!(inventory["running_kernel"]["version"], "6.12.0-arch1-1");
        assert_eq!(inventory["packages"].as_array().unwrap().len(), 1);
        assert_eq!(inventory["packages"][0]["package"], "linux");
        assert_eq!(inventory["packages"][0]["status"], "uncovered");
        assert_eq!(inventory["packages"][0]["maintainer"], "Example Packager");
        assert_eq!(
            inventory["packages"][0]["upstream_url"],
            "https://example.test/linux"
        );
        let _ = fs::remove_dir_all(root);
    }

    /// Missing kernel sources are explicit and never represented as safe.
    #[test]
    fn kernel_inventory_marks_unavailable_sources() {
        let root = std::env::temp_dir().join(format!(
            "nanoswarm-kernel-unavailable-{}",
            std::process::id()
        ));
        fs::create_dir_all(&root).unwrap();
        let output = root.join("inventory.json");
        write_kernel_inventory(
            root.join("missing-osrelease").to_str().unwrap(),
            root.join("missing-pacman").to_str().unwrap(),
            output.to_str().unwrap(),
        )
        .unwrap();
        let inventory: Value = serde_json::from_str(&fs::read_to_string(&output).unwrap()).unwrap();
        assert_eq!(inventory["running_kernel"]["status"], "unavailable");
        assert_eq!(inventory["packages"].as_array().unwrap().len(), 0);
        let sources: Vec<&str> = inventory["unavailable_sources"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["source"].as_str().unwrap())
            .collect();
        assert!(sources.contains(&"Running kernel"));
        assert!(sources.contains(&"Installed kernel packages"));
        let _ = fs::remove_dir_all(root);
    }

    /// Made-up vulnerable kernel packages verify CVE detection and actionable provenance.
    #[test]
    fn vulnerable_kernel_package_detects_cve() {
        let inventory = json!({
            "schema": "nanoswarm.kernel-inventory.v1",
            "running_kernel": {"version": "6.12.0-arch1-1", "status": "available"},
            "packages": [{
                "package": "linux",
                "installed_version": "6.12.0-arch1-1",
                "source": "arch",
                "upstream_url": "https://example.test/linux",
                "maintainer": "Example Packager",
                "contribution_channel": "unknown"
            }],
            "unavailable_sources": []
        });
        let packages = inventory_packages(&inventory).0;
        let inputs = AdvisoryInputs {
            arch_advisories: vec![ArchAdvisory {
                name: "CVE-2026-0001".into(),
                packages: vec!["linux".into()],
                severity: "high".into(),
                status: "Affected".into(),
                fixed_version: Some("6.12.1-arch1-1".into()),
                issues: vec!["CVE-2026-0001".into()],
            }],
            ..AdvisoryInputs::default()
        };
        let report = build_kernel_cve_report(&inventory, &packages, &inputs);
        let finding = &report["findings"][0];
        assert_eq!(finding["kernel_version"], "6.12.0-arch1-1");
        assert_eq!(finding["kernel_package"], "linux");
        assert_eq!(finding["installed_version"], "6.12.0-arch1-1");
        assert_eq!(finding["severity"], "high");
        assert_eq!(finding["cve"], "CVE-2026-0001");
        assert_eq!(finding["fixed_version"], "6.12.1-arch1-1");
        assert_eq!(finding["source"], "Arch Security Tracker");
        assert_eq!(finding["maintainer"], "Example Packager");
        assert_eq!(finding["upstream_url"], "https://example.test/linux");
        let root = std::env::temp_dir().join(format!(
            "nanoswarm-kernel-actionable-{}",
            std::process::id()
        ));
        fs::create_dir_all(&root).unwrap();
        let path = root.join("kernel-cve.json");
        write_json(&path, &report).unwrap();
        let actionable = reporting::build_actionable_report(&[path]).unwrap();
        assert_eq!(actionable["sections"], json!(["kernel"]));
        let actionable_finding = &actionable["groups"][1]["findings"][0];
        assert_eq!(actionable_finding["artifact"]["type"], "package");
        assert_eq!(actionable_finding["provenance_status"], "known");
        assert_eq!(actionable_finding["maintainer"], "Example Packager");
        assert!(
            actionable_finding["upstream_links"]
                .as_array()
                .unwrap()
                .contains(&json!("https://example.test/linux"))
        );
        let _ = fs::remove_dir_all(root);
    }

    /// A package without matching advisories remains explicitly uncovered.
    #[test]
    fn uncovered_kernel_package_is_not_safe() {
        let inventory = json!({
            "running_kernel": {"version": "unknown", "status": "unavailable"},
            "packages": [{"package": "linux", "installed_version": "6.12.0-arch1-1", "source": "arch"}],
            "unavailable_sources": []
        });
        let packages = inventory_packages(&inventory).0;
        let report = build_kernel_cve_report(&inventory, &packages, &AdvisoryInputs::default());
        assert_eq!(report["findings"].as_array().unwrap().len(), 0);
        assert_eq!(report["uncovered"][0]["status"], "uncovered");
        assert_eq!(report["uncovered"][0]["kernel_version"], "unknown");
        assert!(
            report["sources"]
                .as_array()
                .unwrap()
                .iter()
                .any(|source| source["status"] == "unavailable")
        );
    }
}
