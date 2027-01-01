//! Combined installed-package inventory with Omarchy-first ordering.

use crate::packages::{Package, enumerate_arch_packages, enumerate_omarchy_packages};
use eyre::{Result, eyre};
use serde_json::{Value, json};
use std::collections::BTreeSet;

/// Returns Omarchy packages first, then Arch packages, deduplicated by source and name.
pub fn package_inventory(omarchy_packages: &[Package], arch_packages: &[Package]) -> Vec<Package> {
    let mut inventory = Vec::new();
    let mut seen = BTreeSet::new();
    for package in omarchy_packages.iter().chain(arch_packages) {
        if seen.insert((package.source.clone(), package.name.clone())) {
            inventory.push(package.clone());
        }
    }
    inventory
}

/// Normalizes inventory entries with package, installed version, source, and explicit status.
pub fn normalized_inventory_report(inventory: &[Package]) -> Value {
    let packages: Vec<Value> = inventory
        .iter()
        .map(|package| {
            let unavailable = package.version.is_empty() || package.version == "unknown";
            let (status, reason) = if unavailable {
                ("unavailable", "installed version unavailable")
            } else {
                ("uncovered", "no matching advisory")
            };
            json!({
                "package": package.name,
                "installed_version": package.version,
                "status": status,
                "source": package.source,
                "reason": reason,
            })
        })
        .collect();
    json!({
        "schema": "nanoswarm.inventory.v1",
        "packages": packages,
    })
}

/// Enumerates installed Omarchy and Arch packages and prints their combined inventory.
pub fn write_package_inventory() -> Result<()> {
    let omarchy_packages = enumerate_omarchy_packages()?;
    let arch_packages = enumerate_arch_packages()?;
    let inventory = package_inventory(&omarchy_packages, &arch_packages);
    let report = normalized_inventory_report(&inventory);
    let pretty = serde_json::to_string_pretty(&report)
        .map_err(|error| eyre!("serialize package inventory: {error}"))?;
    print!("{pretty}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{normalized_inventory_report, package_inventory};
    use crate::packages::Package;

    /// Made-up Omarchy and Arch fixtures verify ordering, filtering, and explicit statuses.
    #[test]
    fn omarchy_first_inventory_and_uncovered_status() {
        let omarchy = vec![
            Package {
                name: "example.omarchy.plugin".into(),
                version: "1.0.0".into(),
                source: "omarchy".into(),
                ..Default::default()
            },
            Package {
                name: "example.unknown.plugin".into(),
                version: "unknown".into(),
                source: "omarchy".into(),
                ..Default::default()
            },
        ];
        let arch = vec![
            Package {
                name: "example-arch-package".into(),
                version: "1.2-1".into(),
                source: "arch".into(),
                ..Default::default()
            },
            Package {
                name: "example.omarchy.plugin".into(),
                version: "1.0.0".into(),
                source: "omarchy".into(),
                ..Default::default()
            },
        ];
        let inventory = package_inventory(&omarchy, &arch);
        let names: Vec<&str> = inventory
            .iter()
            .map(|package| package.name.as_str())
            .collect();
        assert_eq!(
            names,
            vec![
                "example.omarchy.plugin",
                "example.unknown.plugin",
                "example-arch-package"
            ]
        );
        let report = normalized_inventory_report(&inventory);
        let packages = report["packages"].as_array().unwrap();
        assert_eq!(packages.len(), 3);
        assert_eq!(packages[0]["status"], "uncovered");
        assert_eq!(packages[0]["installed_version"], "1.0.0");
        assert_eq!(packages[1]["status"], "unavailable");
        assert_eq!(packages[2]["status"], "uncovered");
        assert_eq!(packages[2]["installed_version"], "1.2-1");
    }
}
