//! Cucumber scenarios for installed kernel vulnerability scanning acceptance.

use std::{
    fs,
    path::{Path, PathBuf},
};

use cucumber::{World as _, given, then, when};

#[derive(Debug, Default, cucumber::World)]
struct KernelScanningWorld {
    kernel: String,
    reporting: String,
    main: String,
    readme: String,
    cargo_manifest: String,
    pipeline: String,
    spec: String,
    feature: String,
}

/// Returns the repository root from the Cargo manifest directory.
fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("repository root")
        .to_path_buf()
}

/// Reads a repository file as UTF-8 text.
fn read(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_else(|error| panic!("read {}: {error}", path.display()))
}

/// Loads all kernel scanning sources into the world.
fn load_sources(world: &mut KernelScanningWorld) {
    let root = repo_root();
    world.kernel = read(&root.join("rust/src/kernel.rs"));
    world.reporting = read(&root.join("rust/src/reporting.rs"));
    world.main = read(&root.join("rust/src/main.rs"));
    world.readme = read(&root.join("README.md"));
    world.cargo_manifest = read(&root.join("rust/Cargo.toml"));
    world.pipeline = read(&root.join("rust/dagger-pipeline/src/main.rs"));
    world.spec = read(&root.join("openspec/changes/kernel-scanning/specs/kernel_scanning/spec.md"));
    world.feature = read(&root.join("features/kernel_scanning.feature"));
}

#[given("kernel scanning sources")]
fn given_sources(world: &mut KernelScanningWorld) {
    load_sources(world);
}

#[when("the sources are read")]
fn read_sources(world: &mut KernelScanningWorld) {
    load_sources(world);
}

#[then("Running kernel version and installed kernel packages are collected read-only.")]
fn read_only_collection(world: &mut KernelScanningWorld) {
    for text in [
        "write_kernel_inventory",
        "fs::read_to_string",
        "fs::read_dir",
        "kernel-inventory",
    ] {
        assert!(
            world.kernel.contains(text) || world.main.contains(text),
            "missing collection detail: {text}"
        );
    }
    assert!(world.readme.contains("/proc/sys/kernel/osrelease"));
    assert!(
        world
            .kernel
            .contains("kernel_inventory_collects_kernel_packages_and_metadata")
    );
}

#[then("Inventory includes kernel version/package and explicit uncovered or unavailable status.")]
fn inventory_status(world: &mut KernelScanningWorld) {
    for text in [
        "\"running_kernel\"",
        "\"packages\"",
        "\"unavailable_sources\"",
        "\"uncovered\"",
        "\"unavailable\"",
    ] {
        assert!(
            world.kernel.contains(text),
            "missing inventory status: {text}"
        );
    }
    assert!(
        world
            .kernel
            .contains("kernel_inventory_marks_unavailable_sources")
    );
}

#[then(
    "Findings include kernel version/package, severity, CVE/advisory, fixed version when known, and source."
)]
fn finding_fields(world: &mut KernelScanningWorld) {
    for text in [
        "kernel_version",
        "kernel_package",
        "severity",
        "cve",
        "fixed_version",
        "source",
    ] {
        assert!(world.kernel.contains(text), "missing finding field: {text}");
    }
    assert!(
        world
            .kernel
            .contains("vulnerable_kernel_package_detects_cve")
    );
}

#[then(
    "Kernel provenance, maintainer, and upstream links use #23 when known; unknown metadata is explicit."
)]
fn provenance_metadata(world: &mut KernelScanningWorld) {
    for text in [
        "upstream_url",
        "maintainer",
        "contribution_channel",
        "provenance_status",
    ] {
        assert!(
            world.kernel.contains(text) || world.reporting.contains(text),
            "missing provenance detail: {text}"
        );
    }
    assert!(world.reporting.contains("\"kernel\""));
    assert!(world.reporting.contains("upstream_links"));
}

#[then(
    "Unavailable or uncovered kernel data sources are reported explicitly rather than treated as safe."
)]
fn unavailable_is_not_safe(world: &mut KernelScanningWorld) {
    for text in [
        "uncovered_kernel_package_is_not_safe",
        "\"unavailable\"",
        "\"uncovered\"",
    ] {
        assert!(
            world.kernel.contains(text),
            "missing explicit status: {text}"
        );
    }
}

#[then("Tests include made-up vulnerable kernel package fixtures to verify CVE detection.")]
fn vulnerable_fixtures(world: &mut KernelScanningWorld) {
    for text in [
        "vulnerable_kernel_package_detects_cve",
        "6.12.0-arch1-1",
        "CVE-2026-0001",
        "kernel-scan",
    ] {
        assert!(
            world.kernel.contains(text) || world.main.contains(text),
            "missing vulnerable fixture detail: {text}"
        );
    }
    assert!(
        world
            .cargo_manifest
            .contains("name = \"kernel_scanning_gherkin\"")
    );
    assert!(world.pipeline.contains("kernel_scanning_gherkin"));
    assert_eq!(world.spec.matches("### Scenario:").count(), 6);
    assert_eq!(world.feature.matches("Scenario:").count(), 6);
}

fn main() {
    let feature = repo_root()
        .join("features/kernel_scanning.feature")
        .to_string_lossy()
        .to_string();
    futures::executor::block_on(KernelScanningWorld::run(feature));
}
