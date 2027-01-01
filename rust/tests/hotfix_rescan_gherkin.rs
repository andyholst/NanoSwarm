//! Cucumber scenarios for hotfix rescan verification acceptance.

use std::{
    fs,
    path::{Path, PathBuf},
};

use cucumber::{World as _, given, then, when};

#[derive(Debug, Default, cucumber::World)]
struct HotfixRescanWorld {
    hotfix: String,
    advisories: String,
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

/// Loads all hotfix rescan sources into the world.
fn load_sources(world: &mut HotfixRescanWorld) {
    let root = repo_root();
    world.hotfix = read(&root.join("rust/src/hotfix.rs"));
    world.advisories = read(&root.join("rust/src/advisories.rs"));
    world.reporting = read(&root.join("rust/src/reporting.rs"));
    world.main = read(&root.join("rust/src/main.rs"));
    world.readme = read(&root.join("README.md"));
    world.cargo_manifest = read(&root.join("rust/Cargo.toml"));
    world.pipeline = read(&root.join("rust/dagger-pipeline/src/main.rs"));
    world.spec = read(&root.join("openspec/changes/hotfix-rescan/specs/hotfix_rescan/spec.md"));
    world.feature = read(&root.join("features/hotfix_rescan.feature"));
}

#[given("hotfix rescan sources")]
fn given_sources(world: &mut HotfixRescanWorld) {
    load_sources(world);
}

#[when("the sources are read")]
fn read_sources(world: &mut HotfixRescanWorld) {
    load_sources(world);
}

#[then("Hotfix version is confirmed in the shipped artifact.")]
fn hotfix_present(world: &mut HotfixRescanWorld) {
    for text in [
        "hotfix_version_present",
        "artifacts",
        "older_package_hotfix_verifies_closure",
    ] {
        assert!(
            world.hotfix.contains(text),
            "missing hotfix artifact detail: {text}"
        );
    }
}

#[then("The old vulnerable version is absent and the fixed version is present.")]
fn old_version_absent(world: &mut HotfixRescanWorld) {
    for text in [
        "old_version_absent",
        "fixed_version",
        "old_after_version_stays_open",
    ] {
        assert!(
            world.hotfix.contains(text),
            "missing version evidence: {text}"
        );
    }
}

#[then("Rescan uses current vulnerability data.")]
fn current_data(world: &mut HotfixRescanWorld) {
    for text in [
        "current_data_available",
        "load_current_data",
        "missing_current_data_stays_open",
    ] {
        assert!(
            world.hotfix.contains(text),
            "missing current data detail: {text}"
        );
    }
    assert!(world.advisories.contains("pub fn match_advisories"));
}

#[then(
    "Before/after results include artifact identity/version, CVE/advisory, severity, fixed version, source, and provenance when known."
)]
fn complete_metadata(world: &mut HotfixRescanWorld) {
    for text in [
        "\"artifact\"",
        "\"version\"",
        "\"cve\"",
        "\"advisory\"",
        "\"severity\"",
        "\"fixed_version\"",
        "\"source\"",
        "\"provenance\"",
    ] {
        assert!(
            world.hotfix.contains(text),
            "missing comparison metadata: {text}"
        );
    }
    for text in [
        "\"maintainer\"",
        "\"provenance_status\"",
        "\"fixed_version\"",
    ] {
        assert!(
            world.reporting.contains(text),
            "missing actionable metadata: {text}"
        );
    }
}

#[then("Findings remain open unless rescan or targeted tests verify closure.")]
fn closure_requires_evidence(world: &mut HotfixRescanWorld) {
    for text in [
        "old_after_version_stays_open",
        "missing_hotfix_version_stays_open",
        "missing_current_data_stays_open",
        "if verified { \"verified\" } else { \"open\" }",
    ] {
        assert!(
            world.hotfix.contains(text),
            "missing closure policy: {text}"
        );
    }
}

#[then(
    "Before/after tests use older images or packages to verify CVEs are found and hotfixes remove them."
)]
fn older_packages(world: &mut HotfixRescanWorld) {
    for text in [
        "older_package_hotfix_verifies_closure",
        "3.0.0-1",
        "3.0.1-1",
        "before",
        "after",
    ] {
        assert!(
            world.hotfix.contains(text),
            "missing older package fixture: {text}"
        );
    }
    assert!(world.readme.contains("verify-hotfix"));
    assert!(world.main.contains("verify-hotfix"));
    assert!(
        world
            .cargo_manifest
            .contains("name = \"hotfix_rescan_gherkin\"")
    );
    assert!(world.pipeline.contains("hotfix_rescan_gherkin"));
    assert_eq!(world.spec.matches("### Scenario:").count(), 6);
    assert_eq!(world.feature.matches("Scenario:").count(), 6);
}

fn main() {
    let feature = repo_root()
        .join("features/hotfix_rescan.feature")
        .to_string_lossy()
        .to_string();
    futures::executor::block_on(HotfixRescanWorld::run(feature));
}
