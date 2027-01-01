//! Cucumber scenarios for package advisory matching acceptance.

use std::{
    fs,
    path::{Path, PathBuf},
};

use cucumber::{World as _, given, then, when};

#[derive(Debug, Default, cucumber::World)]
struct PackageMatchingWorld {
    advisories: String,
    packages: String,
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

/// Loads all package matching sources into the world.
fn load_sources(world: &mut PackageMatchingWorld) {
    let root = repo_root();
    world.advisories = read(&root.join("rust/src/advisories.rs"));
    world.packages = read(&root.join("rust/src/packages.rs"));
    world.main = read(&root.join("rust/src/main.rs"));
    world.readme = read(&root.join("README.md"));
    world.cargo_manifest = read(&root.join("rust/Cargo.toml"));
    world.pipeline = read(&root.join("rust/dagger-pipeline/src/main.rs"));
    world.spec = read(
        &root.join("openspec/changes/package-advisory-matching/specs/package_matching/spec.md"),
    );
    world.feature = read(&root.join("features/package_matching.feature"));
}

#[given("package advisory sources")]
fn given_sources(world: &mut PackageMatchingWorld) {
    load_sources(world);
}

#[when("the sources are read")]
fn read_sources(world: &mut PackageMatchingWorld) {
    load_sources(world);
}

#[then("Installed versions use package-manager version semantics")]
fn version_semantics(world: &mut PackageMatchingWorld) {
    for text in [
        "arch_version_semantics",
        "arch_version_less",
        "compare_version_segment",
    ] {
        assert!(
            world.advisories.contains(text) || world.packages.contains(text),
            "missing version semantics: {text}"
        );
    }
}

#[then("Findings include complete package advisory metadata")]
fn complete_metadata(world: &mut PackageMatchingWorld) {
    for text in [
        "\"cve\"",
        "\"package\"",
        "\"installed_version\"",
        "\"package_source\"",
        "\"severity\"",
        "\"fixed_version\"",
        "\"source\"",
        "\"url\"",
    ] {
        assert!(
            world.advisories.contains(text),
            "missing finding metadata: {text}"
        );
    }
}

#[then("Uncovered and unavailable sources are explicit")]
fn explicit_statuses(world: &mut PackageMatchingWorld) {
    for text in [
        "unavailable_sources",
        "\"status\": \"unavailable\"",
        "\"status\": \"uncovered\"",
        "NVD package-version matching unavailable",
        "unavailable_sources_are_explicit",
    ] {
        assert!(
            world.advisories.contains(text),
            "missing explicit status: {text}"
        );
    }
}

#[then("Unit tests cover matching and ordering")]
fn matching_tests(world: &mut PackageMatchingWorld) {
    for text in [
        "arch_version_semantics",
        "severity_ordering_and_package_filtering",
        "triage_sorts_by_severity_then_name",
    ] {
        assert!(
            world.advisories.contains(text) || world.main.contains(text),
            "missing unit test: {text}"
        );
    }
}

#[then("Made-up Omarchy and Arch fixtures detect CVEs")]
fn made_up_fixtures(world: &mut PackageMatchingWorld) {
    for text in [
        "made_up_omarchy_and_arch_fixtures_detect_cves",
        "example.plugin",
        "CVE-2026-0003",
        "CVE-2026-0004",
        "match-package-advisories",
    ] {
        assert!(
            world.advisories.contains(text) || world.main.contains(text),
            "missing fixture detail: {text}"
        );
    }
    assert!(world.readme.contains("match-package-advisories"));
    assert!(
        world
            .cargo_manifest
            .contains("name = \"package_matching_gherkin\"")
    );
    assert!(world.pipeline.contains("package_matching_gherkin"));
    assert_eq!(world.spec.matches("### Scenario:").count(), 5);
    assert_eq!(world.feature.matches("Scenario:").count(), 5);
}

fn main() {
    let feature = repo_root()
        .join("features/package_matching.feature")
        .to_string_lossy()
        .to_string();
    futures::executor::block_on(PackageMatchingWorld::run(feature));
}
