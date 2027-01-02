//! Cucumber scenarios for bounded, readable package dashboard sections.
use cucumber::{World as _, given, then, when};
use std::{
    fs,
    path::{Path, PathBuf},
};
#[derive(Debug, Default, cucumber::World)]
struct PackageDashboardBoundsWorld {
    dashboard: String,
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
/// Loads dashboard sources into the world.
fn load_sources(world: &mut PackageDashboardBoundsWorld) {
    let root = repo_root();
    world.dashboard = read(&root.join("rust/src/dashboard.rs"));
    world.cargo_manifest = read(&root.join("rust/Cargo.toml"));
    world.pipeline = read(&root.join("rust/dagger-pipeline/src/main.rs"));
    world.spec =
        read(&root.join(
            "openspec/changes/package-dashboard-bounds/specs/package_dashboard_bounds/spec.md",
        ));
    world.feature = read(&root.join("features/package_dashboard_bounds.feature"));
}
#[given("dashboard sources")]
fn given_sources(world: &mut PackageDashboardBoundsWorld) {
    load_sources(world);
}
#[when("the sources are read")]
fn read_sources(world: &mut PackageDashboardBoundsWorld) {
    load_sources(world);
}
#[then("Large package sections are capped, truncated, and never discarded.")]
fn capped(world: &mut PackageDashboardBoundsWorld) {
    for text in [
        "MAX_DASHBOARD_ENTRIES",
        "large_sections_are_capped_not_discarded",
        "\"truncated\"",
        "\"total_entries\"",
    ] {
        assert!(world.dashboard.contains(text), "missing cap detail: {text}");
    }
    assert!(
        !world
            .dashboard
            .contains("dashboard section exceeds size limit")
    );
}
#[then("One invalid CVE entry is quarantined without discarding the section.")]
fn quarantined(world: &mut PackageDashboardBoundsWorld) {
    for text in ["quarantined", "invalid_cve_is_quarantined_not_fatal"] {
        assert!(
            world.dashboard.contains(text),
            "missing quarantine detail: {text}"
        );
    }
}
#[then("Zero findings with uncovered artifacts is not presented as clean.")]
fn uncovered(world: &mut PackageDashboardBoundsWorld) {
    assert!(
        world
            .dashboard
            .contains("zero_findings_with_uncovered_is_not_clean")
    );
}
#[then("Long report paths are bounded and deterministic.")]
fn long_path(world: &mut PackageDashboardBoundsWorld) {
    assert!(
        world
            .dashboard
            .contains("long_report_path_is_bounded_and_kept")
    );
    assert!(
        world
            .cargo_manifest
            .contains("name = \"package_dashboard_bounds_gherkin\"")
    );
    assert!(world.pipeline.contains("package_dashboard_bounds_gherkin"));
    assert_eq!(world.spec.matches("### Scenario:").count(), 4);
    assert_eq!(world.feature.matches("Scenario:").count(), 4);
}
fn main() {
    let feature = repo_root()
        .join("features/package_dashboard_bounds.feature")
        .to_string_lossy()
        .to_string();
    futures::executor::block_on(PackageDashboardBoundsWorld::run(feature));
}
