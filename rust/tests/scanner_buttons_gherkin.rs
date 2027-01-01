//! Cucumber acceptance tests for per-view scanner buttons and explicit statuses.

use std::{
    fs,
    path::{Path, PathBuf},
};

use cucumber::{World as _, given, then, when};

#[derive(Debug, Default, cucumber::World)]
struct ScannerButtonsWorld {
    repo_root: PathBuf,
    panel: String,
    main: String,
    kernel: String,
    status: String,
    english: String,
    readme: String,
    cargo: String,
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

/// Loads QML, CLI, report-status, catalog, documentation, and acceptance sources.
fn load_sources(world: &mut ScannerButtonsWorld) {
    let root = repo_root();
    world.repo_root = root.clone();
    world.panel = read(&root.join("Panel.qml"));
    world.main = read(&root.join("rust/src/main.rs"));
    world.kernel = read(&root.join("rust/src/kernel.rs"));
    world.status = read(&root.join("rust/src/view_status.rs"));
    world.english = read(&root.join("i18n/en.json"));
    world.readme = read(&root.join("README.md"));
    world.cargo = read(&root.join("rust/Cargo.toml"));
    world.pipeline = read(&root.join("rust/dagger-pipeline/src/main.rs"));
    world.spec = read(&root.join("openspec/changes/scanner-buttons/specs/scanner_buttons/spec.md"));
    world.feature = read(&root.join("features/scanner_buttons.feature"));
}

#[given("scanner button sources")]
fn given_sources(world: &mut ScannerButtonsWorld) {
    load_sources(world);
}

#[when("the sources are read")]
fn read_sources(world: &mut ScannerButtonsWorld) {
    load_sources(world);
}

#[then("The Omarchy/AUR package view exposes an explicit read-only scan button.")]
fn omarchy_button(world: &mut ScannerButtonsWorld) {
    assert!(world.panel.contains("onClicked: root.scanPackageView()"));
    assert!(
        world
            .panel
            .contains("strings.t(\"scan.\" + root.sections[root.selectedIndex])")
    );
    assert!(world.panel.contains("\"scan-omarchy-packages\""));
    assert!(world.english.contains("\"scan.omarchy\""));
}

#[then("The Arch package view exposes an explicit read-only scan button.")]
fn arch_button(world: &mut ScannerButtonsWorld) {
    assert!(world.panel.contains("onClicked: root.scanPackageView()"));
    assert!(world.panel.contains("\"scan-arch-packages\""));
    assert!(world.english.contains("\"scan.arch\""));
}

#[then("The kernel view exposes an explicit read-only scan button.")]
fn kernel_button(world: &mut ScannerButtonsWorld) {
    assert!(world.panel.contains("\"kernel\""));
    assert!(world.panel.contains("\"kernel-view-scan\""));
    assert!(world.kernel.contains("pub fn scan_kernel_view"));
    assert!(world.main.contains("args[0] == \"kernel-view-scan\""));
    assert!(world.english.contains("\"scan.kernel\""));
}

#[then(
    "Each button invokes the pinned nanoswarm CLI directly and does not require Docker images or Make/Dagger application runtime."
)]
fn direct_cli_boundary(world: &mut ScannerButtonsWorld) {
    for command in [
        "scan-omarchy-packages",
        "scan-arch-packages",
        "kernel-view-scan",
        "package-status",
    ] {
        assert!(
            world.panel.contains(command),
            "missing QML command: {command}"
        );
        assert!(
            world.main.contains(command),
            "missing CLI command: {command}"
        );
    }
    assert!(
        world
            .panel
            .contains("command: root.nanoswarmCommand(root.packageScanCommand())")
    );
    assert!(!world.panel.contains("[\"make\""));
    assert!(!world.panel.contains("[\"dagger\""));
    assert!(!world.kernel.contains("Command::new"));
    assert!(!world.status.contains("Command::new"));
}

#[then(
    "Scan results distinguish vulnerable, uncovered, unavailable, and no-known-vulnerability states."
)]
fn explicit_statuses(world: &mut ScannerButtonsWorld) {
    for state in [
        "vulnerable",
        "uncovered",
        "unavailable",
        "no-known-vulnerability",
    ] {
        assert!(
            world.status.contains(state),
            "missing status implementation: {state}"
        );
        assert!(world.panel.contains(state), "missing QML status: {state}");
    }
    assert!(world.status.contains("unavailable_sources"));
    assert!(world.panel.contains("packageStatusProcess"));
    for key in [
        "status.vulnerable",
        "status.uncovered",
        "status.unavailable",
        "status.noKnownVulnerability",
    ] {
        assert!(world.english.contains(key), "missing translation: {key}");
    }
}

#[then(
    "QML validation and Rust tests cover button actions, CLI boundaries, and explicit statuses."
)]
fn validation_coverage(world: &mut ScannerButtonsWorld) {
    assert!(world.cargo.contains("name = \"scanner_buttons_gherkin\""));
    assert!(world.pipeline.contains("scanner_buttons_gherkin"));
    assert!(world.readme.contains("package-status"));
    assert!(world.readme.contains("kernel-view-scan"));
    assert!(world.spec.contains("### Scenario:"));
    assert!(world.feature.contains("Scenario:"));
}

fn main() {
    let feature = repo_root()
        .join("features/scanner_buttons.feature")
        .to_string_lossy()
        .to_string();
    futures::executor::block_on(ScannerButtonsWorld::run(feature));
}
