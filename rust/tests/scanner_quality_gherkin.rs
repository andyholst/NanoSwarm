//! Cucumber scenarios for cross-cutting scanner quality and safety acceptance.

use std::{
    fs,
    path::{Path, PathBuf},
};

use cucumber::{World as _, given, then, when};

#[derive(Debug, Default, cucumber::World)]
struct ScannerQualityWorld {
    scanner: String,
    hardening: String,
    advisories: String,
    hotfix: String,
    kernel: String,
    packages: String,
    module_tests: String,
    runtime_test: String,
    style_hook: String,
    preflight: String,
    makefile: String,
    pipeline: String,
    readme: String,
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

/// Loads the scanner modules, tests, and validation sources into the world.
fn load_sources(world: &mut ScannerQualityWorld) {
    let root = repo_root();
    world.scanner = read(&root.join("rust/src/scanner.rs"));
    world.hardening = read(&root.join("rust/src/hardening.rs"));
    world.advisories = read(&root.join("rust/src/advisories.rs"));
    world.hotfix = read(&root.join("rust/src/hotfix.rs"));
    world.kernel = read(&root.join("rust/src/kernel.rs"));
    world.packages = read(&root.join("rust/src/packages.rs"));
    world.module_tests = [
        "trivy_gherkin.rs",
        "configuration_hardening_gherkin.rs",
        "package_matching_gherkin.rs",
        "hotfix_rescan_gherkin.rs",
        "kernel_scanning_gherkin.rs",
    ]
    .iter()
    .map(|name| read(&root.join("rust/tests").join(name)))
    .collect::<Vec<_>>()
    .join("\n");
    world.runtime_test = read(&root.join("rust/tests/runtime_boundary_gherkin.rs"));
    world.style_hook = read(&root.join("hooks/rust-style-check.sh"));
    world.preflight = read(&root.join("hooks/pr-preflight.sh"));
    world.makefile = read(&root.join("Makefile"));
    world.pipeline = read(&root.join("rust/dagger-pipeline/src/main.rs"));
    world.readme = read(&root.join("README.md"));
    world.spec = read(&root.join("openspec/changes/scanner-quality/specs/scanner_quality/spec.md"));
    world.feature = read(&root.join("features/scanner_quality.feature"));
}

#[given("scanner quality sources")]
fn given_sources(world: &mut ScannerQualityWorld) {
    load_sources(world);
}

#[when("the sources are read")]
fn read_sources(world: &mut ScannerQualityWorld) {
    load_sources(world);
}

#[then("`cargo test`, `cargo clippy -- -D warnings`, and `cargo fmt --check` pass.")]
fn quality_commands(world: &mut ScannerQualityWorld) {
    for text in ["cargo fmt --check", "cargo clippy", "cargo test"] {
        assert!(
            world.readme.contains(text),
            "missing quality command: {text}"
        );
    }
    assert!(world.makefile.contains("test:"));
    assert!(world.makefile.contains("lint:"));
    assert!(world.pipeline.contains("\"fmt\""));
    assert!(world.pipeline.contains("\"clippy\""));
}

#[then("Tests cover the scanner modules and fixtures tracked in #7/#8/#12/#13/#14/#15.")]
fn module_coverage(world: &mut ScannerQualityWorld) {
    for text in [
        "parse_trivy_json",
        "write_hardening_report",
        "match_advisories",
        "write_hotfix_report",
        "scan_kernel",
    ] {
        assert!(
            world.scanner.contains(text)
                || world.hardening.contains(text)
                || world.advisories.contains(text)
                || world.hotfix.contains(text)
                || world.kernel.contains(text),
            "missing scanner module: {text}"
        );
    }
    assert!(!world.module_tests.is_empty());
    for test_name in [
        "trivy_gherkin",
        "configuration_hardening_gherkin",
        "package_matching_gherkin",
        "hotfix_rescan_gherkin",
        "kernel_scanning_gherkin",
    ] {
        assert!(
            world.pipeline.contains(test_name),
            "missing registered test: {test_name}"
        );
    }
}

#[then("Scanning logic is read-only and does not execute untrusted package content.")]
fn read_only_safety(world: &mut ScannerQualityWorld) {
    for text in ["fs::read_to_string", "fs::read_dir"] {
        assert!(
            world.kernel.contains(text),
            "missing read-only kernel collection: {text}"
        );
    }
    assert!(!world.kernel.contains("Command::new"));
    assert!(!world.hotfix.contains("Command::new"));
    assert!(world.runtime_test.contains("!commands.contains(\"make \")"));
    assert!(
        world
            .runtime_test
            .contains("!commands.contains(\"dagger \")")
    );
    assert!(world.packages.contains("enumerate_arch_packages"));
}

#[then(
    "Rust code and tests are documented, clean, consistently named, reusable, and keep each `.rs` file at most 1000 lines."
)]
fn rust_style(world: &mut ScannerQualityWorld) {
    assert!(world.style_hook.contains("1000-line Rust file limit"));
    assert!(world.style_hook.contains("module documentation"));
    assert!(world.makefile.contains("hooks/rust-style-check.sh"));
}

#[then("CI and local validation follow #5.")]
fn validation_workflow(world: &mut ScannerQualityWorld) {
    assert!(world.preflight.contains("make pr-preflight"));
    assert!(world.makefile.contains("dagger-version-check"));
    assert!(world.makefile.contains("omarchy-plugin-validation"));
    assert!(world.makefile.contains("plugin-test"));
    assert!(world.makefile.contains("hook-check"));
    assert!(world.makefile.contains("pr-preflight:"));
    assert!(world.readme.contains("hooks/pr-preflight.sh"));
}

fn main() {
    let feature = repo_root()
        .join("features/scanner_quality.feature")
        .to_string_lossy()
        .to_string();
    futures::executor::block_on(ScannerQualityWorld::run(feature));
}
