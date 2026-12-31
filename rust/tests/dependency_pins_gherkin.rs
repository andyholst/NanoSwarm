//! Cucumber acceptance tests for immutable dependency and CLI pins.

use cucumber::{World as _, given, then, when};
use std::{
    fs,
    path::{Path, PathBuf},
};

#[derive(Debug, Default, cucumber::World)]
struct DependencyPinsWorld {
    repo_root: PathBuf,
    cargo_manifest: String,
    pipeline_manifest: String,
    cargo_lock: String,
    pipeline_lock: String,
    packages: String,
    local_scan: String,
    pins: String,
    pipeline: String,
    hook: String,
    makefile: String,
}

/// Returns the repository root from the Cargo manifest directory.
fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("Cargo manifest must have a parent")
        .to_path_buf()
}

/// Reads a repository file as UTF-8 text.
fn read(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_else(|error| panic!("read {}: {error}", path.display()))
}

/// Returns whether a dependency requirement is an exact pin.
fn is_exact_pin(spec: &str) -> bool {
    spec.starts_with('=')
}

/// Returns whether an image reference is digest-pinned.
fn is_digest_pinned(image: &str) -> bool {
    image.contains("@sha256:")
}

/// Returns whether lockfile text contains a package name and exact version.
fn lock_has_version(text: &str, name: &str, version: &str) -> bool {
    text.contains(&format!("name = \"{name}\""))
        && text.contains(&format!("version = \"{version}\""))
}

/// Loads Cargo manifests and lockfiles.
fn load_lockfiles(world: &mut DependencyPinsWorld) {
    world.repo_root = repo_root();
    world.cargo_manifest = read(&world.repo_root.join("rust/Cargo.toml"));
    world.pipeline_manifest = read(&world.repo_root.join("rust/dagger-pipeline/Cargo.toml"));
    world.cargo_lock = read(&world.repo_root.join("rust/Cargo.lock"));
    world.pipeline_lock = read(&world.repo_root.join("rust/dagger-pipeline/Cargo.lock"));
}

/// Loads the package metadata implementation.
fn load_packages(world: &mut DependencyPinsWorld) {
    world.repo_root = repo_root();
    world.packages = read(&world.repo_root.join("rust/src/packages.rs"));
}

/// Loads fallback CLI and digest modules.
fn load_fallback(world: &mut DependencyPinsWorld) {
    world.repo_root = repo_root();
    world.packages = read(&world.repo_root.join("rust/src/packages.rs"));
    world.local_scan = read(&world.repo_root.join("rust/src/local_scan.rs"));
    world.pins = read(&world.repo_root.join("rust/src/pins.rs"));
}

/// Loads the Dagger pipeline and Rust sources.
fn load_pipeline_sources(world: &mut DependencyPinsWorld) {
    world.repo_root = repo_root();
    world.pipeline = read(&world.repo_root.join("rust/dagger-pipeline/src/main.rs"));
    world.packages = read(&world.repo_root.join("rust/src/packages.rs"));
    world.local_scan = read(&world.repo_root.join("rust/src/local_scan.rs"));
    world.pins = read(&world.repo_root.join("rust/src/pins.rs"));
}

/// Loads the validation pipeline.
fn load_validation(world: &mut DependencyPinsWorld) {
    world.repo_root = repo_root();
    world.pipeline = read(&world.repo_root.join("rust/dagger-pipeline/src/main.rs"));
}

/// Loads the pin checker and Makefile.
fn load_pin_checker(world: &mut DependencyPinsWorld) {
    world.repo_root = repo_root();
    world.hook = read(&world.repo_root.join("hooks/rust-pin-check.sh"));
    world.makefile = read(&world.repo_root.join("Makefile"));
}

/// Loads runtime-boundary files.
fn load_runtime(world: &mut DependencyPinsWorld) {
    world.repo_root = repo_root();
    world.makefile = read(&world.repo_root.join("Makefile"));
    world.pipeline = read(&world.repo_root.join("rust/dagger-pipeline/src/main.rs"));
}

#[given("Cargo manifests and lockfiles")]
fn given_lockfiles(world: &mut DependencyPinsWorld) {
    load_lockfiles(world);
}

#[when("the manifests and lockfiles are read")]
fn read_lockfiles(world: &mut DependencyPinsWorld) {
    load_lockfiles(world);
}

/// Checks exact dependency requirements and lockfile versions.
#[then("every direct dependency is exactly pinned and each lockfile contains the pinned version")]
fn exact_dependencies_locked(world: &mut DependencyPinsWorld) {
    for spec in [
        "bollard = \"=0.22.0\"",
        "eyre = \"=0.6.12\"",
        "futures-util = \"=0.3.34\"",
        "serde_json = \"=1.0.157\"",
        "sha2 = \"=0.10.9\"",
        "tokio = { version = \"=1.55.1\"",
        "ureq = \"=3.6.1\"",
        "cucumber = \"=0.20.2\"",
        "futures = \"=0.3.34\"",
    ] {
        assert!(
            world.cargo_manifest.contains(spec),
            "missing exact pin: {spec}"
        );
    }
    for spec in [
        "dagger-sdk = \"=1.0.0\"",
        "eyre = \"=0.6.14\"",
        "tokio = { version = \"=1.55.1\"",
        "tracing-subscriber = \"=0.3.24\"",
    ] {
        assert!(
            world.pipeline_manifest.contains(spec),
            "missing pipeline pin: {spec}"
        );
    }
    assert!(lock_has_version(&world.cargo_lock, "sha2", "0.10.9"));
    assert!(lock_has_version(
        &world.pipeline_lock,
        "dagger-sdk",
        "1.0.0"
    ));
}

#[given("packages.rs")]
fn given_packages(world: &mut DependencyPinsWorld) {
    load_packages(world);
}

#[when("packages.rs is read")]
fn read_packages(world: &mut DependencyPinsWorld) {
    load_packages(world);
}

/// Checks that package CLIs were replaced by direct Rust metadata parsing.
#[then("pacman and omarchy plugin-list commands are absent and direct metadata parsing is present")]
fn metadata_parsing_replaces_clis(world: &mut DependencyPinsWorld) {
    assert!(!world.packages.contains("Command::new(\"pacman\")"));
    assert!(!world.packages.contains("\"plugin\", \"list\", \"--json\""));
    assert!(world.packages.contains("parse_pacman_desc"));
    assert!(world.packages.contains("collect_plugin_packages"));
}

#[given("the fallback modules")]
fn given_fallback(world: &mut DependencyPinsWorld) {
    load_fallback(world);
}

#[when("packages.rs, local_scan.rs, and pins.rs are read")]
fn read_fallback(world: &mut DependencyPinsWorld) {
    load_fallback(world);
}

/// Checks immutable Omarchy and Trivy digest pins and direct invocation.
#[then("Omarchy agent and Trivy have immutable SHA-256 pins and direct invocation checks")]
fn fallback_clis_are_pinned(world: &mut DependencyPinsWorld) {
    assert!(world.packages.contains("OMARCHY_AGENT_SHA256"));
    assert!(world.packages.contains("verify_omarchy_agent_cli"));
    assert!(world.packages.contains("Command::new(OMARCHY_AGENT_CLI)"));
    assert!(world.local_scan.contains("TRIVY_CLI_SHA256"));
    assert!(world.local_scan.contains("verify_trivy_cli"));
    assert!(world.pins.contains("Sha256::digest"));
}

#[given("pin validation rules")]
fn given_pin_rules(world: &mut DependencyPinsWorld) {
    world.repo_root = repo_root();
}

#[when("fixture strings are evaluated")]
fn evaluate_pin_fixtures(_world: &mut DependencyPinsWorld) {}

/// Checks negative fixtures for missing pins, mutable tags, and lockfile drift.
#[then("unpinned dependencies, mutable image tags, and lockfile drift are rejected")]
fn rejects_invalid_pin_fixtures(_world: &mut DependencyPinsWorld) {
    assert!(!is_exact_pin("0.22.0"));
    assert!(is_exact_pin("=0.22.0"));
    assert!(!is_digest_pinned("cgr.dev/chainguard/rust:latest"));
    assert!(is_digest_pinned("cgr.dev/chainguard/rust@sha256:abc123"));
    let drift = "name = \"sha2\"\nversion = \"0.10.8\"";
    assert!(!lock_has_version(drift, "sha2", "0.10.9"));
}

#[given("the pipeline and Rust sources")]
fn given_pipeline_sources(world: &mut DependencyPinsWorld) {
    load_pipeline_sources(world);
}

#[when("the pipeline and Rust sources are read")]
fn read_pipeline_sources(world: &mut DependencyPinsWorld) {
    load_pipeline_sources(world);
}

/// Checks that mutable dependency and remote git operations are absent.
#[then("no cargo install --git, git clone, git fetch, git pull, or mutable image tag is present")]
fn no_mutable_or_remote_operations(world: &mut DependencyPinsWorld) {
    for source in [
        &world.pipeline,
        &world.packages,
        &world.local_scan,
        &world.pins,
    ] {
        for forbidden in ["cargo install --git", "git clone", "git fetch", "git pull"] {
            assert!(
                !source.contains(forbidden),
                "forbidden operation: {forbidden}"
            );
        }
    }
    assert!(!world.pipeline.contains("cgr.dev/chainguard/rust:latest"));
}

#[given("the validation pipeline")]
fn given_validation(world: &mut DependencyPinsWorld) {
    load_validation(world);
}

#[when("the pipeline is read")]
fn read_validation(world: &mut DependencyPinsWorld) {
    load_validation(world);
}

/// Checks digest-pinned Wolfi images and exact bash pin.
#[then("RUST_IMAGE and WOLFI_IMAGE are digest-pinned and bash has an exact version pin")]
fn validation_images_are_pinned(world: &mut DependencyPinsWorld) {
    assert!(
        world
            .pipeline
            .contains("RUST_IMAGE: &str = \"cgr.dev/chainguard/rust@sha256:")
    );
    assert!(
        world
            .pipeline
            .contains("WOLFI_IMAGE: &str = \"cgr.dev/chainguard/wolfi-base@sha256:")
    );
    assert!(world.pipeline.contains("bash=5.3-r15"));
}

#[given("the pin checker and Makefile")]
fn given_pin_checker(world: &mut DependencyPinsWorld) {
    load_pin_checker(world);
}

#[when("the hook script and Makefile are read")]
fn read_pin_checker(world: &mut DependencyPinsWorld) {
    load_pin_checker(world);
}

/// Checks that the hook validates dependencies, lockfiles, images, and Cargo.
#[then("exact pins, lockfile drift, image digests, and pinned Cargo are checked")]
fn pin_checker_covers_validation(world: &mut DependencyPinsWorld) {
    assert!(world.hook.contains("lockfile drift"));
    assert!(world.hook.contains("cargo 1.101.0"));
    assert!(world.hook.contains("bash=5.3-r15"));
    assert!(world.makefile.contains("dagger-version-check"));
}

#[given("the Makefile and Dagger pipeline")]
fn given_runtime_boundary(world: &mut DependencyPinsWorld) {
    load_runtime(world);
}

#[when("the Makefile and pipeline are read")]
fn read_runtime_boundary(world: &mut DependencyPinsWorld) {
    load_runtime(world);
}

/// Checks that Make and Dagger do not execute application runtime commands.
#[then("scan targets and nanoswarm runtime invocation are absent")]
fn runtime_boundary_is_enforced(world: &mut DependencyPinsWorld) {
    for target in [
        "scan-image",
        "scan-local-images",
        "scan-arch-packages",
        "scan-omarchy-packages",
    ] {
        assert!(
            !world.makefile.contains(target),
            "Make scan target remains: {target}"
        );
    }
    assert!(!world.pipeline.contains("\"nanoswarm\".into()"));
}

fn main() {
    let feature = repo_root()
        .join("features/dependency_pins.feature")
        .to_string_lossy()
        .to_string();
    futures::executor::block_on(DependencyPinsWorld::run(feature));
}
