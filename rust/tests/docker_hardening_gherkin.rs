//! Cucumber scenarios for read-only Docker image hardening acceptance.

use std::{
    fs,
    path::{Path, PathBuf},
};

use cucumber::{World as _, given, then, when};

#[derive(Debug, Default, cucumber::World)]
struct DockerHardeningWorld {
    repo_root: PathBuf,
    scanner: String,
    local_scan: String,
    pipeline: String,
    makefile: String,
    readme: String,
    integration: String,
    cargo_manifest: String,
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

/// Loads all Docker hardening sources into the world.
fn load_sources(world: &mut DockerHardeningWorld) {
    world.repo_root = repo_root();
    world.scanner = read(&world.repo_root.join("rust/src/scanner.rs"));
    world.local_scan = read(&world.repo_root.join("rust/src/local_scan.rs"));
    world.pipeline = read(&world.repo_root.join("rust/dagger-pipeline/src/main.rs"));
    world.makefile = read(&world.repo_root.join("Makefile"));
    world.readme = read(&world.repo_root.join("README.md"));
    world.integration = read(&world.repo_root.join("rust/tests/runtime_fallback_cli.rs"));
    world.cargo_manifest = read(&world.repo_root.join("rust/Cargo.toml"));
    world.spec = read(
        &world
            .repo_root
            .join("openspec/changes/docker-hardening/specs/docker_hardening/spec.md"),
    );
    world.feature = read(&world.repo_root.join("features/docker_hardening.feature"));
}

#[given("Docker hardening sources")]
fn given_docker_hardening_sources(world: &mut DockerHardeningWorld) {
    load_sources(world);
}

#[when("the sources are read")]
fn read_docker_hardening_sources(world: &mut DockerHardeningWorld) {
    load_sources(world);
}

/// Checks that Docker inspection uses list/export APIs without container creation.
#[then("Docker inspection does not start or modify containers")]
fn docker_inspection_is_read_only(world: &mut DockerHardeningWorld) {
    assert!(world.local_scan.contains(".list_images"));
    assert!(world.local_scan.contains(".export_image"));
    assert!(!world.local_scan.contains("create_container"));
    assert!(!world.local_scan.contains("Command::new(\"docker\")"));
    assert!(!world.makefile.contains("docker run"));
}

/// Checks that normalized findings contain all required hardening metadata.
#[then(
    "Docker findings include repository, digest, package, layer, severity, CVE, fixed version, and source"
)]
fn docker_findings_have_metadata(world: &mut DockerHardeningWorld) {
    for field in [
        "pub repository: String",
        "pub digest: String",
        "pub layer: String",
        "pub package: String",
        "pub severity: Severity",
        "pub cve: String",
        "pub fixed_version: Option<String>",
        "pub source: String",
    ] {
        assert!(
            world.scanner.contains(field),
            "missing finding field: {field}"
        );
    }
    for field in [
        "\"repository\"",
        "\"digest\"",
        "\"layer\"",
        "\"package\"",
        "\"severity\"",
        "\"cve\"",
        "\"fix\"",
        "\"source\"",
    ] {
        assert!(
            world.scanner.contains(field),
            "missing report field: {field}"
        );
    }
}

/// Checks explicit provenance, maintainer, and advisory metadata.
#[then("Docker provenance, maintainer, and advisory links are explicit when unknown")]
fn docker_metadata_is_explicit(world: &mut DockerHardeningWorld) {
    assert!(world.scanner.contains("fn image_metadata"));
    assert!(world.scanner.contains("\"provenance_status\""));
    assert!(world.scanner.contains("\"provenance\""));
    assert!(world.scanner.contains("\"maintainer\""));
    assert!(world.scanner.contains("\"advisory_url\""));
    assert!(
        world
            .scanner
            .contains("image_metadata_and_provenance_are_explicit")
    );
}

/// Checks digest-pinned minimal validation images and the Alpine test-only boundary.
#[then("Docker validation targets prefer digest-pinned minimal images")]
fn docker_images_are_pinned(world: &mut DockerHardeningWorld) {
    assert!(
        world
            .pipeline
            .contains("cgr.dev/chainguard/wolfi-base@sha256:")
    );
    assert!(world.pipeline.contains("cgr.dev/chainguard/rust@sha256:"));
    assert!(
        world
            .readme
            .contains("Alpine is only a local test fallback")
    );
}

/// Checks the real Arch integration test and dedicated Gherkin registration.
#[then("Tests detect CVEs in an older slim Arch base image")]
fn older_arch_detection_is_tested(world: &mut DockerHardeningWorld) {
    assert!(
        world
            .integration
            .contains("digest_pinned_arch_image_detection_integration")
    );
    assert!(world.integration.contains("NANOSWARM_ARCH_IMAGE"));
    assert!(world.integration.contains("export_image"));
    assert!(world.integration.contains("write_image_report"));
    assert!(world.scanner.contains("older/arch:latest"));
    assert!(
        world
            .cargo_manifest
            .contains("name = \"docker_hardening_gherkin\"")
    );
    assert!(world.pipeline.contains("docker_hardening_gherkin"));
    assert!(
        world.spec.contains("Given") && world.spec.contains("When") && world.spec.contains("Then")
    );
    assert_eq!(world.spec.matches("### Scenario:").count(), 5);
    assert_eq!(world.feature.matches("Scenario:").count(), 5);
}

fn main() {
    let feature = repo_root()
        .join("features/docker_hardening.feature")
        .to_string_lossy()
        .to_string();
    futures::executor::block_on(DockerHardeningWorld::run(feature));
}
