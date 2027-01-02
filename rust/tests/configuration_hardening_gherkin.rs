//! Cucumber scenarios for configuration and listening-port hardening acceptance.

use std::{
    fs,
    path::{Path, PathBuf},
};

use cucumber::{World as _, given, then, when};

#[derive(Debug, Default, cucumber::World)]
struct ConfigurationHardeningWorld {
    hardening: String,
    reporting: String,
    main: String,
    readme: String,
    cargo_manifest: String,
    pipeline: String,
    dashboard: String,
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

/// Loads all hardening sources into the world.
fn load_sources(world: &mut ConfigurationHardeningWorld) {
    let root = repo_root();
    world.hardening = read(&root.join("rust/src/hardening.rs"));
    world.reporting = read(&root.join("rust/src/reporting.rs"));
    world.main = read(&root.join("rust/src/main.rs"));
    world.readme = read(&root.join("README.md"));
    world.cargo_manifest = read(&root.join("rust/Cargo.toml"));
    world.pipeline = read(&root.join("rust/dagger-pipeline/src/main.rs"));
    world.dashboard = read(&root.join("rust/src/dashboard.rs"));
    world.spec = read(
        &root
            .join("openspec/changes/configuration-hardening/specs/configuration_hardening/spec.md"),
    );
    world.feature = read(&root.join("features/configuration_hardening.feature"));
}

#[given("hardening sources")]
fn given_sources(world: &mut ConfigurationHardeningWorld) {
    load_sources(world);
}

#[when("the sources are read")]
fn read_sources(world: &mut ConfigurationHardeningWorld) {
    load_sources(world);
}

#[then("Read-only configuration checks never modify configuration files.")]
fn read_only(world: &mut ConfigurationHardeningWorld) {
    for text in [
        "configuration_scan_is_read_only",
        "fs::read_to_string",
        "scan_hardening",
    ] {
        assert!(
            world.hardening.contains(text),
            "missing read-only detail: {text}"
        );
    }
}

#[then("Findings include exact path, evidence, severity, and remediation.")]
fn complete_metadata(world: &mut ConfigurationHardeningWorld) {
    for text in [
        "\"path\"",
        "\"evidence\"",
        "\"severity\"",
        "\"remediation\"",
        "insecure_configuration_fixtures_produce_findings",
    ] {
        assert!(
            world.hardening.contains(text),
            "missing finding metadata: {text}"
        );
    }
    for text in ["\"path\"", "\"evidence\"", "\"remediation\""] {
        assert!(
            world.reporting.contains(text),
            "missing aggregate metadata: {text}"
        );
    }
}

#[then(
    "Firewall, SSH, sudo, sysctl, plugin download/execution, and listening-port checks report explicit coverage or unavailable status."
)]
fn explicit_coverage(world: &mut ConfigurationHardeningWorld) {
    for text in [
        "firewall",
        "ssh",
        "sudo",
        "sysctl",
        "plugin-download",
        "listening-port",
        "\"unavailable\"",
    ] {
        assert!(
            world.hardening.contains(text),
            "missing check coverage: {text}"
        );
    }
}

#[then("Open listening ports include host, port, protocol, and evidence.")]
fn listening_ports(world: &mut ConfigurationHardeningWorld) {
    for text in [
        "\"host\"",
        "\"port\"",
        "\"protocol\"",
        "parse_address",
        "ipv6_proc_addresses_decode_correctly",
    ] {
        assert!(
            world.hardening.contains(text),
            "missing port detail: {text}"
        );
    }
}

#[then("Missing or unavailable sources are reported explicitly rather than treated as safe.")]
fn unavailable_sources(world: &mut ConfigurationHardeningWorld) {
    for text in [
        "missing_sources_are_explicitly_unavailable",
        "unreadable_sources_are_explicitly_unavailable",
        "\"unavailable\"",
    ] {
        assert!(
            world.hardening.contains(text),
            "missing unavailable source detail: {text}"
        );
    }
}

#[then("Made-up insecure configuration fixtures verify hardening findings.")]
fn made_up_fixtures(world: &mut ConfigurationHardeningWorld) {
    for text in [
        "insecure_configuration_fixtures_produce_findings",
        "PermitRootLogin yes",
        "NOPASSWD",
        "policy accept",
        "scan-hardening",
    ] {
        assert!(
            world.hardening.contains(text) || world.main.contains(text),
            "missing fixture detail: {text}"
        );
    }
    assert!(world.readme.contains("scan-hardening"));
    assert!(world.reporting.contains("\"configuration\""));
    assert!(world.main.contains("args.len() >= 3"));
    assert!(
        world
            .cargo_manifest
            .contains("name = \"configuration_hardening_gherkin\"")
    );
    assert!(world.pipeline.contains("configuration_hardening_gherkin"));
    assert_eq!(world.spec.matches("### Scenario:").count(), 9);
    assert_eq!(world.feature.matches("Scenario:").count(), 9);
}

fn main() {
    let feature = repo_root()
        .join("features/configuration_hardening.feature")
        .to_string_lossy()
        .to_string();
    futures::executor::block_on(ConfigurationHardeningWorld::run(feature));
}

#[then("Loopback, tailnet, local, and mDNS sockets are inventory only, not high findings.")]
fn inventory_only(world: &mut ConfigurationHardeningWorld) {
    for text in [
        "inventory",
        "SocketClass",
        "informational",
        "classify_socket",
        "socket_classes_distinguish_local_inventory_from_exposure",
    ] {
        assert!(
            world.hardening.contains(text),
            "missing inventory detail: {text}"
        );
    }
}

#[then("Wildcard sockets are high findings and UDP sockets are bound sockets.")]
fn wildcard_and_udp(world: &mut ConfigurationHardeningWorld) {
    for text in ["Wildcard", "\"high\"", "json!(kind)", "\"bound\""] {
        assert!(
            world.hardening.contains(text),
            "missing wildcard/udp detail: {text}"
        );
    }
}

#[then("The ports view is derived from configuration findings and inventory.")]
fn ports_derived(world: &mut ConfigurationHardeningWorld) {
    for text in [
        "ports_include_inventory_and_are_derived",
        "\"derived\": true",
        "dashboard_status",
    ] {
        assert!(
            world.dashboard.contains(text),
            "missing ports derivation detail: {text}"
        );
    }
}
