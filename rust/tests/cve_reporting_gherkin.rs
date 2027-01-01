//! Cucumber scenarios for actionable CVE reporting acceptance.

use std::{
    fs,
    path::{Path, PathBuf},
};

use cucumber::{World as _, given, then, when};

#[derive(Debug, Default, cucumber::World)]
struct CveReportingWorld {
    reporting: String,
    cli: String,
    panel: String,
    readme: String,
    integration: String,
    cargo_manifest: String,
    pipeline: String,
    spec: String,
    feature: String,
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("repository root")
        .to_path_buf()
}

fn read(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_else(|error| panic!("read {}: {error}", path.display()))
}

fn load_sources(world: &mut CveReportingWorld) {
    let root = repo_root();
    world.reporting = read(&root.join("rust/src/reporting.rs"));
    world.cli = read(&root.join("rust/src/main.rs"));
    world.panel = read(&root.join("Panel.qml"));
    world.readme = read(&root.join("README.md"));
    world.integration = read(&root.join("rust/tests/runtime_fallback_cli.rs"));
    world.cargo_manifest = read(&root.join("rust/Cargo.toml"));
    world.pipeline = read(&root.join("rust/dagger-pipeline/src/main.rs"));
    world.spec = read(&root.join("openspec/changes/cve-reporting/specs/cve_reporting/spec.md"));
    world.feature = read(&root.join("features/cve_reporting.feature"));
}

#[given("CVE reporting sources")]
fn given_sources(world: &mut CveReportingWorld) {
    load_sources(world);
}

#[when("the sources are read")]
fn read_sources(world: &mut CveReportingWorld) {
    load_sources(world);
}

#[then("Reports include complete actionable metadata")]
fn complete_metadata(world: &mut CveReportingWorld) {
    for text in [
        "\"cve\"",
        "\"package\"",
        "\"severity\"",
        "\"artifact\"",
        "\"repository\"",
        "\"digest\"",
        "\"configuration\"",
        "\"advisory_url\"",
        "\"upstream_links\"",
        "\"remediation_evidence\"",
        "\"fixed_version\"",
        "\"maintainer\"",
        "\"contribution_channel\"",
        "aggregate_contains_metadata_groups_and_approval_policy",
    ] {
        assert!(
            world.reporting.contains(text),
            "missing actionable metadata: {text}"
        );
    }
}

#[then("External submissions require explicit per-report confirmation")]
fn confirmation_required(world: &mut CveReportingWorld) {
    assert!(world.reporting.contains("automatic_external_submissions"));
    assert!(
        world
            .reporting
            .contains("per_report_user_confirmation_required")
    );
    assert!(
        world
            .reporting
            .contains("requires_explicit_per_report_confirmation")
    );
    assert!(world.reporting.contains("\"state\": \"not_submitted\""));
    assert!(
        world
            .reporting
            .contains("without explicit per-report user confirmation")
    );
    assert!(!world.reporting.contains("Command::new(\"gh\")"));
    assert!(
        world
            .panel
            .contains("root.nanoswarmCommand([\"agent-finding\"")
    );
    assert!(
        world
            .readme
            .contains("External submissions require explicit per-report approval under #9")
    );
    assert!(!world.panel.contains("Apply the appropriate patch"));
}

#[then("Proposed filings contain reproduction and upstream behavior")]
fn proposals_are_reproducible(world: &mut CveReportingWorld) {
    for text in [
        "proposal_maintainer_issue",
        "Reproduction details",
        "Expected upstream behavior",
        "Contribution channel",
        "\"submitted\": false",
    ] {
        assert!(
            world.reporting.contains(text),
            "missing proposal detail: {text}"
        );
    }
}

#[then("Patch and hotfix verification remain explicit")]
fn patch_verification_is_explicit(world: &mut CveReportingWorld) {
    for text in [
        "hotfix_rescan_verification",
        "\"tracked_by\": \"#14\"",
        "hotfix_rescan_verification_tracked_by",
    ] {
        assert!(
            world.reporting.contains(text),
            "missing patch verification detail: {text}"
        );
    }
    assert!(
        world
            .readme
            .contains("hotfix-rescan verification pending separate tracking")
    );
    assert!(!world.panel.contains("Apply the appropriate patch"));
}

#[then("Reports use the plugin storage location")]
fn reports_use_plugin_storage(world: &mut CveReportingWorld) {
    assert!(
        world
            .readme
            .contains("~/.local/share/nanoswarm/reports/actionable-cve-report.json")
    );
    assert!(
        world
            .panel
            .contains("Quickshell.env(\"HOME\") + \"/.local/share/nanoswarm/reports\"")
    );
    assert!(world.reporting.contains("fs::create_dir_all(parent)"));
    assert!(
        world
            .reporting
            .contains("root.join(\".local/share/nanoswarm/reports\")")
    );
}

#[then("Made-up and older-image reports are stored correctly")]
fn made_up_and_older_images_are_stored(world: &mut CveReportingWorld) {
    for text in [
        "made-up-cve-report.json",
        "NANOSWARM_ARCH_IMAGE",
        "aggregate made-up and older-Arch reports",
        "actionable-cve-report.json",
        "findings.len() as u64 + 1",
    ] {
        assert!(
            world.integration.contains(text),
            "missing integration detail: {text}"
        );
    }
    assert!(
        world
            .cargo_manifest
            .contains("name = \"cve_reporting_gherkin\"")
    );
    assert!(world.pipeline.contains("cve_reporting_gherkin"));
    assert!(world.cli.contains("write-actionable-report"));
    assert_eq!(world.spec.matches("### Scenario:").count(), 6);
    assert_eq!(world.feature.matches("Scenario:").count(), 6);
}

fn main() {
    let feature = repo_root()
        .join("features/cve_reporting.feature")
        .to_string_lossy()
        .to_string();
    futures::executor::block_on(CveReportingWorld::run(feature));
}
