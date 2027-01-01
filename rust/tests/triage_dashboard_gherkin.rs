//! Cucumber acceptance tests for the unified read-only triage dashboard.

use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

use cucumber::{World as _, given, then, when};
use serde_json::{Value, json};

#[derive(Debug, Default, cucumber::World)]
struct TriageDashboardWorld {
    repo_root: PathBuf,
    report_dir: PathBuf,
    output: String,
    panel: String,
    dashboard: String,
    main: String,
    cargo: String,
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

/// Loads the QML, Rust, documentation, and validation sources.
fn load_sources(world: &mut TriageDashboardWorld) {
    let root = repo_root();
    world.repo_root = root.clone();
    world.panel = read(&root.join("Panel.qml"));
    world.dashboard = read(&root.join("rust/src/dashboard.rs"));
    world.main = read(&root.join("rust/src/main.rs"));
    world.cargo = read(&root.join("rust/Cargo.toml"));
    world.pipeline = read(&root.join("rust/dagger-pipeline/src/main.rs"));
    world.readme = read(&root.join("README.md"));
    world.spec =
        read(&root.join("openspec/changes/triage-dashboard/specs/triage_dashboard/spec.md"));
    world.feature = read(&root.join("features/triage_dashboard.feature"));
}

/// Writes made-up normalized reports for all dashboard layers.
fn write_reports(world: &mut TriageDashboardWorld) {
    world.repo_root = repo_root();
    world.report_dir =
        std::env::temp_dir().join(format!("nanoswarm-dashboard-cli-{}", std::process::id()));
    fs::create_dir_all(&world.report_dir).expect("create made-up report directory");
    let reports = [
        (
            "omarchy-cve-report.json",
            json!({
                "section": "omarchy",
                "findings": [{"cve":"CVE-2026-0001","package":"openssl","installed_version":"3.0.0","severity":"high","status":"affected","fix":{"status":"available","fixed_version":"3.0.1"},"source":"Arch Security Tracker","provenance":{"maintainer":"Example Packager","upstream_url":"https://example.test/openssl","repository_url":"https://example.test/repo","contribution_channel":"unknown","sbom_provenance":"unknown"}}],
                "uncovered": [{"package":"pacman","installed_version":"6.0","status":"uncovered","reason":"no matching advisory"}]
            }),
        ),
        (
            "arch-cve-report.json",
            json!({
                "section": "arch",
                "findings": [{"cve":"CVE-2026-0002","package":"zlib","installed_version":"1.3","severity":"critical","status":"affected","fix":{"status":"none"},"source":"OSV"}],
                "uncovered": []
            }),
        ),
        (
            "kernel-cve.json",
            json!({
                "section": "kernel",
                "findings": [{"cve":"CVE-2026-0003","package":"linux","installed_version":"6.12","severity":"medium","status":"affected","fix":{"status":"available","fixed_version":"6.12.1"},"source":"OSV"}],
                "uncovered": []
            }),
        ),
        (
            "configuration-cve-report.json",
            json!({
                "section": "configuration",
                "findings": [
                    {"cve":"HARDENING-firewall","package":"firewall","configuration":"firewall","severity":"high","status":"affected"},
                    {"cve":"HARDENING-listening-port","package":"listening-port","configuration":"listening-port","severity":"high","status":"affected"}
                ],
                "uncovered": [],
                "checks": [{"check":"listening-port","status":"available"}]
            }),
        ),
        (
            "docker-cve-report.json",
            json!({
                "section": "docker",
                "findings": [{"cve":"CVE-2026-0004","image":"older/arch:latest","package":"openssl","installed_version":"3.0.0","severity":"critical","status":"affected","fix":{"status":"available","fixed_version":"3.0.1"},"source":"trivy","provenance":{"maintainer":"Example Image Maintainer","upstream_url":"https://example.test/image","repository_url":"https://example.test/docker","contribution_channel":"unknown","sbom_provenance":"unknown"}}],
                "uncovered": []
            }),
        ),
    ];
    for (name, report) in reports {
        fs::write(
            world.report_dir.join(name),
            serde_json::to_string(&report).unwrap(),
        )
        .expect("write made-up normalized report");
    }
}

/// Runs the real dashboard CLI and captures its JSON output.
fn run_dashboard(world: &mut TriageDashboardWorld) {
    let output = Command::new(env!("CARGO_BIN_EXE_nanoswarm"))
        .args(["dashboard-status"])
        .arg(&world.report_dir)
        .output()
        .expect("run dashboard-status");
    assert!(
        output.status.success(),
        "dashboard-status failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    world.output = String::from_utf8(output.stdout).expect("utf8 dashboard output");
}

/// Finds a dashboard section by its stable identifier.
fn section<'a>(dashboard: &'a Value, id: &str) -> &'a Value {
    dashboard["sections"]
        .as_array()
        .unwrap()
        .iter()
        .find(|section| section["id"] == id)
        .unwrap()
}

#[given("made-up normalized reports")]
fn given_reports(world: &mut TriageDashboardWorld) {
    write_reports(world);
}

#[when("`nanoswarm dashboard-status` is run")]
fn run_status(world: &mut TriageDashboardWorld) {
    run_dashboard(world);
}

#[then(
    "all installed artifact layers are listed with severity-sorted findings and fixed versions and sources."
)]
fn unified_layers(world: &mut TriageDashboardWorld) {
    let dashboard: Value = serde_json::from_str(&world.output).unwrap();
    for id in [
        "omarchy",
        "arch",
        "kernel",
        "configuration",
        "docker",
        "ports",
    ] {
        assert!(
            section(&dashboard, id)["entries"].as_array().unwrap().len() > 0,
            "missing {id}"
        );
    }
    let omarchy = section(&dashboard, "omarchy");
    assert_eq!(omarchy["entries"][0]["severity"], "high");
    assert!(
        omarchy["entries"][0]["detail"]
            .as_str()
            .unwrap()
            .contains("Fixed version: 3.0.1")
    );
    assert!(
        omarchy["entries"][0]["detail"]
            .as_str()
            .unwrap()
            .contains("Example Packager")
    );
    assert!(section(&dashboard, "docker")["highest_severity"] == "critical");
    assert_eq!(
        section(&dashboard, "ports")["entries"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let _ = fs::remove_dir_all(&world.report_dir);
}

#[given("an empty report directory")]
fn given_empty_reports(world: &mut TriageDashboardWorld) {
    world.repo_root = repo_root();
    world.report_dir =
        std::env::temp_dir().join(format!("nanoswarm-dashboard-empty-{}", std::process::id()));
    fs::create_dir_all(&world.report_dir).unwrap();
}

#[then("missing reports and ports remain unavailable rather than safe.")]
fn unavailable_reports(world: &mut TriageDashboardWorld) {
    let dashboard: Value = serde_json::from_str(&world.output).unwrap();
    assert!(
        dashboard["sections"]
            .as_array()
            .unwrap()
            .iter()
            .all(|section| section["status"] == "unavailable")
    );
    assert_eq!(dashboard["policy"]["read_only"], true);
    assert_eq!(dashboard["policy"]["external_submissions"], false);
    let _ = fs::remove_dir_all(&world.report_dir);
}

#[given("dashboard sources")]
fn given_dashboard_sources(world: &mut TriageDashboardWorld) {
    load_sources(world);
}

#[when("the sources are read")]
fn read_dashboard_sources(world: &mut TriageDashboardWorld) {
    load_sources(world);
}

#[then("selectable entries show readable evidence, remediation, provenance, and HTTPS-only links.")]
fn readable_details(world: &mut TriageDashboardWorld) {
    for needle in [
        "showDashboardEntry",
        "entry.detail",
        "Text.PlainText",
        "detailLink",
        "Only validated HTTPS links",
    ] {
        assert!(
            world.panel.contains(needle),
            "missing panel detail contract: {needle}"
        );
    }
    for needle in [
        "finding_detail",
        "Fixed version",
        "Evidence",
        "Remediation",
        "Provenance",
        "upstream_links",
    ] {
        assert!(
            world.dashboard.contains(needle),
            "missing dashboard detail contract: {needle}"
        );
    }
}

#[given("dashboard refresh sources")]
fn given_refresh_sources(world: &mut TriageDashboardWorld) {
    load_sources(world);
}

#[when("the refresh sources are read")]
fn read_refresh_sources(world: &mut TriageDashboardWorld) {
    load_sources(world);
}

#[then("per-layer summaries and selection are refreshed after scans.")]
fn refreshed_dashboard(world: &mut TriageDashboardWorld) {
    for needle in [
        "refreshDashboard",
        "dashboardStatusProcess",
        "dashboardSummary",
        "packageScanProcess",
        "showDashboardEntry",
    ] {
        assert!(
            world.panel.contains(needle),
            "missing refresh contract: {needle}"
        );
    }
    assert!(world.panel.contains("root.refreshDashboard()"));
}

#[given("dashboard validation sources")]
fn given_validation_sources(world: &mut TriageDashboardWorld) {
    load_sources(world);
}

#[when("the validation sources are read")]
fn read_validation_sources(world: &mut TriageDashboardWorld) {
    load_sources(world);
}

#[then("the direct read-only CLI and dedicated validation target are present.")]
fn validation_registered(world: &mut TriageDashboardWorld) {
    assert!(world.main.contains("dashboard-status"));
    assert!(world.dashboard.contains("\"read_only\": true"));
    assert!(world.dashboard.contains("\"external_submissions\": false"));
    assert!(world.cargo.contains("name = \"triage_dashboard_gherkin\""));
    assert!(world.pipeline.contains("triage_dashboard_gherkin"));
    assert!(world.readme.contains("#21"));
    assert!(world.readme.contains("dashboard-status"));
    assert!(
        world
            .readme
            .contains("GitHub Actions runners and workflows are never run")
    );
    assert!(world.spec.contains("### Scenario:"));
    assert!(world.feature.contains("Scenario:"));
}

fn main() {
    let feature = repo_root()
        .join("features/triage_dashboard.feature")
        .to_string_lossy()
        .to_string();
    futures::executor::block_on(TriageDashboardWorld::run(feature));
}
