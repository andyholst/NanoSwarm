//! Cucumber acceptance tests for per-view and global NanoSwarm scanning controls.

use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

use cucumber::{World as _, given, then, when};
use serde_json::{Value, json};

#[derive(Debug, Default, cucumber::World)]
struct AllViewScanningWorld {
    repo_root: PathBuf,
    report_dir: PathBuf,
    output: String,
    panel: String,
    main: String,
    all_views: String,
    dashboard: String,
    reporting: String,
    cargo: String,
    pipeline: String,
    readme: String,
    spec: String,
    feature: String,
    command_outputs: Vec<Output>,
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

/// Runs the real NanoSwarm CLI and records its output for assertions.
fn run_cli(world: &mut AllViewScanningWorld, args: &[String]) {
    let output = Command::new(env!("CARGO_BIN_EXE_nanoswarm"))
        .args(args)
        .output()
        .unwrap_or_else(|error| panic!("run {}: {error}", args.join(" ")));
    world.command_outputs.push(output);
}

/// Creates a fresh made-up report directory for a command scenario.
fn fresh_command_dir(name: &str) -> PathBuf {
    let root =
        std::env::temp_dir().join(format!("nanoswarm-all-view-{name}-{}", std::process::id()));
    if root.exists() {
        fs::remove_dir_all(&root).expect("clear old made-up report directory");
    }
    fs::create_dir_all(&root).expect("create made-up report directory");
    root
}

/// Loads QML, Rust, documentation, and validation sources.
fn load_sources(world: &mut AllViewScanningWorld) {
    let root = repo_root();
    world.repo_root = root.clone();
    world.panel = read(&root.join("Panel.qml"));
    world.main = read(&root.join("rust/src/main.rs"));
    world.all_views = read(&root.join("rust/src/all_views.rs"));
    world.dashboard = read(&root.join("rust/src/dashboard.rs"));
    world.reporting = read(&root.join("rust/src/reporting.rs"));
    world.cargo = read(&root.join("rust/Cargo.toml"));
    world.pipeline = read(&root.join("rust/dagger-pipeline/src/main.rs"));
    world.readme = read(&root.join("README.md"));
    world.spec =
        read(&root.join("openspec/changes/all-view-scanning/specs/all_view_scanning/spec.md"));
    world.feature = read(&root.join("features/all_view_scanning.feature"));
}

/// Writes made-up uncovered and unavailable reports for the real dashboard CLI.
fn write_reports(world: &mut AllViewScanningWorld) {
    load_sources(world);
    world.report_dir = std::env::temp_dir().join(format!(
        "nanoswarm-all-view-dashboard-{}",
        std::process::id()
    ));
    fs::create_dir_all(&world.report_dir).expect("create made-up report directory");
    let arch = json!({
        "schema":"nanoswarm.cve-report.v1",
        "section":"arch",
        "findings":[],
        "uncovered":[{"package":"zlib","status":"uncovered"}]
    });
    let configuration = json!({
        "schema":"nanoswarm.cve-report.v1",
        "section":"configuration",
        "findings":[],
        "uncovered":[],
        "unavailable_sources":[{"source":"firewall","status":"unavailable","reason":"made-up unavailable"}]
    });
    fs::write(
        world.report_dir.join("arch-cve-report.json"),
        serde_json::to_string(&arch).unwrap(),
    )
    .unwrap();
    fs::write(
        world.report_dir.join("configuration-cve-report.json"),
        serde_json::to_string(&configuration).unwrap(),
    )
    .unwrap();
}

/// Runs the real read-only dashboard command against the made-up reports.
fn run_dashboard(world: &mut AllViewScanningWorld) {
    let output = Command::new(env!("CARGO_BIN_EXE_nanoswarm"))
        .args(["dashboard-status"])
        .arg(&world.report_dir)
        .output()
        .expect("run dashboard-status");
    assert!(output.status.success(), "dashboard command failed");
    world.output = String::from_utf8(output.stdout).expect("utf8 dashboard");
    let _ = fs::remove_dir_all(&world.report_dir);
}

#[given("all-view scan sources")]
fn given_scan_sources(world: &mut AllViewScanningWorld) {
    load_sources(world);
}

#[when("sources are read")]
fn read_sources(world: &mut AllViewScanningWorld) {
    load_sources(world);
}

#[then("every view has an explicit per-view scan action.")]
fn every_view_has_action(world: &mut AllViewScanningWorld) {
    for needle in [
        "onClicked: root.scanPackageView()",
        "onClicked: root.scanHardeningView()",
        "onClicked: root.generateCveReports()",
        "visible: root.isPackageView",
        "=== \"configuration\" || root.sections[root.selectedIndex] === \"ports\"",
        "=== \"docker\"",
    ] {
        assert!(
            world.panel.contains(needle),
            "missing per-view action: {needle}"
        );
    }
}

#[then("per-view commands target the correct reports.")]
fn per_view_commands(world: &mut AllViewScanningWorld) {
    for needle in [
        "scan-omarchy-packages",
        "scan-arch-packages",
        "kernel-view-scan",
        "scan-hardening",
        "scan-local-images",
        "configuration-cve-report.json",
        "docker-cve-report.json",
    ] {
        assert!(
            world.panel.contains(needle),
            "missing per-view command: {needle}"
        );
    }
}

#[given("a fresh per-view command report directory")]
fn given_fresh_per_view_command_dir(world: &mut AllViewScanningWorld) {
    world.report_dir = fresh_command_dir("per-view-command");
    load_sources(world);
}

#[when("the per-view commands are run")]
fn run_per_view_commands(world: &mut AllViewScanningWorld) {
    let tracker = world.report_dir.join("arch-tracker.json");
    let arch_report = world.report_dir.join("arch-cve-report.json");
    run_cli(
        world,
        &[
            "scan-arch-packages".into(),
            tracker.to_string_lossy().into_owned(),
            arch_report.to_string_lossy().into_owned(),
        ],
    );
    let omarchy_report = world.report_dir.join("omarchy-cve-report.json");
    run_cli(
        world,
        &[
            "scan-omarchy-packages".into(),
            tracker.to_string_lossy().into_owned(),
            omarchy_report.to_string_lossy().into_owned(),
        ],
    );

    let kernel_dir = world.report_dir.join("kernel");
    fs::create_dir_all(&kernel_dir).expect("create kernel report directory");
    run_cli(
        world,
        &[
            "kernel-view-scan".into(),
            kernel_dir.to_string_lossy().into_owned(),
        ],
    );
    let hardening_report = world.report_dir.join("configuration-cve-report.json");
    run_cli(
        world,
        &[
            "scan-hardening".into(),
            hardening_report.to_string_lossy().into_owned(),
        ],
    );

    let docker_dir = world.report_dir.join("docker");
    fs::create_dir_all(&docker_dir).expect("create Docker report directory");
    run_cli(
        world,
        &[
            "scan-local-images".into(),
            docker_dir.to_string_lossy().into_owned(),
        ],
    );
}

#[then("per-view command results have explicit success and failure output.")]
fn per_view_command_results(world: &mut AllViewScanningWorld) {
    let outputs = &world.command_outputs;
    assert_eq!(outputs.len(), 5, "expected five per-view command results");
    for output in &outputs[..2] {
        assert!(
            !output.status.success(),
            "package command unexpectedly succeeded"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("read Arch tracker"),
            "missing tracker error: {stderr}"
        );
        assert!(
            stderr.contains("No such file or directory"),
            "missing tracker detail: {stderr}"
        );
    }

    assert!(
        outputs[2].status.success(),
        "kernel-view-scan failed: {}{}",
        String::from_utf8_lossy(&outputs[2].stdout),
        String::from_utf8_lossy(&outputs[2].stderr)
    );
    let kernel: Value = serde_json::from_slice(
        &fs::read(world.report_dir.join("kernel/kernel-cve.json"))
            .expect("read kernel command report"),
    )
    .expect("parse kernel command report");
    assert_eq!(kernel["section"].as_str(), Some("kernel"));
    assert!(
        kernel["sources"].as_array().is_some_and(|sources| {
            sources.iter().any(|source| {
                source["status"].as_str() == Some("unavailable")
                    && source["reason"]
                        .as_str()
                        .unwrap_or_default()
                        .contains("arch-tracker.json")
            })
        }),
        "kernel command hid unavailable tracker evidence"
    );

    assert!(
        outputs[3].status.success(),
        "scan-hardening failed: {}{}",
        String::from_utf8_lossy(&outputs[3].stdout),
        String::from_utf8_lossy(&outputs[3].stderr)
    );
    let hardening: Value = serde_json::from_slice(
        &fs::read(world.report_dir.join("configuration-cve-report.json"))
            .expect("read hardening command report"),
    )
    .expect("parse hardening command report");
    assert_eq!(hardening["section"].as_str(), Some("configuration"));

    assert!(
        !outputs[4].status.success(),
        "Docker command unexpectedly succeeded"
    );
    let docker_stderr = String::from_utf8_lossy(&outputs[4].stderr);
    assert!(
        docker_stderr.contains("Trivy CLI not found"),
        "missing Docker error: {docker_stderr}"
    );
    let _ = fs::remove_dir_all(&world.report_dir);
}

#[then("the global action invokes the direct all-view scanner.")]
fn global_action(world: &mut AllViewScanningWorld) {
    assert!(world.panel.contains("onClicked: root.scanAllViews()"));
    assert!(
        world
            .panel
            .contains("root.nanoswarmCommand([\"scan-all-views\", root.reportDirectory()])")
    );
    for needle in [
        "write_omarchy_report",
        "write_arch_report",
        "scan_kernel_view",
        "write_hardening_report",
        "scan_local_images",
    ] {
        assert!(
            world.all_views.contains(needle),
            "missing global scanner: {needle}"
        );
    }
}

#[given("a fresh global command report directory")]
fn given_fresh_global_command_dir(world: &mut AllViewScanningWorld) {
    world.report_dir = fresh_command_dir("global-command");
    load_sources(world);
}

#[when("`nanoswarm scan-all-views` is run")]
fn run_global_command(world: &mut AllViewScanningWorld) {
    run_cli(
        world,
        &[
            "scan-all-views".into(),
            world.report_dir.to_string_lossy().into_owned(),
        ],
    );
}

#[then("global command output preserves explicit per-view failures.")]
fn global_command_results(world: &mut AllViewScanningWorld) {
    let output = &world.command_outputs[0];
    assert!(
        output.status.success(),
        "scan-all-views failed: {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.stderr.is_empty(),
        "unexpected global stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let value: Value = serde_json::from_slice(&output.stdout).expect("parse global command JSON");
    assert_eq!(value["status"].as_str(), Some("partial"));
    let views = value["views"].as_array().expect("global command views");
    assert_eq!(views.len(), 6, "global command did not report every view");
    let view = |id: &str| {
        views
            .iter()
            .find(|view| view["id"].as_str() == Some(id))
            .unwrap_or_else(|| panic!("missing global command view {id}"))
    };
    for (id, error) in [
        ("omarchy", "read Arch tracker"),
        ("arch", "read Arch tracker"),
        ("docker", "Trivy CLI not found"),
    ] {
        let result = view(id);
        assert_eq!(result["status"].as_str(), Some("unavailable"));
        assert!(
            result["error"].as_str().unwrap_or_default().contains(error),
            "missing {id} error output: {result}"
        );
    }
    let _ = fs::remove_dir_all(&world.report_dir);
}

#[given("configuration and port sources")]
fn given_configuration_sources(world: &mut AllViewScanningWorld) {
    load_sources(world);
}

#[when("configuration and port sources are read")]
fn read_configuration_sources(world: &mut AllViewScanningWorld) {
    load_sources(world);
}

#[then("configuration and ports share one hardening report.")]
fn shared_hardening_report(world: &mut AllViewScanningWorld) {
    assert!(world.all_views.contains("configuration-cve-report.json"));
    assert!(world.all_views.contains("\"id\": \"ports\""));
    assert!(world.all_views.contains("\"status\": \"derived\""));
    assert!(world.dashboard.contains("fn ports_section"));
    assert!(!world.all_views.contains("ports-view-scan"));
    assert!(!world.panel.contains("ports-view-scan"));
}

#[given("made-up all-view reports")]
fn given_dashboard_reports(world: &mut AllViewScanningWorld) {
    write_reports(world);
}

#[when("`nanoswarm dashboard-status` is run")]
fn run_made_up_dashboard(world: &mut AllViewScanningWorld) {
    run_dashboard(world);
}

#[then("global results and failures remain explicit per view.")]
fn explicit_global_results(world: &mut AllViewScanningWorld) {
    let value: Value = serde_json::from_str(&world.output).expect("dashboard JSON");
    let sections = value["sections"].as_array().expect("dashboard sections");
    let status = |id: &str| {
        sections
            .iter()
            .find(|section| section["id"].as_str() == Some(id))
            .unwrap_or_else(|| panic!("missing dashboard section {id}"))["status"]
            .as_str()
            .unwrap()
    };
    assert_eq!(status("arch"), "uncovered");
    assert_eq!(status("configuration"), "unavailable");
    assert_eq!(status("ports"), "unavailable");
    assert!(world.all_views.contains("unavailable_report"));
    assert!(world.all_views.contains("\"partial\""));
}

#[given("runtime safety sources")]
fn given_runtime_sources(world: &mut AllViewScanningWorld) {
    load_sources(world);
}

#[then("global scanning remains direct and read-only.")]
fn runtime_boundary(world: &mut AllViewScanningWorld) {
    assert!(world.all_views.contains("fs::create_dir_all(report_dir)"));
    assert!(world.all_views.contains("write_json"));
    assert!(!world.all_views.contains("Command::new(\"make\")"));
    assert!(!world.all_views.contains("dagger run"));
    assert!(!world.panel.contains("make scan"));
    assert!(!world.panel.contains("dagger run"));
    assert!(!world.panel.contains("quickshell"));
    assert!(world.reporting.contains("automatic_external_submissions"));
    assert!(!world.reporting.contains("Command::new(\"gh\")"));
}

#[given("validation sources")]
fn given_validation_sources(world: &mut AllViewScanningWorld) {
    load_sources(world);
}

#[when("validation sources are read")]
fn read_validation_sources(world: &mut AllViewScanningWorld) {
    load_sources(world);
}

#[then("all-view scanning validation is registered.")]
fn validation_registered(world: &mut AllViewScanningWorld) {
    assert!(world.cargo.contains("name = \"all_view_scanning_gherkin\""));
    assert!(world.pipeline.contains("all_view_scanning_gherkin"));
    assert!(world.main.contains("scan-all-views"));
    assert!(world.readme.contains("#46"));
    assert!(world.readme.contains("scan-all-views"));
    assert!(world.readme.contains("hooks/pr-preflight.sh"));
    assert_eq!(world.spec.matches("### Scenario:").count(), 9);
    assert_eq!(world.feature.matches("Scenario:").count(), 9);
}

fn main() {
    let feature = repo_root()
        .join("features/all_view_scanning.feature")
        .to_string_lossy()
        .to_string();
    futures::executor::block_on(AllViewScanningWorld::run(feature));
}
