//! Cucumber scenarios for NanoSwarm PR #11 Trivy image scanning.

use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

use cucumber::{World as _, given, then, when};

const MADE_UP_REPORT: &str = r#"[{"Target":"older/arch:latest","Vulnerabilities":[{"VulnerabilityID":"CVE-2026-0002","Severity":"LOW","PkgName":"zlib"},{"VulnerabilityID":"CVE-2026-0001","Severity":"CRITICAL","PkgName":"openssl","FixedVersion":"3.0.1"}]}]"#;

#[derive(Debug, Default, cucumber::World)]
struct TrivyWorld {
    repo_root: PathBuf,
    report_path: PathBuf,
    output: String,
    pipeline: String,
    makefile: String,
    readme: String,
    panel: String,
    bar_widget: String,
    command_passed: bool,
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("repository root")
        .to_path_buf()
}

fn set_repo_root(world: &mut TrivyWorld) {
    world.repo_root = repo_root();
}

fn write_report(world: &mut TrivyWorld, name: &str) {
    set_repo_root(world);
    world.report_path = std::env::temp_dir().join(format!(
        "nanoswarm-trivy-{name}-{}.json",
        std::process::id()
    ));
    fs::write(&world.report_path, MADE_UP_REPORT).expect("write made-up Trivy report");
}

fn run_parse_image_report(world: &mut TrivyWorld) {
    let output = Command::new(env!("CARGO_BIN_EXE_nanoswarm"))
        .args(["parse-image-report"])
        .arg(&world.report_path)
        .output()
        .expect("run parse-image-report");
    let _ = fs::remove_file(&world.report_path);
    world.command_passed = output.status.success();
    world.output = String::from_utf8(output.stdout).expect("utf8 stdout");
    assert!(
        world.command_passed,
        "parse-image-report failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[given("made-up Trivy JSON")]
fn given_made_up_trivy_json(world: &mut TrivyWorld) {
    write_report(world, "parse");
}

#[when("the JSON is parsed and sorted")]
fn parse_and_sort_json(world: &mut TrivyWorld) {
    run_parse_image_report(world);
}

#[then("image, package, CVE, severity, fixed version, and source are preserved")]
fn fields_are_preserved(world: &mut TrivyWorld) {
    assert_eq!(
        world.output,
        "older/arch:latest|openssl|CVE-2026-0001|critical|3.0.1\nolder/arch:latest|zlib|CVE-2026-0002|low|\n"
    );
    let scanner = fs::read_to_string(world.repo_root.join("rust/src/scanner.rs"))
        .expect("read scanner source");
    assert!(scanner.contains("source: \"trivy\""));
}

#[given("a made-up image report file")]
fn given_made_up_image_report(world: &mut TrivyWorld) {
    write_report(world, "cli");
}

#[when("`nanoswarm parse-image-report` is run")]
fn run_cli_parse_image_report(world: &mut TrivyWorld) {
    run_parse_image_report(world);
}

#[then("findings are printed in severity order")]
fn findings_are_printed_in_severity_order(world: &mut TrivyWorld) {
    assert!(world.command_passed);
    assert!(
        world
            .output
            .starts_with("older/arch:latest|openssl|CVE-2026-0001|critical|3.0.1\n")
    );
}

#[given("the Dagger validation pipeline")]
fn given_dagger_validation_pipeline(world: &mut TrivyWorld) {
    set_repo_root(world);
}

#[when("the pipeline and Makefile are read")]
fn read_pipeline_and_makefile(world: &mut TrivyWorld) {
    world.pipeline = fs::read_to_string(world.repo_root.join("rust/dagger-pipeline/src/main.rs"))
        .expect("read Dagger pipeline");
    world.makefile = fs::read_to_string(world.repo_root.join("Makefile")).expect("read Makefile");
}

#[then("application scan stages and Make scan targets are absent while Rust report tests remain")]
fn scanner_is_validation_only(world: &mut TrivyWorld) {
    for stage in [
        "scan-image",
        "scan-local-images",
        "scan-arch-packages",
        "scan-omarchy-packages",
    ] {
        assert!(
            !world.pipeline.contains(stage),
            "Dagger stage remains: {stage}"
        );
        assert!(
            !world.makefile.contains(&format!("{stage}:")),
            "Make target remains: {stage}"
        );
    }
    assert!(!world.pipeline.contains("fn trivy_exec(image_tarball"));
    assert!(!world.pipeline.contains("\"nanoswarm\".into()"));
    assert!(
        world
            .pipeline
            .contains("run_host_checks_command_exit_status")
    );
    let scanner = fs::read_to_string(world.repo_root.join("rust/src/scanner.rs"))
        .expect("read scanner source");
    assert!(scanner.contains("fn parses_trivy_results_object"));
    assert!(scanner.contains("fn write_image_report_round_trip"));
}

#[given("the plugin report directory")]
fn given_plugin_report_directory(world: &mut TrivyWorld) {
    set_repo_root(world);
}

#[when("the Makefile is read")]
fn read_makefile(world: &mut TrivyWorld) {
    world.makefile = fs::read_to_string(world.repo_root.join("Makefile")).expect("read Makefile");
}

#[then(
    "the default report directory is `~/.local/share/nanoswarm/reports`, outside `~/.config/omarchy/plugins`"
)]
fn report_directory_is_outside_plugin_watch(world: &mut TrivyWorld) {
    assert!(
        world
            .makefile
            .contains("REPORT_DIR ?= $(HOME)/.local/share/nanoswarm/reports")
    );
    assert!(
        !world
            .makefile
            .contains("REPORT_DIR ?= $(HOME)/.config/omarchy/plugins")
    );
}

#[given("the direct installed NanoSwarm CLI")]
fn given_direct_installed_cli(world: &mut TrivyWorld) {
    set_repo_root(world);
}

#[when("the README is read")]
fn read_readme(world: &mut TrivyWorld) {
    world.readme = fs::read_to_string(world.repo_root.join("README.md")).expect("read README");
}

#[then("the direct scan command and user data report path are documented")]
fn direct_cli_is_documented(world: &mut TrivyWorld) {
    assert!(world.readme.contains("nanoswarm scan-local-images"));
    assert!(
        world
            .readme
            .contains(".local/share/nanoswarm/reports/report.json")
    );
    assert!(world.readme.contains("Make and Dagger run only tests"));
}

#[given("the mounted NanoSwarm reports folder")]
fn given_mounted_reports_folder(world: &mut TrivyWorld) {
    set_repo_root(world);
}

#[when("the Docker images section is selected")]
fn select_docker_images_section(world: &mut TrivyWorld) {
    world.panel = fs::read_to_string(world.repo_root.join("Panel.qml")).expect("read Panel.qml");
    world.bar_widget =
        fs::read_to_string(world.repo_root.join("BarWidget.qml")).expect("read BarWidget.qml");
}

#[then(
    "`docker-cve-report.json` is displayed in a clickable full-screen detail window; Escape closes it, and the clicked finding shows readable package, severity, fix, and NVD text instead of raw JSON."
)]
fn docker_section_displays_report(world: &mut TrivyWorld) {
    assert!(
        world
            .panel
            .contains("Quickshell.env(\"HOME\") + \"/.local/share/nanoswarm/reports\"")
    );
    assert!(
        world
            .panel
            .contains("root.reportDirectory() + \"/docker-cve-report.json\"")
    );
    assert!(world.panel.contains("imageReportProcess"));
    assert!(world.panel.contains("root.currentImageReport"));
    assert!(world.panel.contains("ListView"));
    assert!(world.panel.contains("imageReportWindow"));
    assert!(world.panel.contains("OverlayWindow"));
    assert!(
        world
            .panel
            .contains("anchors.fill: parent\n      color: root.consolePanel")
    );
    assert!(!world.panel.contains("width: panel.contentWidth"));
    assert!(!world.panel.contains("height: panel.drawnHeight"));
    assert!(
        world
            .panel
            .contains("shown: root.selectedImageReportLine !== \"\"")
    );
    assert!(
        world
            .panel
            .contains("shownKeyboardFocus: WlrKeyboardFocus.Exclusive")
    );
    assert!(
        world
            .panel
            .contains("WlrLayershell.namespace: \"nanoswarm-cve-detail\"")
    );
    assert!(world.panel.contains("selectedImageReportIndex"));
    assert!(
        world
            .panel
            .contains("root.currentImageReportLines.indexOf(line)")
    );
    assert!(world.panel.contains("closeImageReportDetail"));
    assert!(
        world
            .panel
            .contains("strings.t(\"detail.loading\").arg(selectedImageReportLine)")
    );
    assert!(!world.panel.contains("PopupCard"));
    assert!(world.panel.contains("Flickable"));
    assert!(world.panel.contains("list-cves"));
    assert!(world.panel.contains("imageReportKeyCatcher"));
    assert!(world.panel.contains("root.close()"));
    let packages = fs::read_to_string(world.repo_root.join("rust/src/packages.rs"))
        .expect("read package detail formatter");
    assert!(packages.contains("fn format_local_finding"));
    assert!(packages.contains("fn format_nvd_record"));
    assert!(packages.contains("ureq::Agent::new_with_config(config)"));
    assert!(!packages.contains("Command::new(\"curl\")"));
    assert!(world.panel.contains("imageDetailProcess"));
    assert!(world.panel.contains("cve-detail-live"));
    assert!(world.panel.contains("cve-live"));
    assert!(world.panel.contains("agentProcess"));
    assert!(world.panel.contains("function showImageReportDetail(line)"));
    assert!(
        world
            .panel
            .contains("String(root.selectedImageReportIndex)")
    );
    assert!(
        world
            .panel
            .contains("onClicked: root.showImageReportDetail(modelData)")
    );
    assert!(world.bar_widget.contains("injectPanel"));
    assert!(world.panel.contains("severityColor"));
}

fn main() {
    let feature = repo_root()
        .join("features/trivy.feature")
        .to_string_lossy()
        .to_string();
    futures::executor::block_on(TrivyWorld::run(feature));
}
