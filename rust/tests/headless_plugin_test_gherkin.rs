//! Cucumber scenarios for complete NanoSwarm reinstall and headless GUI integration.

use std::{
    env, fs,
    path::{Path, PathBuf},
    process::Command,
};

use cucumber::{World as _, given, then, when};
use serde_json::Value;

const PLUGIN_ID: &str = "io.github.andyholst.nanoswarm";

/// Shared state for headless plugin integration scenarios.
#[derive(Debug, Default, cucumber::World)]
struct HeadlessPluginTestWorld {
    repo_root: PathBuf,
    agents: String,
    bar_widget: String,
    pipeline: String,
    integration_passed: bool,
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

#[given("the headless plugin validation sources")]
fn given_validation_sources(world: &mut HeadlessPluginTestWorld) {
    world.repo_root = repo_root();
}

#[given("the NanoSwarm plugin directory")]
fn given_plugin_directory(world: &mut HeadlessPluginTestWorld) {
    world.repo_root = repo_root();
}

#[when("the validation sources are read")]
fn read_validation_sources(world: &mut HeadlessPluginTestWorld) {
    world.agents = read(&world.repo_root.join("AGENTS.md"));
    world.bar_widget = read(&world.repo_root.join("BarWidget.qml"));
    world.pipeline = read(&world.repo_root.join("rust/dagger-pipeline/src/main.rs"));
}

#[then("AGENTS requires complete reinstall and headless GUI validation")]
fn agents_require_complete_headless_validation(world: &mut HeadlessPluginTestWorld) {
    assert!(world.agents.contains("Before creating or updating a PR"));
    assert!(
        world
            .agents
            .contains("completely remove, reinstall, and enable")
    );
    assert!(world.agents.contains("forced offscreen"));
    assert!(world.agents.contains("omarchy plugin list --json"));
    assert!(world.pipeline.contains("headless_preview_command"));
    assert!(world.pipeline.contains("verify_plugin_enabled"));
}

#[then("preview mode skips the layer-shell panel")]
fn preview_mode_skips_layer_shell_panel(world: &mut HeadlessPluginTestWorld) {
    assert!(
        world
            .bar_widget
            .contains("readonly property bool previewMode: moduleName === \"preview\"")
    );
    assert!(world.bar_widget.contains("active: !root.previewMode"));
    assert!(
        world
            .pipeline
            .contains("run_plugin_validate(&installed_plugin_dir(&home))")
    );
}

#[when("the complete reinstall and headless GUI integration test is run")]
fn run_complete_reinstall_and_headless_gui(world: &mut HeadlessPluginTestWorld) {
    let remove = Command::new("omarchy")
        .args(["plugin", "remove", PLUGIN_ID, "--yes"])
        .env("OMARCHY_SHELL_IPC_TIMEOUT", "30s")
        .output()
        .expect("remove NanoSwarm");
    assert!(
        remove.status.success(),
        "plugin remove failed: {}",
        String::from_utf8_lossy(&remove.stderr)
    );

    let add = Command::new("omarchy")
        .args(["plugin", "add"])
        .arg(&world.repo_root)
        .args(["--enable", "--yes"])
        .env("OMARCHY_SHELL_IPC_TIMEOUT", "30s")
        .output()
        .expect("reinstall NanoSwarm");
    assert!(
        add.status.success(),
        "plugin add failed: {}",
        String::from_utf8_lossy(&add.stderr)
    );

    let home = env::var("HOME").expect("HOME is set");
    let installed = Path::new(&home)
        .join(".config/omarchy/plugins")
        .join(PLUGIN_ID);
    let preview = Command::new("env")
        .args([
            "QT_QPA_PLATFORM=offscreen",
            "QT_QUICK_BACKEND=software",
            "omarchy",
            "agent",
            "look",
            "plugin",
        ])
        .arg(&installed)
        .env("OMARCHY_SHELL_IPC_TIMEOUT", "30s")
        .output()
        .expect("render installed NanoSwarm offscreen");
    let preview_stdout = String::from_utf8_lossy(&preview.stdout);
    assert!(
        preview.status.success(),
        "headless preview failed: {}{}",
        preview_stdout,
        String::from_utf8_lossy(&preview.stderr)
    );
    assert!(
        preview_stdout.contains("screenshot:") && preview_stdout.contains("widget:"),
        "headless preview did not report a rendered widget: {preview_stdout}"
    );
    assert!(
        !preview_stdout.contains("jq: parse error")
            && !String::from_utf8_lossy(&preview.stderr).contains("jq: parse error"),
        "headless preview emitted a JSON probe error"
    );

    let list = Command::new("omarchy")
        .args(["plugin", "list", "--json"])
        .env("OMARCHY_SHELL_IPC_TIMEOUT", "30s")
        .output()
        .expect("list installed plugins");
    assert!(
        list.status.success(),
        "plugin list failed: {}",
        String::from_utf8_lossy(&list.stderr)
    );
    let plugins: Vec<Value> =
        serde_json::from_slice(&list.stdout).expect("parse omarchy plugin list JSON");
    assert!(
        plugins.iter().any(|plugin| {
            plugin.get("id").and_then(|value| value.as_str()) == Some(PLUGIN_ID)
                && plugin.get("enabled").and_then(|value| value.as_bool()) == Some(true)
        }),
        "NanoSwarm is not installed and enabled after reinstall"
    );
    world.integration_passed = true;
}

#[then("the complete reinstall and headless GUI integration test passes")]
fn complete_reinstall_and_headless_gui_pass(world: &mut HeadlessPluginTestWorld) {
    assert!(world.integration_passed);
}

fn main() {
    let feature = repo_root()
        .join("features/headless_plugin_test.feature")
        .to_string_lossy()
        .to_string();
    futures::executor::block_on(HeadlessPluginTestWorld::run(feature));
}
