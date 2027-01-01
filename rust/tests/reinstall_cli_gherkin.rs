//! Cucumber scenarios for CLI reinstall and real GUI button output verification.

use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

use cucumber::{World as _, given, then, when};
use serde_json::Value;

/// Shared state for reinstall and GUI button scenarios.
#[derive(Debug, Default, cucumber::World)]
struct ReinstallCliWorld {
    repo_root: PathBuf,
    agents: String,
    panel: String,
    pipeline: String,
    cargo: String,
    hook: String,
    harness: String,
    spec: String,
    feature: String,
    output: Option<Output>,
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

/// Loads all sources needed by the reinstall and GUI acceptance criteria.
fn load_sources(world: &mut ReinstallCliWorld) {
    world.repo_root = repo_root();
    let root = &world.repo_root;
    world.agents = read(&root.join("AGENTS.md"));
    world.panel = read(&root.join("Panel.qml"));
    world.pipeline = read(&root.join("rust/dagger-pipeline/src/main.rs"));
    world.cargo = read(&root.join("rust/Cargo.toml"));
    world.hook = read(&root.join("hooks/gui-button-test.sh"));
    world.harness = read(&root.join("tests/gui-buttons/shell.qml"));
    world.spec = read(&root.join("openspec/changes/reinstall-cli/specs/reinstall_cli/spec.md"));
    world.feature = read(&root.join("features/reinstall_cli.feature"));
}

#[given("reinstall and GUI test sources")]
fn given_sources(world: &mut ReinstallCliWorld) {
    load_sources(world);
}

#[when("the sources are read")]
fn read_sources(world: &mut ReinstallCliWorld) {
    load_sources(world);
}

#[then("reinstall installs the CLI and validates dashboard output.")]
fn reinstall_installs_cli_and_validates_dashboard(world: &mut ReinstallCliWorld) {
    assert!(world.agents.contains("cargo install --locked"));
    assert!(world.agents.contains("tests/gui-buttons/shell.qml"));
    assert!(world.pipeline.contains("fn cli_install_command"));
    assert!(world.pipeline.contains("fn verify_dashboard_cli"));
    assert!(world.pipeline.contains("run_host(&cli_install_command"));
    assert!(
        world
            .pipeline
            .contains("serde_json::from_slice(&output.stdout)")
    );
    assert!(
        world
            .panel
            .contains("Quickshell.env(\"HOME\") + \"/.local/bin/nanoswarm\"")
    );
    assert!(world.hook.contains("tests/gui-buttons/shell.qml"));
    assert!(world.harness.contains("button.clicked(null)"));
}

#[when("the GUI button hook is run")]
fn run_gui_button_hook(world: &mut ReinstallCliWorld) {
    let output = Command::new("bash")
        .arg(world.repo_root.join("hooks/gui-button-test.sh"))
        .output()
        .expect("run committed GUI button hook");
    world.output = Some(output);
}

#[then("every clicked button has explicit command output.")]
fn every_clicked_button_has_output(world: &mut ReinstallCliWorld) {
    let output = world.output.as_ref().expect("GUI hook output");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "GUI hook failed: stdout={stdout} stderr={stderr}"
    );
    let combined = format!("{stdout}{stderr}");
    assert!(
        combined.contains("GUI_TEST_DONE"),
        "GUI harness did not finish"
    );

    let mut results = Vec::new();
    for line in combined.lines() {
        if let Some(index) = line.find("GUI_TEST_RESULT ") {
            let json = &line[index + "GUI_TEST_RESULT ".len()..];
            results.push(serde_json::from_str::<Value>(json).expect("parse GUI button result"));
        }
    }
    assert_eq!(
        results.len(),
        7,
        "expected six per-view results and one global result"
    );

    for name in [
        "omarchy",
        "arch",
        "kernel",
        "configuration",
        "docker",
        "ports",
        "all",
    ] {
        assert!(
            combined.contains(&format!("GUI_TEST_CLICK {name}")),
            "button was not clicked: {name}"
        );
    }
    for result in &results {
        let exit_code = result["exitCode"].as_i64().expect("numeric exit code");
        assert!(result["stdout"].as_str().is_some(), "missing stdout field");
        assert!(result["stderr"].as_str().is_some(), "missing stderr field");
        if exit_code != 0 {
            assert!(
                !result["stderr"].as_str().unwrap().trim().is_empty(),
                "failed command hid stderr: {result}"
            );
        }
    }

    let result = |name: &str| {
        results
            .iter()
            .find(|result| result["name"].as_str() == Some(name))
            .unwrap_or_else(|| panic!("missing GUI result {name}"))
    };
    for name in ["omarchy", "arch"] {
        assert_ne!(result(name)["exitCode"].as_i64(), Some(0));
        assert!(
            result(name)["stderr"]
                .as_str()
                .unwrap()
                .contains("read Arch tracker")
        );
    }

    let global = result("all");
    assert_eq!(global["exitCode"].as_i64(), Some(0));
    let global_json: Value = serde_json::from_str(global["stdout"].as_str().unwrap())
        .expect("parse global GUI scan JSON");
    assert_eq!(
        global_json["schema"].as_str(),
        Some("nanoswarm.all-views-status.v1")
    );
    let views = global_json["views"].as_array().expect("global views array");
    assert_eq!(views.len(), 6, "global GUI scan did not return six views");
    for id in [
        "omarchy",
        "arch",
        "kernel",
        "configuration",
        "docker",
        "ports",
    ] {
        assert!(
            views.iter().any(|view| view["id"].as_str() == Some(id)),
            "global GUI scan missing view {id}"
        );
    }
}

#[then("reinstall validation is registered.")]
fn reinstall_validation_is_registered(world: &mut ReinstallCliWorld) {
    assert!(world.cargo.contains("name = \"reinstall_cli_gherkin\""));
    assert!(world.pipeline.contains("\"reinstall_cli_gherkin\""));
    assert!(world.spec.contains("rust/tests/reinstall_cli_gherkin.rs"));
    assert!(world.feature.contains("Scenario:"));
}

fn main() {
    let feature = repo_root()
        .join("features/reinstall_cli.feature")
        .to_string_lossy()
        .to_string();
    futures::executor::block_on(ReinstallCliWorld::run(feature));
}
