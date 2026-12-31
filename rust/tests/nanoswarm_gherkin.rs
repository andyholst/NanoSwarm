//! Cucumber Gherkin scenarios for NanoSwarm PR #6 acceptance criteria.

use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

use cucumber::{World as _, given, then, when};

/// Shared state for NanoSwarm Cucumber scenarios.
#[derive(Debug, Default, cucumber::World)]
struct NanoSwarmWorld {
    repo_root: PathBuf,
    agents: String,
    manifest: String,
    unit_tests_passed: bool,
    cli_tests_passed: bool,
    command_passed: bool,
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("repository root")
        .to_path_buf()
}

fn set_repo_root(world: &mut NanoSwarmWorld) {
    world.repo_root = repo_root();
}

#[given("the NanoSwarm repository")]
fn given_repository(world: &mut NanoSwarmWorld) {
    set_repo_root(world);
}

#[given("the NanoSwarm plugin directory")]
fn given_plugin_directory(world: &mut NanoSwarmWorld) {
    set_repo_root(world);
}

#[given("the Rust backend workspace")]
fn given_rust_workspace(world: &mut NanoSwarmWorld) {
    set_repo_root(world);
}

#[when("the architecture documentation is read")]
fn read_architecture_docs(world: &mut NanoSwarmWorld) {
    world.agents = fs::read_to_string(world.repo_root.join("AGENTS.md")).expect("read AGENTS.md");
    world.manifest =
        fs::read_to_string(world.repo_root.join("manifest.json")).expect("read manifest.json");
}

#[then("the plugin kind and ID are documented")]
fn plugin_kind_and_id_are_documented(world: &mut NanoSwarmWorld) {
    assert!(world.agents.contains("io.github.andyholst.nanoswarm"));
    assert!(world.agents.contains("bar-widget"));
    assert!(world.manifest.contains("\"kinds\": [\"bar-widget\"]"));
    assert!(
        world
            .manifest
            .contains("\"id\": \"io.github.andyholst.nanoswarm\"")
    );
}

#[then("the QML and Rust boundary is documented")]
fn qml_rust_boundary_is_documented(world: &mut NanoSwarmWorld) {
    assert!(world.agents.contains("The Omarchy shell UI must be QML"));
    assert!(world.agents.contains("Rust may provide the backend"));
}

#[when("`omarchy plugin validate` is run")]
fn run_plugin_validation(world: &mut NanoSwarmWorld) {
    let output = Command::new("omarchy")
        .args(["plugin", "validate"])
        .arg(&world.repo_root)
        .current_dir(&world.repo_root)
        .output()
        .expect("run omarchy plugin validate");
    world.command_passed = output.status.success();
    assert!(
        world.command_passed,
        "omarchy plugin validate failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[then("plugin validation succeeds")]
fn plugin_validation_succeeds(world: &mut NanoSwarmWorld) {
    assert!(world.command_passed);
}

#[when("`omarchy agent look plugin` is run")]
fn run_plugin_preview(world: &mut NanoSwarmWorld) {
    let output = Command::new("omarchy")
        .args(["agent", "look", "plugin"])
        .arg(&world.repo_root)
        .current_dir(&world.repo_root)
        .output()
        .expect("run omarchy agent look plugin");
    world.command_passed = output.status.success();
    assert!(
        world.command_passed,
        "omarchy agent look plugin failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[then("the plugin preview renders")]
fn plugin_preview_renders(world: &mut NanoSwarmWorld) {
    assert!(world.command_passed);
    assert!(world.repo_root.join("preview.png").exists());
}

#[when("unit and CLI tests are run")]
fn run_unit_and_cli_tests(world: &mut NanoSwarmWorld) {
    let manifest = world.repo_root.join("rust/Cargo.toml");
    let unit = Command::new("cargo")
        .args(["test", "--manifest-path"])
        .arg(&manifest)
        .args(["--bin", "nanoswarm"])
        .current_dir(&world.repo_root)
        .output()
        .expect("run unit tests");
    world.unit_tests_passed = unit.status.success();
    assert!(
        world.unit_tests_passed,
        "unit tests failed: {}",
        String::from_utf8_lossy(&unit.stderr)
    );

    let cli = Command::new("cargo")
        .args(["test", "--manifest-path"])
        .arg(&manifest)
        .args(["--test", "cli"])
        .current_dir(&world.repo_root)
        .output()
        .expect("run CLI integration tests");
    world.cli_tests_passed = cli.status.success();
    assert!(
        world.cli_tests_passed,
        "CLI integration tests failed: {}",
        String::from_utf8_lossy(&cli.stderr)
    );
}

#[then("all unit and CLI integration tests pass")]
fn all_unit_and_cli_tests_pass(world: &mut NanoSwarmWorld) {
    assert!(world.unit_tests_passed && world.cli_tests_passed);
}

#[when("`cargo clippy -- -D warnings` is run")]
fn run_clippy(world: &mut NanoSwarmWorld) {
    let manifest = world.repo_root.join("rust/Cargo.toml");
    let output = Command::new("cargo")
        .args(["clippy", "--manifest-path"])
        .arg(&manifest)
        .args(["--", "-D", "warnings"])
        .current_dir(&world.repo_root)
        .output()
        .expect("run cargo clippy");
    world.command_passed = output.status.success();
    assert!(
        world.command_passed,
        "cargo clippy failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[then("clippy passes")]
fn clippy_passes(world: &mut NanoSwarmWorld) {
    assert!(world.command_passed);
}

#[when("`cargo fmt --check` is run")]
fn run_formatting_check(world: &mut NanoSwarmWorld) {
    let manifest = world.repo_root.join("rust/Cargo.toml");
    let output = Command::new("cargo")
        .args(["fmt", "--check", "--manifest-path"])
        .arg(&manifest)
        .current_dir(&world.repo_root)
        .output()
        .expect("run cargo fmt --check");
    world.command_passed = output.status.success();
    assert!(
        world.command_passed,
        "cargo fmt --check failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[then("formatting passes")]
fn formatting_passes(world: &mut NanoSwarmWorld) {
    assert!(world.command_passed);
}

fn main() {
    let feature = repo_root()
        .join("features/nanoswarm.feature")
        .to_string_lossy()
        .to_string();
    futures::executor::block_on(NanoSwarmWorld::run(feature));
}
