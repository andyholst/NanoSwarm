//! Cucumber scenarios for NanoSwarm PR #16 refactoring acceptance criteria.

use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

use cucumber::{World as _, given, then, when};

#[derive(Debug, Default, cucumber::World)]
struct RefactorWorld {
    repo_root: PathBuf,
    input_path: PathBuf,
    source: String,
    agents: String,
    command_passed: bool,
    benchmark_passed: bool,
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("repository root")
        .to_path_buf()
}

fn set_repo_root(world: &mut RefactorWorld) {
    world.repo_root = repo_root();
}

#[given("the Rust backend workspace")]
fn given_rust_workspace(world: &mut RefactorWorld) {
    set_repo_root(world);
}

#[given("made-up vulnerable package input")]
fn given_made_up_input(world: &mut RefactorWorld) {
    set_repo_root(world);
    world.input_path = world.repo_root.join("refactor-input.tmp");
    fs::write(&world.input_path, "z|low\na|critical\nb|HIGH\na|high\n")
        .expect("write made-up input");
}

#[given("1000 made-up vulnerability lines")]
fn given_benchmark_input(world: &mut RefactorWorld) {
    set_repo_root(world);
}

#[when("the Rust source and AGENTS.md are read")]
fn read_source_and_agents(world: &mut RefactorWorld) {
    world.source =
        fs::read_to_string(world.repo_root.join("rust/src/main.rs")).expect("read Rust source");
    world.agents = fs::read_to_string(world.repo_root.join("AGENTS.md")).expect("read AGENTS.md");
}

#[then("refactoring documentation is present")]
fn refactoring_documentation_is_present(world: &mut RefactorWorld) {
    assert!(world.source.starts_with("//!"));
    assert!(world.source.contains("fn parse_line"));
    assert!(
        world
            .agents
            .contains("Never run GitHub Actions runners or workflows")
    );
}

#[when("the nanoswarm CLI is run with the input")]
fn run_cli_with_input(world: &mut RefactorWorld) {
    let manifest = world.repo_root.join("rust/Cargo.toml");
    let output = Command::new("cargo")
        .args(["run", "--manifest-path"])
        .arg(&manifest)
        .args(["--bin", "nanoswarm", "--"])
        .arg(&world.input_path)
        .current_dir(&world.repo_root)
        .output()
        .expect("run nanoswarm CLI");
    let text = String::from_utf8(output.stdout).expect("utf8 stdout");
    let _ = fs::remove_file(&world.input_path);
    world.command_passed = output.status.success();
    assert!(
        world.command_passed,
        "nanoswarm CLI failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(text, "critical|a\nhigh|a\nhigh|b\nlow|z\n");
}

#[then("vulnerabilities are sorted by severity")]
fn vulnerabilities_are_sorted(world: &mut RefactorWorld) {
    assert!(world.command_passed);
}

#[when("the parse benchmark is run")]
fn run_parse_benchmark(world: &mut RefactorWorld) {
    let manifest = world.repo_root.join("rust/Cargo.toml");
    let output = Command::new("cargo")
        .args(["test", "--manifest-path"])
        .arg(&manifest)
        .args(["--bin", "nanoswarm", "benchmark_parse_input"])
        .current_dir(&world.repo_root)
        .output()
        .expect("run parse benchmark");
    world.benchmark_passed = output.status.success();
    assert!(
        world.benchmark_passed,
        "benchmark failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[then("the benchmark completes")]
fn benchmark_completes(world: &mut RefactorWorld) {
    assert!(world.benchmark_passed);
}

fn main() {
    let feature = repo_root()
        .join("features/refactor.feature")
        .to_string_lossy()
        .to_string();
    futures::executor::block_on(RefactorWorld::run(feature));
}
