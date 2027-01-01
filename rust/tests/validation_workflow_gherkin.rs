//! Cucumber scenarios for the local Rust and Omarchy validation workflow.

use std::{
    fs,
    path::{Path, PathBuf},
};

use cucumber::{World as _, given, then, when};

#[derive(Debug, Default, cucumber::World)]
struct ValidationWorkflowWorld {
    repo_root: PathBuf,
    makefile: String,
    pipeline: String,
    agents: String,
    readme: String,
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

/// Loads all validation workflow sources into the world.
fn load_sources(world: &mut ValidationWorkflowWorld) {
    world.repo_root = repo_root();
    world.makefile = read(&world.repo_root.join("Makefile"));
    world.pipeline = read(&world.repo_root.join("rust/dagger-pipeline/src/main.rs"));
    world.agents = read(&world.repo_root.join("AGENTS.md"));
    world.readme = read(&world.repo_root.join("README.md"));
    world.cargo_manifest = read(&world.repo_root.join("rust/Cargo.toml"));
    world.spec = read(
        &world
            .repo_root
            .join("openspec/changes/validation-workflow/specs/validation_workflow/spec.md"),
    );
    world.feature = read(&world.repo_root.join("features/validation_workflow.feature"));
}

#[given("the validation pipeline and Makefile")]
fn given_validation_sources(world: &mut ValidationWorkflowWorld) {
    load_sources(world);
}

#[when("the validation sources are read")]
fn read_validation_sources(world: &mut ValidationWorkflowWorld) {
    load_sources(world);
}

/// Checks that Dagger and SDK pins precede every Make validation stage.
#[then("Dagger and SDK version checks precede every validation stage")]
fn dagger_version_checks_precede_stages(world: &mut ValidationWorkflowWorld) {
    assert!(world.makefile.contains("DAGGER_VERSION ?= 0.21.12"));
    assert!(world.makefile.contains("DAGGER_SDK_VERSION ?= 1.0.0"));
    assert!(world.makefile.contains("dagger-sdk ="));
    for target in [
        "test: dagger-version-check",
        "lint: dagger-version-check",
        "omarchy-plugin-validation: dagger-version-check",
        "plugin-test: dagger-version-check",
        "package: dagger-version-check",
        "install: dagger-version-check",
        "hook-check: dagger-version-check",
    ] {
        assert!(
            world.makefile.contains(target),
            "missing stage dependency: {target}"
        );
    }
}

/// Checks that the Dagger test stage runs every registered Gherkin target.
#[then("every registered Gherkin target runs through the Dagger pipeline")]
fn all_gherkin_targets_run(world: &mut ValidationWorkflowWorld) {
    assert!(
        world
            .pipeline
            .contains("for test in GHERKIN_TESTS.iter().copied()")
    );
    for test in [
        "nanoswarm_gherkin",
        "trivy_gherkin",
        "docker_button_gherkin",
        "refactor_gherkin",
        "worktree_cleanup_gherkin",
        "runtime_boundary_gherkin",
        "dependency_pins_gherkin",
        "plugin_security_gherkin",
        "validation_workflow_gherkin",
    ] {
        assert!(
            world.pipeline.contains(&format!("\"{test}\"")),
            "missing test: {test}"
        );
    }
    assert!(world.pipeline.contains("\"lint\" =>"));
    assert!(world.pipeline.contains("clippy"));
    assert!(world.makefile.contains("$(DAGGER_SESSION) cargo run"));
}

/// Checks the Omarchy manifest validation and preview rendering stage.
#[then("plugin validation and preview rendering are validation stages")]
fn omarchy_validation_stage(world: &mut ValidationWorkflowWorld) {
    assert!(world.pipeline.contains("run_plugin_validate"));
    assert!(world.pipeline.contains("\"validate\".into()"));
    assert!(world.pipeline.contains("\"agent\".into()"));
    assert!(world.pipeline.contains("\"look\".into()"));
    assert!(world.pipeline.contains("preview.png"));
    assert!(
        world
            .makefile
            .contains("omarchy-plugin-validation: dagger-version-check")
    );
}

/// Checks the Rust package validation stage.
#[then("the package stage verifies the Rust package")]
fn package_stage(world: &mut ValidationWorkflowWorld) {
    assert!(world.pipeline.contains("\"package\" =>"));
    assert!(world.pipeline.contains("\"package\","));
    assert!(world.makefile.contains("package: dagger-version-check"));
}

/// Checks installation into the selected root.
#[then("the install stage exports into the chosen installation root")]
fn install_stage(world: &mut ValidationWorkflowWorld) {
    assert!(world.pipeline.contains("\"install\" =>"));
    assert!(world.pipeline.contains("install_root"));
    assert!(world.pipeline.contains("create_dir_all"));
    assert!(world.pipeline.contains(".export(install_root)"));
    assert!(world.makefile.contains("install: dagger-version-check"));
}

/// Checks the complete Omarchy plugin lifecycle stage.
#[then("plugin-test performs the complete Omarchy lifecycle")]
fn plugin_test_stage(world: &mut ValidationWorkflowWorld) {
    assert!(world.pipeline.contains("run_plugin_test"));
    assert!(world.pipeline.contains("run_plugin_reinstall"));
    assert!(world.pipeline.contains("wait_for_shell"));
    assert!(world.pipeline.contains("OMARCHY_SHELL_IPC_TIMEOUT"));
    assert!(world.pipeline.contains("run_plugin_validate"));
    assert!(world.pipeline.contains("headless_preview_command"));
    assert!(
        world
            .pipeline
            .contains("run_plugin_validate(&installed_plugin_dir(&home))")
    );
    assert!(world.pipeline.contains("verify_plugin_enabled"));
    assert!(world.pipeline.contains("serde_json::from_slice"));
    assert!(world.makefile.contains("plugin-test: dagger-version-check"));
}

/// Checks hook validation in the pinned Wolfi image.
#[then("hook-check validates the hook scripts in the pinned Wolfi image")]
fn hook_check_stage(world: &mut ValidationWorkflowWorld) {
    assert!(world.pipeline.contains("run_wolfi_hook_check"));
    assert!(world.pipeline.contains("WOLFI_IMAGE"));
    assert!(world.pipeline.contains("bash -n"));
    assert!(world.makefile.contains("hook-check: dagger-version-check"));
}

/// Checks preflight ordering against the latest upstream main.
#[then(
    "PR preflight fetches latest origin/main, checks mapping and version increment, runs the complete suite, and checks the diff"
)]
fn pr_preflight_order(world: &mut ValidationWorkflowWorld) {
    let recipe = world
        .makefile
        .split("pr-preflight:")
        .nth(1)
        .expect("pr-preflight recipe");
    let fetch = recipe
        .find("git fetch origin main")
        .expect("fetch origin/main");
    let mapping = recipe
        .find("hooks/openspec-gherkin-check.sh")
        .expect("OpenSpec mapping check");
    let version = recipe
        .find("hooks/version-check.sh")
        .expect("version check");
    let suite = recipe
        .find("dagger-version-check test lint omarchy-plugin-validation package install plugin-test hook-check")
        .expect("complete suite");
    let diff = recipe
        .find("git diff --check origin/main")
        .expect("diff check");
    assert!(fetch < mapping && mapping < version && version < suite && suite < diff);
    assert!(read(&world.repo_root.join("hooks/pr-preflight.sh")).contains("make pr-preflight"));
    assert!(world.readme.contains("single patch increment"));
}

/// Checks that the dedicated spec, feature, and target cover every scenario.
#[then("the dedicated spec, feature, and registered Cucumber target cover the workflow")]
fn acceptance_mapping(world: &mut ValidationWorkflowWorld) {
    assert!(
        world.spec.contains("Given") && world.spec.contains("When") && world.spec.contains("Then")
    );
    assert_eq!(world.spec.matches("### Scenario:").count(), 11);
    assert_eq!(world.feature.matches("Scenario:").count(), 11);
    assert!(
        world
            .cargo_manifest
            .contains("name = \"validation_workflow_gherkin\"")
    );
    assert!(world.pipeline.contains("validation_workflow_gherkin"));
}

/// Checks that the qmllint omission is explicit in implementation and documentation.
#[then("qmllint fallback is explicit and documented")]
fn qmllint_fallback_is_explicit(world: &mut ValidationWorkflowWorld) {
    assert!(
        world
            .pipeline
            .contains("qmllint unavailable; using omarchy agent look plugin instead")
    );
    assert!(world.readme.contains("qmllint"));
    assert!(world.readme.contains("omarchy agent look plugin"));
}

/// Checks that no GitHub Actions workflows are present or permitted.
#[then("GitHub Actions workflows are absent and prohibited")]
fn no_github_actions(world: &mut ValidationWorkflowWorld) {
    assert!(!world.repo_root.join(".github/workflows").exists());
    assert!(
        world
            .agents
            .contains("Never run GitHub Actions runners or workflows at any time.")
    );
    assert!(
        world
            .readme
            .contains("GitHub Actions runners and workflows are never run.")
    );
}

fn main() {
    let feature = repo_root()
        .join("features/validation_workflow.feature")
        .to_string_lossy()
        .to_string();
    futures::executor::block_on(ValidationWorkflowWorld::run(feature));
}
