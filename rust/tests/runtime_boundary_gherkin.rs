//! Cucumber scenarios for the application runtime boundary.

use std::{
    fs,
    path::{Path, PathBuf},
};

use cucumber::{World as _, given, then, when};

#[derive(Debug, Default, cucumber::World)]
struct RuntimeBoundaryWorld {
    repo_root: PathBuf,
    makefile: String,
    pipeline: String,
    panel: String,
    agents: String,
    readme: String,
    packages: String,
    local_scan: String,
    hook: String,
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

#[given("the QML runtime actions")]
fn given_qml(world: &mut RuntimeBoundaryWorld) {
    world.repo_root = repo_root();
    world.panel = read(&world.repo_root.join("Panel.qml"));
}

#[when("Panel.qml is read")]
fn read_panel(world: &mut RuntimeBoundaryWorld) {
    world.panel = read(&world.repo_root.join("Panel.qml"));
}

#[then("image scanning and agent prompts invoke nanoswarm directly without Make or Dagger")]
fn runtime_uses_installed_cli(world: &mut RuntimeBoundaryWorld) {
    assert!(
        world
            .panel
            .contains("Quickshell.env(\"HOME\") + \"/.local/bin/nanoswarm\""),
        "QML does not invoke the installed NanoSwarm executable"
    );
    assert!(
        world
            .panel
            .contains("root.nanoswarmCommand([\"scan-local-images\""),
        "QML does not invoke the installed scan-local-images CLI"
    );
    let commands = world
        .panel
        .split("command: root.nanoswarmCommand(")
        .skip(1)
        .map(|entry| entry.split(']').next().unwrap_or_default())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        !commands.contains("make "),
        "QML runtime action invokes Make"
    );
    assert!(
        !commands.contains("dagger "),
        "QML runtime action invokes Dagger"
    );
    assert!(
        world
            .panel
            .contains("root.nanoswarmCommand([\"agent-prompt\""),
        "QML agent prompt does not invoke the installed NanoSwarm CLI"
    );
    assert!(
        world
            .panel
            .contains("root.nanoswarmCommand([\"agent-finding\""),
        "QML finding action does not invoke the installed NanoSwarm CLI"
    );
    assert!(
        !world.panel.contains("[\"nanoswarm\""),
        "QML still contains a PATH-only NanoSwarm command"
    );
    assert!(
        !world.panel.contains("\"omarchy\", \"agent\", \"prompt\""),
        "QML agent action bypasses the NanoSwarm CLI"
    );
}

/// Reads the Omarchy agent hook for the direct hook scenario.
#[given("the NanoSwarm runtime hook")]
fn given_hook(world: &mut RuntimeBoundaryWorld) {
    world.repo_root = repo_root();
    world.hook = read(&world.repo_root.join("hooks/nanoswarm-agent.sh"));
}

/// Re-reads the Omarchy agent hook.
#[when("the hook script is read")]
fn read_hook(world: &mut RuntimeBoundaryWorld) {
    world.hook = read(&world.repo_root.join("hooks/nanoswarm-agent.sh"));
}

/// Checks that the hook invokes NanoSwarm directly rather than a validation wrapper.
#[then("the hook invokes nanoswarm agent-prompt directly without Make or Dagger")]
fn hook_uses_installed_cli(world: &mut RuntimeBoundaryWorld) {
    assert!(world.hook.contains("nanoswarm agent-prompt"));
    assert!(!world.hook.contains("omarchy agent prompt"));
    assert!(!world.hook.contains("make "));
    assert!(!world.hook.contains("dagger "));
}

#[given("the Makefile")]
fn given_makefile(world: &mut RuntimeBoundaryWorld) {
    world.repo_root = repo_root();
    world.makefile = read(&world.repo_root.join("Makefile"));
}

#[when("the Makefile is read")]
fn read_makefile(world: &mut RuntimeBoundaryWorld) {
    world.makefile = read(&world.repo_root.join("Makefile"));
}

#[then("scan targets are absent and the test target does not invoke a scan")]
fn make_is_validation_only(world: &mut RuntimeBoundaryWorld) {
    for target in [
        "scan-image:",
        "scan-local-images:",
        "scan-arch-packages:",
        "scan-omarchy-packages:",
        "scan:",
    ] {
        assert!(
            !world.makefile.contains(target),
            "Make target remains: {target}"
        );
    }
    let test_recipe = world
        .makefile
        .split("test: dagger-version-check")
        .nth(1)
        .unwrap_or_default();
    let test_recipe = test_recipe.split("\n\n").next().unwrap_or_default();
    assert!(
        !test_recipe.contains("$(MAKE) scan"),
        "make test still runs application scans"
    );
}

#[given("the Dagger pipeline")]
fn given_pipeline(world: &mut RuntimeBoundaryWorld) {
    world.repo_root = repo_root();
    world.pipeline = read(&world.repo_root.join("rust/dagger-pipeline/src/main.rs"));
}

#[when("rust/dagger-pipeline/src/main.rs is read")]
fn read_pipeline(world: &mut RuntimeBoundaryWorld) {
    world.pipeline = read(&world.repo_root.join("rust/dagger-pipeline/src/main.rs"));
}

#[then("image and package scan stages are absent and only dashboard validation invokes the CLI")]
fn dagger_is_validation_only(world: &mut RuntimeBoundaryWorld) {
    for stage in [
        "scan-image",
        "scan-local-images",
        "scan-arch-packages",
        "scan-omarchy-packages",
    ] {
        assert!(
            !world.pipeline.contains(stage),
            "Dagger runtime stage remains: {stage}"
        );
    }
    assert_eq!(
        world
            .pipeline
            .matches("Command::new(\"nanoswarm\")")
            .count(),
        1,
        "Dagger pipeline should invoke only dashboard validation"
    );
    assert!(world.pipeline.contains("verify_dashboard_cli"));
}

#[given("the agent behavior and README")]
fn given_docs(world: &mut RuntimeBoundaryWorld) {
    world.repo_root = repo_root();
    world.agents = read(&world.repo_root.join("AGENTS.md"));
    world.readme = read(&world.repo_root.join("README.md"));
}

#[when("AGENTS.md and README.md are read")]
fn read_docs(world: &mut RuntimeBoundaryWorld) {
    world.agents = read(&world.repo_root.join("AGENTS.md"));
    world.readme = read(&world.repo_root.join("README.md"));
}

#[then(
    "the installed CLI boundary is documented and development commands no longer use Make scan targets"
)]
fn boundary_is_documented(world: &mut RuntimeBoundaryWorld) {
    assert!(
        world.agents.contains(
            "The Rust application itself must never run through Make or the Dagger engine."
        )
    );
    assert!(world.readme.contains("nanoswarm scan-local-images"));
    assert!(world.readme.contains("nanoswarm scan-arch-packages"));
    assert!(world.readme.contains("nanoswarm scan-omarchy-packages"));
    assert!(world.readme.contains(
        "Package discovery reads Arch `desc` files and Omarchy plugin manifests directly in Rust"
    ));
    assert!(
        world
            .readme
            .contains("does not invoke `pacman` or `omarchy plugin list`")
    );
    assert!(world.readme.contains(".trivy/trivy"));
    assert!(!world.readme.contains("make scan-image"));
    assert!(!world.readme.contains("make scan-arch-packages"));
    assert!(!world.readme.contains("make scan-omarchy-packages"));
    assert!(!world.readme.contains("make scan`"));
}

/// Reads the fallback CLI modules and pipeline for the fallback scenario.
#[given("the Rust fallback CLI implementation")]
fn given_fallback(world: &mut RuntimeBoundaryWorld) {
    world.repo_root = repo_root();
    world.packages = read(&world.repo_root.join("rust/src/packages.rs"));
    world.local_scan = read(&world.repo_root.join("rust/src/local_scan.rs"));
    world.pipeline = read(&world.repo_root.join("rust/dagger-pipeline/src/main.rs"));
}

/// Re-reads the fallback modules and pipeline for the fallback scenario.
#[when("packages.rs, local_scan.rs, and the Dagger pipeline are read")]
fn read_fallback(world: &mut RuntimeBoundaryWorld) {
    world.packages = read(&world.repo_root.join("rust/src/packages.rs"));
    world.local_scan = read(&world.repo_root.join("rust/src/local_scan.rs"));
    world.pipeline = read(&world.repo_root.join("rust/dagger-pipeline/src/main.rs"));
}

/// Checks direct fallback command execution and host integration-test wiring.
#[then(
    "Arch and Omarchy metadata are parsed in Rust; pinned Omarchy and Trivy CLIs run directly; runtime_fallback_cli is not a Make or Dagger stage"
)]
fn fallback_clis_are_direct(world: &mut RuntimeBoundaryWorld) {
    assert!(!world.packages.contains("Command::new(\"pacman\")"));
    assert!(!world.packages.contains("\"plugin\", \"list\", \"--json\""));
    assert!(world.packages.contains("parse_pacman_desc"));
    assert!(world.packages.contains("collect_plugin_packages"));
    assert!(world.packages.contains("Command::new(OMARCHY_AGENT_CLI)"));
    assert!(world.packages.contains("verify_omarchy_agent_cli"));
    assert!(world.local_scan.contains("verify_trivy_cli"));
    assert!(world.local_scan.contains("Command::new(program)"));
    assert!(!world.pipeline.contains("\"runtime_fallback_cli\".into()"));
    for source in [&world.packages, &world.local_scan] {
        assert!(!source.contains("curl") && !source.contains("wget"));
    }
}

/// Reads validation pipeline and shell entry points for the isolation scenario.
#[given("the validation pipeline and shell entry points")]
fn given_validation_isolation(world: &mut RuntimeBoundaryWorld) {
    world.repo_root = repo_root();
    world.pipeline = read(&world.repo_root.join("rust/dagger-pipeline/src/main.rs"));
    world.makefile = read(&world.repo_root.join("Makefile"));
    world.panel = read(&world.repo_root.join("Panel.qml"));
}

/// Re-reads validation pipeline and shell entry points for the isolation scenario.
#[when("the pipeline, Makefile, and QML files are read")]
fn read_validation_isolation(world: &mut RuntimeBoundaryWorld) {
    world.pipeline = read(&world.repo_root.join("rust/dagger-pipeline/src/main.rs"));
    world.makefile = read(&world.repo_root.join("Makefile"));
    world.panel = read(&world.repo_root.join("Panel.qml"));
}

/// Checks pinned engine images and the absence of a second Quickshell process.
#[then(
    "containerized validation images are digest-pinned, host-only validation is direct, and no second Quickshell process is started"
)]
fn validation_is_pinned_and_isolated(world: &mut RuntimeBoundaryWorld) {
    assert!(world.pipeline.contains("run_host"));
    assert!(world.pipeline.contains("\"omarchy\".into()"));
    let image_lines = world
        .pipeline
        .lines()
        .filter(|line| line.contains("_IMAGE: &str"))
        .collect::<Vec<_>>();
    assert!(!image_lines.is_empty(), "no engine image constants found");
    assert!(
        world.pipeline.contains("WOLFI_IMAGE") && world.pipeline.contains("bash=5.3-r15"),
        "Wolfi hook validation is not pinned to the exact bash CLI"
    );
    for line in image_lines {
        assert!(line.contains("cgr.dev/chainguard/") && line.contains("@sha256:"));
    }
    for source in [&world.pipeline, &world.makefile] {
        assert!(
            !source.contains("quickshell") && !source.contains("Quickshell"),
            "validation launches a second Quickshell process"
        );
    }
    assert!(
        !world.panel.contains("quickshell"),
        "QML launches a second Quickshell process"
    );
}

fn main() {
    let feature = repo_root()
        .join("features/runtime_boundary.feature")
        .to_string_lossy()
        .to_string();
    futures::executor::block_on(RuntimeBoundaryWorld::run(feature));
}
