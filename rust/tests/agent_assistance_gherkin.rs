//! Cucumber acceptance tests for explicit agent-assisted finding explanation.

use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

use cucumber::{World as _, given, then, when};
use serde_json::json;

#[derive(Debug, Default, cucumber::World)]
struct AgentAssistanceWorld {
    repo_root: PathBuf,
    report_dir: PathBuf,
    output: String,
    panel: String,
    main: String,
    agent: String,
    reporting: String,
    hook: String,
    hotfix: String,
    readme: String,
    cargo: String,
    pipeline: String,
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

/// Loads QML, Rust, hook, documentation, and validation sources.
fn load_sources(world: &mut AgentAssistanceWorld) {
    let root = repo_root();
    world.repo_root = root.clone();
    world.panel = read(&root.join("Panel.qml"));
    world.main = read(&root.join("rust/src/main.rs"));
    world.agent = read(&root.join("rust/src/agent.rs"));
    world.reporting = read(&root.join("rust/src/reporting.rs"));
    world.hook = read(&root.join("hooks/nanoswarm-agent.sh"));
    world.hotfix = read(&root.join("rust/src/hotfix.rs"));
    world.readme = read(&root.join("README.md"));
    world.cargo = read(&root.join("rust/Cargo.toml"));
    world.pipeline = read(&root.join("rust/dagger-pipeline/src/main.rs"));
    world.spec =
        read(&root.join("openspec/changes/agent-assistance/specs/agent_assistance/spec.md"));
    world.feature = read(&root.join("features/agent_assistance.feature"));
}

/// Writes a made-up normalized report with known or unknown metadata.
fn write_report(world: &mut AgentAssistanceWorld, known: bool) {
    world.repo_root = repo_root();
    world.report_dir = std::env::temp_dir().join(format!(
        "nanoswarm-agent-cli-{}-{known}",
        std::process::id()
    ));
    fs::create_dir_all(&world.report_dir).expect("create made-up report directory");
    let finding = if known {
        json!({
            "cve":"CVE-2026-0001",
            "package":"openssl",
            "installed_version":"3.0.0",
            "repository":"example/repo",
            "digest":"sha256:abc",
            "layer":"example/base",
            "severity":"HIGH",
            "status":"affected",
            "source":"Arch Security Tracker",
            "fix":{"status":"available","fixed_version":"3.0.1"},
            "references":["https://example.test/advisory"],
            "maintainer":"Example Packager",
            "upstream_url":"https://example.test/upstream",
            "repository_url":"https://example.test/repo",
            "contribution_channel":"https://example.test/contribute",
            "sbom_provenance":"https://example.test/sbom"
        })
    } else {
        json!({
            "cve":"CVE-2026-0002",
            "package":"zlib",
            "installed_version":"1.3",
            "severity":"low",
            "source":"OSV",
            "fix":{"status":"none"}
        })
    };
    let report = json!({"section":"arch","findings":[finding],"uncovered":[]});
    let path = world.report_dir.join("report.json");
    fs::write(&path, serde_json::to_string(&report).unwrap()).expect("write made-up report");
    world.report_dir = path;
}

/// Runs the real prompt-only CLI without invoking the Omarchy agent.
fn run_prompt(world: &mut AgentAssistanceWorld) {
    let output = Command::new(env!("CARGO_BIN_EXE_nanoswarm"))
        .args(["agent-finding-prompt"])
        .arg(&world.report_dir)
        .args(["arch", "0"])
        .output()
        .expect("run agent-finding-prompt");
    assert!(
        output.status.success(),
        "prompt command failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    world.output = String::from_utf8(output.stdout)
        .expect("utf8 prompt")
        .trim()
        .to_string();
    let _ = fs::remove_dir_all(world.report_dir.parent().unwrap());
}

#[given("agent runtime sources")]
fn given_runtime_sources(world: &mut AgentAssistanceWorld) {
    load_sources(world);
}

#[when("runtime sources are read")]
fn read_runtime_sources(world: &mut AgentAssistanceWorld) {
    load_sources(world);
}

#[then("agent invocation is explicit and read-only.")]
fn explicit_read_only(world: &mut AgentAssistanceWorld) {
    assert!(
        world
            .panel
            .contains("root.nanoswarmCommand([\"agent-finding\"")
    );
    assert!(world.panel.contains("onClicked: root.runAgentForCve"));
    assert!(world.agent.contains("pub fn run_finding"));
    assert!(world.agent.contains("agent_prompt(&prompt)"));
    assert!(world.agent.contains("Read-only agent request"));
    assert!(!world.panel.contains("quickshell"));
}

#[given("made-up finding report")]
fn given_known_report(world: &mut AgentAssistanceWorld) {
    write_report(world, true);
}

#[when("`nanoswarm agent-finding-prompt` is run")]
fn run_known_prompt(world: &mut AgentAssistanceWorld) {
    run_prompt(world);
}

#[then(
    "the prompt contains exact artifact, layer, version, CVE, severity, fixed version, source, report path, provenance, links, and contribution channel."
)]
fn exact_prompt_fields(world: &mut AgentAssistanceWorld) {
    for needle in [
        "arch layer",
        "artifact=example/repo@sha256:abc",
        "layer=example/base",
        "installed version=3.0.0",
        "CVE/advisory=CVE-2026-0001",
        "severity=high",
        "fixed version=3.0.1",
        "source=Arch Security Tracker",
        "maintainer=Example Packager",
        "contribution channel=https://example.test/contribute",
        "https://example.test/advisory",
        "report path=",
    ] {
        assert!(
            world.output.contains(needle),
            "missing exact prompt field: {needle}"
        );
    }
}

#[given("unknown finding report")]
fn given_unknown_report(world: &mut AgentAssistanceWorld) {
    write_report(world, false);
}

#[then("unknown provenance and contribution metadata are stated explicitly.")]
fn unknown_prompt_fields(world: &mut AgentAssistanceWorld) {
    for needle in [
        "maintainer=unknown",
        "contribution channel=unknown",
        "upstream links=unknown",
        "fixed version=none",
    ] {
        assert!(
            world.output.contains(needle),
            "missing explicit unknown: {needle}"
        );
    }
}

#[then(
    "the agent is instructed to explain impact and remediation without modifying unrelated files."
)]
fn read_only_remediation(world: &mut AgentAssistanceWorld) {
    assert!(
        world
            .agent
            .contains("Explain vulnerability impact and remediation")
    );
    assert!(
        world
            .agent
            .contains("without modifying unrelated files or external targets")
    );
}

#[then("external submissions require explicit per-report approval under #9.")]
fn approval_boundary(world: &mut AgentAssistanceWorld) {
    assert!(world.agent.contains("#9"));
    assert!(
        world
            .agent
            .contains("explicit per-report user confirmation")
    );
    assert!(world.reporting.contains("automatic_external_submissions"));
    assert!(
        world
            .reporting
            .contains("per_report_user_confirmation_required")
    );
}

#[given("hotfix sources")]
fn given_hotfix_sources(world: &mut AgentAssistanceWorld) {
    load_sources(world);
}

#[when("hotfix sources are read")]
fn read_hotfix_sources(world: &mut AgentAssistanceWorld) {
    load_sources(world);
}

#[then("hotfix closure requires before/after rescan evidence under #14.")]
fn hotfix_boundary(world: &mut AgentAssistanceWorld) {
    assert!(world.hotfix.contains("fn verify_hotfix"));
    assert!(world.hotfix.contains("before_versions"));
    assert!(world.hotfix.contains("after_findings"));
    assert!(world.hotfix.contains("current_available"));
    assert!(world.agent.contains("#14"));
    assert!(world.agent.contains("before/after rescan evidence"));
    assert!(world.reporting.contains("hotfix_rescan_verification"));
}

#[given("validation sources")]
fn given_validation_sources(world: &mut AgentAssistanceWorld) {
    load_sources(world);
}

#[when("validation sources are read")]
fn read_validation_sources(world: &mut AgentAssistanceWorld) {
    load_sources(world);
}

#[then("QML, hook, prompt generation, provenance, and safety boundaries are covered.")]
fn validation_covered(world: &mut AgentAssistanceWorld) {
    assert!(world.main.contains("agent-finding-prompt"));
    assert!(world.main.contains("agent-finding"));
    assert!(world.panel.contains("agent-finding"));
    assert!(world.hook.contains("agent-finding"));
    assert!(world.hook.contains("agent-prompt"));
    assert!(world.cargo.contains("name = \"agent_assistance_gherkin\""));
    assert!(world.pipeline.contains("agent_assistance_gherkin"));
    assert!(world.readme.contains("#22"));
    assert!(world.readme.contains("agent-finding-prompt"));
    assert!(world.readme.contains("hooks/pr-preflight.sh"));
    assert!(world.spec.contains("### Scenario:"));
    assert!(world.feature.contains("Scenario:"));
}

fn main() {
    let feature = repo_root()
        .join("features/agent_assistance.feature")
        .to_string_lossy()
        .to_string();
    futures::executor::block_on(AgentAssistanceWorld::run(feature));
}
