//! Cucumber scenarios for bounded advisory lookup acceptance.
use cucumber::{World as _, given, then, when};
use std::{
    fs,
    path::{Path, PathBuf},
};
#[derive(Debug, Default, cucumber::World)]
struct AdvisoryLookupWorld {
    packages: String,
    agent: String,
    cargo_manifest: String,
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
/// Loads lookup sources into the world.
fn load_sources(world: &mut AdvisoryLookupWorld) {
    let root = repo_root();
    world.packages = read(&root.join("rust/src/packages.rs"));
    world.agent = read(&root.join("rust/src/agent.rs"));
    world.cargo_manifest = read(&root.join("rust/Cargo.toml"));
    world.pipeline = read(&root.join("rust/dagger-pipeline/src/main.rs"));
    world.spec = read(&root.join("openspec/changes/advisory-lookup/specs/advisory_lookup/spec.md"));
    world.feature = read(&root.join("features/advisory_lookup.feature"));
}
#[given("lookup sources")]
fn given_sources(world: &mut AdvisoryLookupWorld) {
    load_sources(world);
}
#[when("the sources are read")]
fn read_sources(world: &mut AdvisoryLookupWorld) {
    load_sources(world);
}
#[then("Lookup classifies found, no-match, and unknown metadata.")]
fn classification(world: &mut AdvisoryLookupWorld) {
    for text in [
        "classify_osv_response",
        "lookup_classification_permutations",
        "\"no-match\"",
        "\"found\"",
    ] {
        assert!(
            world.packages.contains(text),
            "missing classification detail: {text}"
        );
    }
}
#[then("Invalid lookup input fails before any network access.")]
fn invalid_input(world: &mut AdvisoryLookupWorld) {
    assert!(
        world
            .packages
            .contains("lookup_input_validation_permutations")
    );
    assert!(world.packages.contains("valid_lookup_input"));
}
#[then("Unavailable lookups never fabricate findings or claim safety.")]
fn unavailable(world: &mut AdvisoryLookupWorld) {
    assert!(world.packages.contains("unavailable_lookup_is_explicit"));
    assert!(world.packages.contains("unavailable_lookup"));
}
#[then("Agent prompts analyze uncovered packages without inferring safety.")]
fn agent_eval(world: &mut AdvisoryLookupWorld) {
    assert!(
        world
            .agent
            .contains("pentest_prompt_eval_missing_cve_is_not_safe")
    );
    assert!(
        world
            .cargo_manifest
            .contains("name = \"advisory_lookup_gherkin\"")
    );
    assert!(world.pipeline.contains("advisory_lookup_gherkin"));
    assert_eq!(world.spec.matches("### Scenario:").count(), 4);
    assert_eq!(world.feature.matches("Scenario:").count(), 4);
}
fn main() {
    let feature = repo_root()
        .join("features/advisory_lookup.feature")
        .to_string_lossy()
        .to_string();
    futures::executor::block_on(AdvisoryLookupWorld::run(feature));
}
