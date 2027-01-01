//! Cucumber acceptance tests for documentation hierarchy, vision, and synchronization.

use std::{
    fs,
    path::{Path, PathBuf},
};

use cucumber::{World as _, given, then, when};

#[derive(Debug, Default, cucumber::World)]
struct DocumentationVisionWorld {
    repo_root: PathBuf,
    readme: String,
    vision: String,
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

/// Loads Markdown, validation registration, and acceptance sources.
fn load_sources(world: &mut DocumentationVisionWorld) {
    let root = repo_root();
    world.repo_root = root.clone();
    world.readme = read(&root.join("README.md"));
    world.vision = read(&root.join("vision.md"));
    world.cargo = read(&root.join("rust/Cargo.toml"));
    world.pipeline = read(&root.join("rust/dagger-pipeline/src/main.rs"));
    world.spec = read(
        &root.join("openspec/changes/documentation-vision/specs/documentation_vision/spec.md"),
    );
    world.feature = read(&root.join("features/documentation_vision.feature"));
}

/// Checks that a document uses only the requested heading levels 1 through 3.
fn assert_hierarchy(text: &str) {
    let levels: Vec<usize> = text
        .lines()
        .map(|line| {
            line.chars()
                .take_while(|character| *character == '#')
                .count()
        })
        .filter(|level| *level > 0)
        .collect();
    assert!(levels.contains(&1), "missing # section");
    assert!(levels.contains(&2), "missing ## section");
    assert!(levels.contains(&3), "missing ### section");
    assert!(
        levels.iter().all(|level| *level <= 3),
        "heading deeper than ###"
    );
}

#[given("documentation sources")]
fn given_sources(world: &mut DocumentationVisionWorld) {
    load_sources(world);
}

#[when("the sources are read")]
fn read_sources(world: &mut DocumentationVisionWorld) {
    load_sources(world);
}

#[then("Markdown documentation uses consistent #, ##, and ### hierarchy.")]
fn consistent_hierarchy(world: &mut DocumentationVisionWorld) {
    assert_hierarchy(&world.readme);
    assert_hierarchy(&world.vision);
    assert!(world.readme.contains("## Vision and purpose"));
    assert!(world.readme.contains("### Why the plugin is necessary"));
    assert!(world.vision.contains("## Purpose and necessity"));
    assert!(
        world
            .vision
            .contains("### Why the Omarchy plugin is necessary")
    );
}

#[then("Sections cross-reference relevant issues, source files, commands, and tests.")]
fn cross_references(world: &mut DocumentationVisionWorld) {
    for needle in [
        "#38",
        "#39",
        "#23",
        "Panel.qml",
        "rust/src/packages.rs",
        "nanoswarm package-status",
        "scanner_buttons_gherkin",
        "guard_icon_gherkin",
        "hooks/pr-preflight.sh",
    ] {
        assert!(
            world.readme.contains(needle),
            "missing README cross-reference: {needle}"
        );
    }
    for needle in [
        "rust/src/guard.rs",
        "nanoswarm guard-status",
        "kernel_scanning_gherkin",
        "openspec/changes/",
    ] {
        assert!(
            world.vision.contains(needle),
            "missing vision cross-reference: {needle}"
        );
    }
}

#[then("The vision and rationale for having the plugin are explicit.")]
fn explicit_vision(world: &mut DocumentationVisionWorld) {
    for needle in [
        "Why the plugin is necessary",
        "readable installed-artifact triage",
        "user-controlled external submissions",
    ] {
        assert!(
            world.readme.contains(needle),
            "missing README vision: {needle}"
        );
    }
    for needle in [
        "Why the Omarchy plugin is necessary",
        "explicit provenance",
        "safe read-only operation",
    ] {
        assert!(
            world.vision.contains(needle),
            "missing vision rationale: {needle}"
        );
    }
}

#[then("Documentation is updated when corresponding behavior or validation changes.")]
fn continuous_synchronization(world: &mut DocumentationVisionWorld) {
    for needle in [
        "Continuous documentation maintenance",
        "Keep documentation synchronized",
        "openspec/changes/",
        "features/",
        "rust/Cargo.toml",
        "rust/dagger-pipeline/src/main.rs",
        "hooks/pr-preflight.sh",
        "documentation_vision_gherkin",
    ] {
        assert!(
            world.readme.contains(needle),
            "missing synchronization rule: {needle}"
        );
    }
    assert!(
        world
            .cargo
            .contains("name = \"documentation_vision_gherkin\"")
    );
    assert!(world.pipeline.contains("documentation_vision_gherkin"));
    assert!(world.spec.contains("### Scenario:"));
    assert!(world.feature.contains("Scenario:"));
}

#[then("No GitHub Actions runner or workflow is run.")]
fn no_github_actions(world: &mut DocumentationVisionWorld) {
    assert!(
        world
            .readme
            .contains("GitHub Actions runners and workflows are never run")
    );
    assert!(
        world
            .vision
            .contains("GitHub Actions runners and workflows are never run")
    );
}

fn main() {
    let feature = repo_root()
        .join("features/documentation_vision.feature")
        .to_string_lossy()
        .to_string();
    futures::executor::block_on(DocumentationVisionWorld::run(feature));
}
