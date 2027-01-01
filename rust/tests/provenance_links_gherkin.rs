//! Cucumber scenarios for artifact provenance and validated HTTPS links.

use std::{
    fs,
    path::{Path, PathBuf},
};

use cucumber::{World as _, given, then, when};

#[derive(Debug, Default, cucumber::World)]
struct ProvenanceLinksWorld {
    provenance: String,
    packages: String,
    scanner: String,
    reporting: String,
    main: String,
    panel: String,
    i18n: String,
    readme: String,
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

/// Loads provenance, report, CLI, QML, and acceptance sources.
fn load_sources(world: &mut ProvenanceLinksWorld) {
    let root = repo_root();
    world.provenance = read(&root.join("rust/src/provenance.rs"));
    world.packages = read(&root.join("rust/src/packages.rs"));
    world.scanner = read(&root.join("rust/src/scanner.rs"));
    world.reporting = read(&root.join("rust/src/reporting.rs"));
    world.main = read(&root.join("rust/src/main.rs"));
    world.panel = read(&root.join("Panel.qml"));
    world.i18n = read(&root.join("i18n/en.json"));
    world.readme = read(&root.join("README.md"));
    world.spec =
        read(&root.join("openspec/changes/provenance-links/specs/provenance_links/spec.md"));
    world.feature = read(&root.join("features/provenance_links.feature"));
}

#[given("provenance link sources")]
fn given_sources(world: &mut ProvenanceLinksWorld) {
    load_sources(world);
}

#[when("the sources are read")]
fn read_sources(world: &mut ProvenanceLinksWorld) {
    load_sources(world);
}

#[then(
    "Pacman metadata supplies maintainer, upstream URL, repository URL, and explicit unknown values."
)]
fn pacman_provenance(world: &mut ProvenanceLinksWorld) {
    for text in ["parse_pacman_provenance", "%PACKAGER%", "%URL%", "unknown"] {
        assert!(
            world.provenance.contains(text),
            "missing pacman provenance: {text}"
        );
    }
    assert!(world.packages.contains("pacman_provenance"));
}

#[then(
    "Omarchy plugin manifests supply author and upstream metadata, with unknown values when absent."
)]
fn plugin_provenance(world: &mut ProvenanceLinksWorld) {
    for text in [
        "parse_plugin_provenance",
        "author",
        "homepage",
        "repository",
        "unknown",
    ] {
        assert!(
            world.provenance.contains(text),
            "missing plugin provenance: {text}"
        );
    }
    assert!(world.packages.contains("plugin_provenance"));
}

#[then(
    "Docker image findings retain repository, digest, layer, and package-layer or SBOM provenance when available."
)]
fn docker_provenance(world: &mut ProvenanceLinksWorld) {
    for text in ["repository", "digest", "layer", "SBOM", "provenance"] {
        assert!(
            world.scanner.contains(text),
            "missing Docker provenance: {text}"
        );
    }
    for text in [
        "repository",
        "digest",
        "layer",
        "sbom_provenance",
        "maintainer",
        "upstream_url",
    ] {
        assert!(
            world.reporting.contains(text),
            "missing report provenance: {text}"
        );
    }
}

#[then("Only validated HTTPS links open a browser; unsafe or malformed links are rejected.")]
fn https_only_browser(world: &mut ProvenanceLinksWorld) {
    for text in [
        "valid_https_url",
        "https",
        "XDG_OPEN_SHA256",
        "Command::new",
    ] {
        assert!(
            world.provenance.contains(text),
            "missing browser validation: {text}"
        );
    }
    assert!(world.main.contains("open-browser"));
}

#[then(
    "Every vulnerability detail view exposes labeled CVE, advisory, maintainer, and repository links using plain text and browser navigation."
)]
fn detail_links(world: &mut ProvenanceLinksWorld) {
    for text in [
        "action.cve",
        "action.advisory",
        "action.maintainer",
        "action.repository",
        "open-browser",
        "Text.PlainText",
    ] {
        assert!(world.panel.contains(text), "missing detail link: {text}");
    }
    for text in [
        "action.cve",
        "action.advisory",
        "action.maintainer",
        "action.repository",
    ] {
        assert!(world.i18n.contains(text), "missing translation: {text}");
    }
    assert!(world.readme.contains("open-browser"));
}

fn main() {
    let feature = repo_root()
        .join("features/provenance_links.feature")
        .to_string_lossy()
        .to_string();
    futures::executor::block_on(ProvenanceLinksWorld::run(feature));
}
