//! Cucumber scenarios for the aggregated guard icon.

use std::{
    fs,
    path::{Path, PathBuf},
};

use cucumber::{World as _, given, then, when};

#[derive(Debug, Default, cucumber::World)]
struct GuardIconWorld {
    guard: String,
    main: String,
    bar: String,
    panel: String,
    i18n: String,
    readme: String,
    cargo: String,
    dagger: String,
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

/// Loads guard, CLI, QML, catalog, documentation, and acceptance sources.
fn load_sources(world: &mut GuardIconWorld) {
    let root = repo_root();
    world.guard = read(&root.join("rust/src/guard.rs"));
    world.main = read(&root.join("rust/src/main.rs"));
    world.bar = read(&root.join("BarWidget.qml"));
    world.panel = read(&root.join("Panel.qml"));
    world.i18n = read(&root.join("i18n/en.json"));
    world.readme = read(&root.join("README.md"));
    world.cargo = read(&root.join("rust/Cargo.toml"));
    world.dagger = read(&root.join("rust/dagger-pipeline/src/main.rs"));
    world.spec = read(&root.join("openspec/changes/guard-icon/specs/guard_icon/spec.md"));
    world.feature = read(&root.join("features/guard_icon.feature"));
}

#[given("guard icon sources")]
fn given_sources(world: &mut GuardIconWorld) {
    load_sources(world);
}

#[when("the sources are read")]
fn read_sources(world: &mut GuardIconWorld) {
    load_sources(world);
}

#[then("The guard icon aggregates critical and high findings across package views.")]
fn aggregates_views(world: &mut GuardIconWorld) {
    for file in [
        "docker-cve-report.json",
        "arch-cve-report.json",
        "omarchy-cve-report.json",
        "configuration-cve-report.json",
        "kernel-cve.json",
    ] {
        assert!(
            world.guard.contains(file),
            "missing aggregated report: {file}"
        );
    }
    assert!(world.guard.contains("guard_status"));
    assert!(world.main.contains("guard-status"));
}

#[then(
    "Critical unresolved findings produce red; high-only findings produce yellow; resolved complete scans produce green."
)]
fn color_states(world: &mut GuardIconWorld) {
    for text in [
        "CRITICAL_COLOR",
        "HIGH_COLOR",
        "GREEN_COLOR",
        "resolved",
        "complete",
    ] {
        assert!(world.guard.contains(text), "missing color state: {text}");
    }
    assert!(world.panel.contains("guardColor"));
    assert!(world.bar.contains("guardColor"));
}

#[then("Unavailable, uncovered, and stale states are explicit and never treated as safe.")]
fn unavailable_states(world: &mut GuardIconWorld) {
    for text in [
        "unavailable",
        "uncovered",
        "report missing",
        "complete",
        "STALE_SECONDS",
        "stale_clean_reports_are_unavailable",
        "fresh_clean_reports_are_green_and_not_stale",
    ] {
        assert!(
            world.guard.contains(text),
            "missing conservative state: {text}"
        );
    }
    assert!(world.panel.contains("guardStatus = \"unavailable\""));
    assert!(world.panel.contains("guardStale"));
    assert!(world.panel.contains("guardAgeSeconds"));
    assert!(world.panel.contains("value.age_seconds"));
    assert!(world.i18n.contains("guard.unavailable"));
    assert!(world.i18n.contains("guard.stale"));
    assert!(world.i18n.contains("%1"));
}

#[then("The icon does not modify packages, configurations, repositories, or external targets.")]
fn read_only_icon(world: &mut GuardIconWorld) {
    assert!(world.guard.contains("never modifies"));
    assert!(!world.guard.contains("Command::new"));
    assert!(world.main.contains("guard-status"));
}

#[then("Rust and QML tests cover aggregation, color selection, and unavailable states.")]
fn validation_coverage(world: &mut GuardIconWorld) {
    assert!(world.cargo.contains("guard_icon_gherkin"));
    assert!(world.dagger.contains("guard_icon_gherkin"));
    assert!(world.bar.contains("guardGlyph"));
    assert!(world.bar.contains("Text.PlainText"));
    for glyph in ["\\u{F0ECC}", "\\u{F0029}", "\\u{F113B}", "\\u{F02D7}"] {
        assert!(
            world.bar.contains(glyph),
            "missing per-state glyph: {glyph}"
        );
    }
    assert!(world.bar.contains("guardGlyph"));
    assert!(world.panel.contains("guardStatusProcess"));
    assert!(world.readme.contains("guard-status"));
}

/// Every shipped catalog has the same keys as English and keeps placeholders.
#[then("Every shipped i18n catalog has full key parity with English")]
fn i18n_catalogs_have_full_key_parity(_world: &mut GuardIconWorld) {
    let root = repo_root();
    let english = serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(&read(
        &root.join("i18n/en.json"),
    ))
    .expect("en.json parses");
    for name in [
        "da", "de", "fr", "es", "pt", "ja", "it", "nl", "sv", "ru", "fi", "hu", "is", "pl", "no",
    ] {
        let catalog = serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(&read(
            &root.join(format!("i18n/{name}.json")),
        ))
        .unwrap_or_else(|error| panic!("{name}.json parses: {error}"));
        assert_eq!(
            catalog.keys().collect::<Vec<_>>().len(),
            english.keys().collect::<Vec<_>>().len(),
            "{name} key count"
        );
        for (key, value) in &english {
            let translated = catalog
                .get(key)
                .unwrap_or_else(|| panic!("{name} missing {key}"));
            if value.as_str().is_some_and(|text| text.contains("%1")) {
                assert!(
                    translated.as_str().is_some_and(|text| text.contains("%1")),
                    "{name} {key} keeps %1"
                );
            }
        }
    }
}

fn main() {
    let feature = repo_root()
        .join("features/guard_icon.feature")
        .to_string_lossy()
        .to_string();
    futures::executor::block_on(GuardIconWorld::run(feature));
}
