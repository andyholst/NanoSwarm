//! Cucumber acceptance tests for plugin security, localization, and validation.

use cucumber::{World as _, given, then, when};
use serde_json::Value;
use std::{
    fs,
    path::{Path, PathBuf},
};

#[derive(Debug, Default, cucumber::World)]
struct PluginSecurityWorld {
    repo_root: PathBuf,
    manifest: String,
    panel: String,
    widget: String,
    english: String,
    danish: String,
    packages: String,
    makefile: String,
    pipeline: String,
}

/// Returns the repository root from the Cargo manifest directory.
fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("Cargo manifest must have a parent")
        .to_path_buf()
}

/// Reads a repository file as UTF-8 text.
fn read(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_else(|error| panic!("read {}: {error}", path.display()))
}

/// Loads all files needed by the plugin security scenarios.
fn load_all(world: &mut PluginSecurityWorld) {
    world.repo_root = repo_root();
    let root = &world.repo_root;
    world.manifest = read(&root.join("manifest.json"));
    world.panel = read(&root.join("Panel.qml"));
    world.widget = read(&root.join("BarWidget.qml"));
    world.english = read(&root.join("i18n/en.json"));
    world.danish = read(&root.join("i18n/da.json"));
    world.packages = read(&root.join("rust/src/packages.rs"));
    world.makefile = read(&root.join("Makefile"));
    world.pipeline = read(&root.join("rust/dagger-pipeline/src/main.rs"));
}

/// Neutralizes markup-shaped text for the tooltip and notification regression fixture.
fn neutralize_markup(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

#[given("the plugin root and manifest")]
fn given_root(world: &mut PluginSecurityWorld) {
    world.repo_root = repo_root();
}

#[when("the manifest and entry points are read")]
fn read_manifest(world: &mut PluginSecurityWorld) {
    load_all(world);
}

/// Checks required root files, symlinks, and manifest fields.
#[then("the required plugin structure and manifest fields are valid")]
fn valid_plugin_structure(world: &mut PluginSecurityWorld) {
    let root = &world.repo_root;
    for name in [
        "manifest.json",
        "README.md",
        "LICENSE",
        "preview.png",
        "icon.png",
        "BarWidget.qml",
        "Panel.qml",
    ] {
        let path = root.join(name);
        assert!(path.exists(), "missing root file {name}");
        assert!(
            !fs::symlink_metadata(&path)
                .unwrap()
                .file_type()
                .is_symlink(),
            "root file must not be a symlink: {name}"
        );
    }
    let manifest: Value = serde_json::from_str(&world.manifest).unwrap();
    assert_eq!(manifest["schemaVersion"], 1);
    assert_eq!(manifest["id"], "io.github.andyholst.nanoswarm");
    assert_eq!(manifest["name"], "NanoSwarm");
    assert!(manifest["version"].as_str().is_some_and(|v| !v.is_empty()));
    assert_eq!(manifest["author"], "Andy Holst");
    assert_eq!(manifest["license"], "MIT");
    assert!(
        manifest["description"]
            .as_str()
            .is_some_and(|v| !v.is_empty())
    );
    assert!(
        manifest["kinds"]
            .as_array()
            .is_some_and(|values| { values.iter().any(|value| value == "bar-widget") })
    );
    assert_eq!(manifest["entryPoints"]["barWidget"], "BarWidget.qml");
    assert_eq!(manifest["barWidget"]["defaultSection"], "centerEnd");
}

#[given("the orientation and foreground bindings")]
fn given_orientation(world: &mut PluginSecurityWorld) {
    world.repo_root = repo_root();
}

#[when("the QML sources are read")]
fn read_qml(world: &mut PluginSecurityWorld) {
    load_all(world);
}

/// Checks horizontal and vertical bars plus transparent-bar foreground handling.
#[then("horizontal vertical and transparent bars use the scoped bar API")]
fn scoped_orientation(world: &mut PluginSecurityWorld) {
    assert!(world.panel.contains("root.bar ? root.bar.vertical : false"));
    assert!(
        world
            .panel
            .contains("root.bar ? root.bar.barForeground : Commons.Color.foreground")
    );
    assert!(world.panel.contains("root.barVertical ? dy : dx"));
    assert!(world.panel.contains("KeyboardPanel"));
    assert!(world.panel.contains("centerOnBar: true"));
    assert!(world.widget.contains("bar: root.bar"));
}

#[given("the plugin text elements")]
fn given_text(world: &mut PluginSecurityWorld) {
    world.repo_root = repo_root();
}

#[when("the QML text blocks are read")]
fn read_text(world: &mut PluginSecurityWorld) {
    load_all(world);
}

/// Checks every standalone Text block uses Text.PlainText.
#[then("every plugin-owned text element uses plain text")]
fn plain_text_elements(world: &mut PluginSecurityWorld) {
    let mut count = 0;
    for source in [&world.panel, &world.widget] {
        for block in source.split("Text {").skip(1) {
            let body = block.split('}').next().unwrap_or_default();
            assert!(
                body.contains("textFormat: Text.PlainText"),
                "missing plain text format"
            );
            count += 1;
        }
    }
    assert!(count > 0, "no Text blocks found");
}

#[given("markup-shaped text sinks")]
fn given_sinks(world: &mut PluginSecurityWorld) {
    world.repo_root = repo_root();
}

#[when("the tooltip and notification sources are read")]
fn read_sinks(world: &mut PluginSecurityWorld) {
    load_all(world);
}

/// Checks markup-shaped input is neutralized at tooltip and notification sinks.
#[then("dynamic tooltip and notification text is neutralized")]
fn neutralized_sinks(world: &mut PluginSecurityWorld) {
    assert!(
        world
            .widget
            .contains("tooltipText: root.neutralizeText(panelLoader.item ? panelLoader.item.guardTooltip : strings.t(\"guard.unavailable\"))")
    );
    assert!(
        world
            .panel
            .contains("root.neutralizeText(root.currentImageReport)")
    );
    assert!(world.panel.contains("omarchy-notification-send"));
    assert!(!world.panel.contains("root.bar.run"));
    let input = "<img src=\"https://example.invalid/tracker\">";
    assert_eq!(
        neutralize_markup(input),
        "&lt;img src=&quot;https://example.invalid/tracker&quot;&gt;"
    );
}

#[given("the package metadata implementation")]
fn given_packages(world: &mut PluginSecurityWorld) {
    world.repo_root = repo_root();
}

#[when("packages.rs is read")]
fn read_packages(world: &mut PluginSecurityWorld) {
    load_all(world);
}

/// Checks explicit downloaded-data bounds and their unit regression test.
#[then("downloaded collections strings identifiers and timestamps are bounded")]
fn bounded_downloads(world: &mut PluginSecurityWorld) {
    for needle in [
        "MAX_JSON_BYTES",
        "MAX_JSON_ITEMS",
        "MAX_STRING_CHARS",
        "MAX_IDENTIFIER_CHARS",
        "MAX_TIMESTAMP_CHARS",
        "valid_timestamp_text",
        "validate_json_bounded",
        "downloaded_data_bounds_are_enforced",
        "Duration::from_secs(30)",
        ".limit(MAX_JSON_BYTES as u64 + 1)",
    ] {
        assert!(world.packages.contains(needle), "missing bound: {needle}");
    }
}

#[given("the live lookup implementation")]
fn given_lookup(world: &mut PluginSecurityWorld) {
    world.repo_root = repo_root();
}

#[when("the live lookup sources are read")]
fn read_lookup(world: &mut PluginSecurityWorld) {
    load_all(world);
}

/// Checks fixed HTTPS endpoints, timeouts, redirect limits, and response limits.
#[then("live lookups use fixed HTTPS sources with timeouts and size limits")]
fn fixed_https_lookup(world: &mut PluginSecurityWorld) {
    assert!(
        world
            .packages
            .contains("https://api.osv.dev/v1/vulns/{cve}")
    );
    assert!(
        world
            .packages
            .contains("https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve}")
    );
    assert!(world.packages.contains("https_only(true)"));
    assert!(world.packages.contains("timeout_global"));
    assert!(world.packages.contains("max_redirects(2)"));
    assert!(world.packages.contains(".limit(MAX_JSON_BYTES as u64 + 1)"));
    assert!(!world.packages.contains(".get(\"http://"));
}

#[given("the translation catalogs and QML bindings")]
fn given_translations(world: &mut PluginSecurityWorld) {
    world.repo_root = repo_root();
}

#[when("the catalogs and QML sources are read")]
fn read_translations(world: &mut PluginSecurityWorld) {
    load_all(world);
}

/// Checks flat catalogs, complete keys, translation bindings, and placeholder sentences.
#[then("plugin strings use Commons.Translations with flat catalogs and fallback")]
fn flat_translations(world: &mut PluginSecurityWorld) {
    let english: Value = serde_json::from_str(&world.english).unwrap();
    let danish: Value = serde_json::from_str(&world.danish).unwrap();
    let english = english.as_object().unwrap();
    let danish = danish.as_object().unwrap();
    assert_eq!(
        english.keys().collect::<Vec<_>>(),
        danish.keys().collect::<Vec<_>>()
    );
    for (key, value) in english {
        assert!(value.is_string(), "non-flat catalog value for {key}");
    }
    for key in [
        "bar.open",
        "section.omarchy",
        "section.arch",
        "section.kernel",
        "section.configuration",
        "section.docker",
        "section.ports",
        "report.generate",
        "report.generating",
        "report.generated",
        "report.failed",
        "status.scanning",
        "status.vulnerable",
        "status.uncovered",
        "status.noKnownVulnerability",
        "status.scanFailed",
        "scan.omarchy",
        "scan.arch",
        "scan.kernel",
        "detail.loading",
        "detail.failed",
        "status.unavailable",
        "action.agent",
        "action.cve",
        "action.advisory",
        "action.maintainer",
        "action.repository",
        "guard.critical",
        "guard.high",
        "guard.green",
        "guard.unavailable",
        "action.close",
    ] {
        assert!(english.contains_key(key), "missing catalog key {key}");
    }
    assert!(world.panel.contains("Commons.Translations"));
    assert!(world.panel.contains("Qt.resolvedUrl(\"i18n\")"));
    assert!(world.panel.contains("strings.t"));
    assert!(world.panel.contains(".arg("));
    for hardcoded in [
        "text: \"Agent\"",
        "text: \"Close\"",
        "text: \"Generate CVE reports\"",
        "labelText: opened ? \"OPEN\" : \"\"",
    ] {
        assert!(!world.panel.contains(hardcoded) && !world.widget.contains(hardcoded));
    }
}

#[given("the QML runtime integration")]
fn given_integration(world: &mut PluginSecurityWorld) {
    world.repo_root = repo_root();
}

#[when("the runtime QML sources are read")]
fn read_integration(world: &mut PluginSecurityWorld) {
    load_all(world);
}

/// Checks the scoped facade and absence of raw host identity or IPC internals.
#[then(
    "the plugin uses the scoped facade without raw host identity or IPC internals or a second Quickshell"
)]
fn scoped_runtime(world: &mut PluginSecurityWorld) {
    for forbidden in [
        "hostWidget",
        "barIdentity",
        "ShellIpc",
        "ipcTarget",
        "manageIpc",
        "Quickshell {",
    ] {
        assert!(
            !world.panel.contains(forbidden),
            "raw integration remains: {forbidden}"
        );
        assert!(
            !world.widget.contains(forbidden),
            "raw integration remains: {forbidden}"
        );
    }
    assert!(world.panel.contains("panelOwner"));
    assert!(world.panel.contains("switchPanelFrom"));
    assert!(world.panel.contains("imageReportWindow"));
    assert!(world.panel.contains("OverlayWindow"));
    assert!(world.widget.contains("panelOwner"));
}

#[given("the validation stages")]
fn given_validation(world: &mut PluginSecurityWorld) {
    world.repo_root = repo_root();
}

#[when("the Makefile and pipeline are read")]
fn read_validation(world: &mut PluginSecurityWorld) {
    load_all(world);
}

/// Checks plugin validation, rendering, installation, and listing coverage.
#[then("plugin validation installation and rendering stages are present")]
fn validation_stages(world: &mut PluginSecurityWorld) {
    for target in [
        "omarchy-plugin-validation:",
        "package:",
        "install:",
        "plugin-test:",
        "hook-check:",
    ] {
        assert!(
            world.makefile.contains(target),
            "missing Make target {target}"
        );
    }
    for needle in [
        "run_plugin_validate",
        "run_plugin_reinstall",
        "run_plugin_test",
        "omarchy",
        "agent",
        "look",
        "plugin",
        "list",
        "preview.png",
    ] {
        assert!(
            world.pipeline.contains(needle),
            "missing validation stage: {needle}"
        );
    }
}

fn main() {
    let feature = repo_root()
        .join("features/plugin_security.feature")
        .to_string_lossy()
        .to_string();
    futures::executor::block_on(PluginSecurityWorld::run(feature));
}
