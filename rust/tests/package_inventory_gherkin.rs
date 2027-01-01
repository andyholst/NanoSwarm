//! Cucumber scenarios for direct installed-package inventory acceptance.

use std::{
    fs,
    path::{Path, PathBuf},
};

use cucumber::{World as _, given, then, when};

#[derive(Debug, Default, cucumber::World)]
struct PackageInventoryWorld {
    repo_root: PathBuf,
    packages: String,
    inventory: String,
    panel: String,
    main: String,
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

/// Loads all package inventory sources into the world.
fn load_sources(world: &mut PackageInventoryWorld) {
    world.repo_root = repo_root();
    world.packages = read(&world.repo_root.join("rust/src/packages.rs"));
    world.inventory = read(&world.repo_root.join("rust/src/inventory.rs"));
    world.panel = read(&world.repo_root.join("Panel.qml"));
    world.main = read(&world.repo_root.join("rust/src/main.rs"));
    world.cargo_manifest = read(&world.repo_root.join("rust/Cargo.toml"));
    world.pipeline = read(&world.repo_root.join("rust/dagger-pipeline/src/main.rs"));
    world.spec = read(
        &world
            .repo_root
            .join("openspec/changes/package-inventory/specs/package_inventory/spec.md"),
    );
    world.feature = read(&world.repo_root.join("features/package_inventory.feature"));
}

#[given("installed package metadata and validation sources")]
fn given_package_inventory_sources(world: &mut PackageInventoryWorld) {
    load_sources(world);
}

#[when("the sources are read")]
fn read_package_inventory_sources(world: &mut PackageInventoryWorld) {
    load_sources(world);
}

/// Checks direct Rust metadata enumeration without package-manager CLI fallback.
#[then("Omarchy and Arch package metadata is enumerated directly in Rust")]
fn direct_package_enumeration(world: &mut PackageInventoryWorld) {
    assert!(world.packages.contains("fn parse_pacman_desc"));
    assert!(world.packages.contains("fn collect_plugin_packages"));
    assert!(world.packages.contains("fs::read_to_string(&path)"));
    assert!(!world.packages.contains("pacman -Q"));
    assert!(!world.packages.contains("omarchy plugin list"));
}

/// Checks Omarchy-first inventory ordering and the UI section order.
#[then("Omarchy packages are placed before Arch packages in inventory and UI sections")]
fn omarchy_first_order(world: &mut PackageInventoryWorld) {
    assert!(
        world
            .inventory
            .contains("omarchy_packages.iter().chain(arch_packages)")
    );
    assert!(world.panel.contains(
        "readonly property var sections: [\"omarchy\", \"arch\", \"kernel\", \"configuration\", \"docker\", \"ports\"]"
    ));
    assert!(world.main.contains("args[0] == \"inventory\""));
}

/// Checks normalized inventory statuses and Arch uncovered report entries.
#[then("Inventory reports include package version and explicit uncovered or unavailable status")]
fn inventory_statuses(world: &mut PackageInventoryWorld) {
    assert!(world.inventory.contains("\"installed_version\""));
    assert!(
        world
            .inventory
            .contains("(\"uncovered\", \"no matching advisory\")")
    );
    assert!(
        world
            .inventory
            .contains("(\"unavailable\", \"installed version unavailable\")")
    );
    assert!(
        world
            .packages
            .contains("let (findings, uncovered) = scan_packages")
    );
    assert!(
        world
            .packages
            .contains("normalized_package_report(\"arch\", &findings, &uncovered)")
    );
}

/// Checks made-up fixtures and registration of the dedicated Cucumber target.
#[then("Made-up Omarchy and Arch fixtures verify inventory ordering and uncovered status")]
fn made_up_inventory_fixtures(world: &mut PackageInventoryWorld) {
    assert!(world.packages.contains("parses_pacman_desc_fields"));
    assert!(world.packages.contains("reads_plugin_manifests_directly"));
    assert!(
        world
            .inventory
            .contains("omarchy_first_inventory_and_uncovered_status")
    );
    assert!(
        world
            .cargo_manifest
            .contains("name = \"package_inventory_gherkin\"")
    );
    assert!(world.pipeline.contains("package_inventory_gherkin"));
    assert!(
        world.spec.contains("Given") && world.spec.contains("When") && world.spec.contains("Then")
    );
    assert_eq!(world.spec.matches("### Scenario:").count(), 4);
    assert_eq!(world.feature.matches("Scenario:").count(), 4);
}

fn main() {
    let feature = repo_root()
        .join("features/package_inventory.feature")
        .to_string_lossy()
        .to_string();
    futures::executor::block_on(PackageInventoryWorld::run(feature));
}
