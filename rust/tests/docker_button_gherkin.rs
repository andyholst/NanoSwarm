//! Cucumber scenarios for the Docker-view Generate CVE reports button.

use std::{
    fs,
    path::{Path, PathBuf},
};

use cucumber::{World as _, given, then, when};

#[derive(Debug, Default, cucumber::World)]
struct DockerButtonWorld {
    repo_root: PathBuf,
    panel: String,
    cli: String,
    local_scan: String,
    manifest: String,
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("repository root")
        .to_path_buf()
}

#[given("the Docker images section")]
fn given_docker_images_section(world: &mut DockerButtonWorld) {
    world.repo_root = repo_root();
    world.panel = fs::read_to_string(world.repo_root.join("Panel.qml")).expect("read Panel.qml");
    world.cli =
        fs::read_to_string(world.repo_root.join("rust/src/main.rs")).expect("read Rust CLI");
    world.local_scan = fs::read_to_string(world.repo_root.join("rust/src/local_scan.rs"))
        .expect("read local scanner");
    world.manifest =
        fs::read_to_string(world.repo_root.join("rust/Cargo.toml")).expect("read Rust manifest");
}

#[when("the Generate CVE reports button is inspected")]
fn inspect_generate_button(world: &mut DockerButtonWorld) {
    assert!(world.panel.contains("onClicked: root.generateCveReports()"));
}

#[then(
    "the button invokes `nanoswarm scan-local-images` with the report directory and does not invoke Make"
)]
fn button_uses_rust_cli(world: &mut DockerButtonWorld) {
    assert!(
        world
            .panel
            .contains("command: [\"nanoswarm\", \"scan-local-images\", root.reportDirectory()]")
    );
    assert!(!world.panel.contains("command: [\"make\""));
    assert!(world.cli.contains("args[0] == \"scan-local-images\""));
    assert!(world.cli.contains("local_scan::scan_local_images"));
}

#[then(
    "the local scanner uses a pinned Docker Rust API dependency and does not invoke the Docker CLI"
)]
fn local_scanner_uses_docker_api(world: &mut DockerButtonWorld) {
    assert!(world.manifest.contains("bollard = \"=0.22.0\""));
    assert!(
        world
            .local_scan
            .contains("Docker::connect_with_local_defaults")
    );
    assert!(world.local_scan.contains(".list_images"));
    assert!(world.local_scan.contains(".export_image"));
    assert!(!world.local_scan.contains("Command::new(\"docker\")"));
}

fn main() {
    let feature = repo_root()
        .join("features/docker_button.feature")
        .to_string_lossy()
        .to_string();
    futures::executor::block_on(DockerButtonWorld::run(feature));
}
