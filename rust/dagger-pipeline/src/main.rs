//! Dagger SDK pipeline implementing Makefile stages for NanoSwarm.

use dagger_sdk::HostDirectoryOpts;
use eyre::{Result, eyre};
use std::{env, fs, process::Command};

const RUST_IMAGE: &str = "cgr.dev/chainguard/rust@sha256:abb22cfd53fdd7bddf35d9c073911b7d09beaae5bca9baa663fa57d5afa77d71";
const WOLFI_IMAGE: &str = "cgr.dev/chainguard/wolfi-base@sha256:219f9c5cd1ecea53a219a1426dfb3da9df0fc42a9fafabe6e27a7cd9d8c1f233";
const BASH_VERSION: &str = "5.3-r15";
const PLUGIN_ID: &str = "io.github.andyholst.nanoswarm";
const GHERKIN_TESTS: &[&str] = &[
    "nanoswarm_gherkin",
    "trivy_gherkin",
    "docker_button_gherkin",
    "docker_hardening_gherkin",
    "cve_reporting_gherkin",
    "provenance_links_gherkin",
    "guard_icon_gherkin",
    "scanner_buttons_gherkin",
    "documentation_vision_gherkin",
    "triage_dashboard_gherkin",
    "agent_assistance_gherkin",
    "agent_pentest_gherkin",
    "post_merge_plugin_validation_gherkin",
    "synchronous_pentest_report_gherkin",
    "all_view_scanning_gherkin",
    "refactor_gherkin",
    "worktree_cleanup_gherkin",
    "runtime_boundary_gherkin",
    "dependency_pins_gherkin",
    "package_inventory_gherkin",
    "package_matching_gherkin",
    "configuration_hardening_gherkin",
    "package_dashboard_bounds_gherkin",
    "advisory_lookup_gherkin",
    "hotfix_rescan_gherkin",
    "kernel_scanning_gherkin",
    "scanner_quality_gherkin",
    "plugin_security_gherkin",
    "validation_workflow_gherkin",
    "headless_plugin_test_gherkin",
    "reinstall_cli_gherkin",
];

/// Executes a host command with a bounded Omarchy IPC timeout.
fn run_host(args: &[String]) -> Result<()> {
    let (program, rest) = args
        .split_first()
        .ok_or_else(|| eyre!("empty host command"))?;
    let status = Command::new(program)
        .args(rest)
        .env("OMARCHY_SHELL_IPC_TIMEOUT", "30s")
        .status()?;
    if !status.success() {
        return Err(eyre!("host command failed: {}", args.join(" ")));
    }
    Ok(())
}

/// Builds an Omarchy preview command that always uses Qt's offscreen backend.
/// Keep the Hyprland instance signature intact: Omarchy's helper probes
/// `hyprctl monitors -j`, and unsetting it produces non-JSON output. Qt's
/// offscreen and software backends force headless rendering without breaking
/// that probe.
fn headless_preview_command(plugin_dir: &str, output: &str) -> Vec<String> {
    vec![
        "env".into(),
        "QT_QPA_PLATFORM=offscreen".into(),
        "QT_QUICK_BACKEND=software".into(),
        "omarchy".into(),
        "agent".into(),
        "look".into(),
        "plugin".into(),
        plugin_dir.into(),
        "--out".into(),
        output.into(),
    ]
}

/// Returns the installed plugin directory for the current home directory.
fn installed_plugin_dir(home: &str) -> String {
    format!("{home}/.config/omarchy/plugins/{PLUGIN_ID}")
}

/// Builds the locked CLI installation command used by every plugin reinstall.
fn cli_install_command(plugin_dir: &str, home: &str) -> Vec<String> {
    vec![
        "cargo".into(),
        "install".into(),
        "--locked".into(),
        "--path".into(),
        format!("{plugin_dir}/rust"),
        "--root".into(),
        format!("{home}/.local"),
    ]
}

/// Returns a bounded command-output fragment for failure diagnostics.
fn bounded_output(output: &[u8]) -> String {
    String::from_utf8_lossy(output).chars().take(1000).collect()
}

/// Executes the real dashboard CLI and validates its JSON, not just its exit status.
fn verify_dashboard_cli(home: &str, report_dir: &str) -> Result<()> {
    let path = format!("{home}/.local/bin:{}", env::var("PATH").unwrap_or_default());
    let output = Command::new("nanoswarm")
        .env("PATH", path)
        .args(["dashboard-status", report_dir])
        .output()?;
    if !output.status.success() {
        return Err(eyre!(
            "dashboard-status failed: stdout={} stderr={}",
            bounded_output(&output.stdout),
            bounded_output(&output.stderr)
        ));
    }
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).map_err(|error| {
        eyre!(
            "invalid dashboard-status JSON: {error}; stderr={}",
            bounded_output(&output.stderr)
        )
    })?;
    let sections = value
        .get("sections")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| eyre!("dashboard-status JSON has no sections array"))?;
    if sections.len() != 6 {
        return Err(eyre!(
            "dashboard-status returned {} sections instead of 6",
            sections.len()
        ));
    }
    println!("dashboard-status: {} sections", sections.len());
    Ok(())
}

/// Verifies that the complete reinstall left NanoSwarm installed and enabled.
fn verify_plugin_enabled() -> Result<()> {
    let output = Command::new("omarchy")
        .args(["plugin", "list", "--json"])
        .env("OMARCHY_SHELL_IPC_TIMEOUT", "30s")
        .output()?;
    if !output.status.success() {
        return Err(eyre!(
            "omarchy plugin list failed: {}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    let plugins: Vec<serde_json::Value> = serde_json::from_slice(&output.stdout)
        .map_err(|error| eyre!("invalid omarchy plugin list JSON: {error}"))?;
    let enabled = plugins.iter().any(|plugin| {
        plugin.get("id").and_then(|value| value.as_str()) == Some(PLUGIN_ID)
            && plugin.get("enabled").and_then(|value| value.as_bool()) == Some(true)
    });
    if !enabled {
        return Err(eyre!("{PLUGIN_ID} is not installed and enabled"));
    }
    print!("{}", String::from_utf8_lossy(&output.stdout));
    Ok(())
}

fn run_plugin_validate(plugin_dir: &str) -> Result<()> {
    run_host(&[
        "omarchy".into(),
        "plugin".into(),
        "validate".into(),
        plugin_dir.into(),
    ])?;
    run_host(&headless_preview_command(
        plugin_dir,
        &format!("{plugin_dir}/preview.png"),
    ))
}

/// Waits for the existing Omarchy shell IPC endpoint to become ready.
fn wait_for_shell() -> Result<()> {
    for _ in 0..50 {
        let ready = Command::new("omarchy")
            .args(["shell", "shell", "ping"])
            .output()
            .is_ok_and(|output| output.status.success());
        if ready {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    Err(eyre!(
        "omarchy-shell did not respond after plugin reinstall"
    ))
}

fn run_plugin_reinstall(plugin_dir: &str) -> Result<()> {
    let home = env::var("HOME").map_err(|_| eyre!("HOME is not set"))?;
    // Keep the executable used by QML in sync with this plugin worktree.
    run_host(&cli_install_command(plugin_dir, &home))?;
    run_host(&[
        "omarchy".into(),
        "plugin".into(),
        "remove".into(),
        PLUGIN_ID.into(),
        "--yes".into(),
    ])?;
    wait_for_shell()?;
    // Removing the plugin unloads it; adding with --enable reloads it without restarting the shell.
    run_host(&[
        "omarchy".into(),
        "plugin".into(),
        "add".into(),
        plugin_dir.into(),
        "--enable".into(),
        "--yes".into(),
    ])?;
    wait_for_shell()?;
    verify_dashboard_cli(&home, &format!("{home}/.local/share/nanoswarm/reports"))
}

fn run_plugin_test(plugin_dir: &str) -> Result<()> {
    run_plugin_reinstall(plugin_dir)?;
    let home = env::var("HOME").map_err(|_| eyre!("HOME is not set"))?;
    run_plugin_validate(&installed_plugin_dir(&home))?;
    verify_plugin_enabled()
}

fn run_qml_lint(plugin_dir: &str) -> Result<()> {
    let qmllint_available = Command::new("qmllint")
        .arg("--version")
        .output()
        .is_ok_and(|output| output.status.success());

    if qmllint_available {
        let mut files = Vec::new();
        for entry in fs::read_dir(plugin_dir)? {
            let path = entry?.path();
            if path.to_string_lossy().ends_with(".qml") {
                files.push(path.to_string_lossy().to_string());
            }
        }
        let mut args = vec![
            "qmllint".into(),
            "-I".into(),
            "/usr/share/omarchy/shell".into(),
        ];
        args.extend(files);
        run_host(&args)
    } else {
        println!("qmllint unavailable; using omarchy agent look plugin instead");
        run_host(&headless_preview_command(
            plugin_dir,
            &format!("{plugin_dir}/preview.png"),
        ))
    }
}

fn wolfi_hook_script() -> String {
    format!("apk add --no-cache bash={BASH_VERSION} && bash -n /repo/hooks/nanoswarm-agent.sh")
}

/// Runs hook syntax validation in the pinned Wolfi image with an exact bash pin.
async fn run_wolfi_hook_check(plugin_dir: &str) -> Result<()> {
    let plugin_dir = plugin_dir.to_string();
    dagger_sdk::connect(move |client| async move {
        let hooks_dir = client.host().directory(format!("{plugin_dir}/hooks"));
        let script = wolfi_hook_script();
        let output = client
            .container()
            .from(WOLFI_IMAGE)
            .with_directory("/repo/hooks", hooks_dir)
            .with_exec(vec!["sh", "-c", script.as_str()])
            .stdout()
            .await?;
        print!("{output}");
        Ok(())
    })
    .await?;
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt::init();

    let args: Vec<String> = env::args().skip(1).collect();
    let stage = args.first().cloned().unwrap_or_else(|| "test".into());
    let plugin_dir = args.get(1).cloned().unwrap_or_else(|| ".".into());
    let install_root = args.get(2).cloned().unwrap_or_else(|| ".install".into());
    let pipeline_manifest = format!("{}/Cargo.toml", env!("CARGO_MANIFEST_DIR"));

    if stage == "test" {
        run_host(&[
            "cargo".into(),
            "test".into(),
            "--locked".into(),
            "--manifest-path".into(),
            pipeline_manifest.clone(),
        ])?;
    }

    if stage == "lint" {
        run_host(&[
            "cargo".into(),
            "fmt".into(),
            "--check".into(),
            "--manifest-path".into(),
            pipeline_manifest.clone(),
        ])?;
        run_host(&[
            "cargo".into(),
            "clippy".into(),
            "--manifest-path".into(),
            pipeline_manifest,
            "--".into(),
            "-D".into(),
            "warnings".into(),
        ])?;
        run_qml_lint(&plugin_dir)?;
    }

    if matches!(
        stage.as_str(),
        "plugin-validate" | "plugin-reinstall" | "plugin-test" | "hook-check" | "hook-install"
    ) {
        match stage.as_str() {
            "plugin-validate" => run_plugin_validate(&plugin_dir)?,
            "plugin-reinstall" => run_plugin_reinstall(&plugin_dir)?,
            "plugin-test" => run_plugin_test(&plugin_dir)?,
            "hook-check" => run_wolfi_hook_check(&plugin_dir).await?,
            "hook-install" => run_host(&[
                "omarchy".into(),
                "hook".into(),
                "install".into(),
                "nanoswarm-agent".into(),
                format!("{plugin_dir}/hooks/nanoswarm-agent.sh"),
            ])?,
            _ => unreachable!(),
        }
        return Ok(());
    }

    let host_manifest = format!("{plugin_dir}/rust/Cargo.toml");
    dagger_sdk::connect(|client| async move {
        let source_dir = client.host().directory_opts(
            plugin_dir,
            HostDirectoryOpts {
                exclude: Some(vec![
                    "rust/target/",
                    "rust/dagger-pipeline/target/",
                    ".git/",
                ]),
                include: None,
                no_cache: None,
                gitignore: None,
            },
        );
        let base = client
            .container()
            .from(RUST_IMAGE)
            .with_directory("/repo", source_dir)
            .with_workdir("/repo/rust")
            .with_env_variable("CARGO_TARGET_DIR", "/tmp/target")
            .with_env_variable("CARGO_HOME", "/tmp/cargo");

        match stage.as_str() {
            "test" => {
                let output = base
                    .with_exec(vec![
                        "cargo",
                        "test",
                        "--locked",
                        "--manifest-path",
                        "/repo/rust/Cargo.toml",
                        "--bin",
                        "nanoswarm",
                    ])
                    .with_exec(vec![
                        "cargo",
                        "test",
                        "--locked",
                        "--manifest-path",
                        "/repo/rust/Cargo.toml",
                        "--test",
                        "cli",
                    ])
                    .stdout()
                    .await?;
                print!("{output}");
                for test in GHERKIN_TESTS.iter().copied() {
                    run_host(&[
                        "cargo".into(),
                        "test".into(),
                        "--locked".into(),
                        "--manifest-path".into(),
                        host_manifest.clone(),
                        "--test".into(),
                        test.into(),
                    ])?;
                }
                run_host(&[
                    "cargo".into(),
                    "test".into(),
                    "--locked".into(),
                    "--manifest-path".into(),
                    format!("{}/Cargo.toml", env!("CARGO_MANIFEST_DIR")),
                ])?;
            }
            "lint" => {
                let output = base
                    .with_exec(vec![
                        "cargo",
                        "fmt",
                        "--check",
                        "--manifest-path",
                        "/repo/rust/Cargo.toml",
                    ])
                    .with_exec(vec![
                        "cargo",
                        "clippy",
                        "--manifest-path",
                        "/repo/rust/Cargo.toml",
                        "--",
                        "-D",
                        "warnings",
                    ])
                    .stdout()
                    .await?;
                print!("{output}");
            }
            "package" => {
                let output = base
                    .with_exec(vec![
                        "cargo",
                        "package",
                        "--allow-dirty",
                        "--manifest-path",
                        "/repo/rust/Cargo.toml",
                    ])
                    .stdout()
                    .await?;
                print!("{output}");
            }
            "install" => {
                fs::create_dir_all(&install_root)?;
                let installed = base.with_exec(vec![
                    "cargo",
                    "install",
                    "--path",
                    "/repo/rust",
                    "--root",
                    "/tmp/install",
                ]);
                let output = installed.stdout().await?;
                print!("{output}");
                installed
                    .directory("/tmp/install")
                    .export(install_root)
                    .await?;
            }
            _ => return Err(eyre!("unknown stage: {stage}")),
        }

        Ok(())
    })
    .await?;

    Ok(())
}

#[cfg(test)]
mod tests {
    //! Tests for host-command validation in the Make and Dagger pipeline.
    use super::*;

    #[test]
    fn wolfi_hook_script_pins_bash() {
        let script = wolfi_hook_script();
        assert!(script.contains("bash=5.3-r15"));
        assert!(script.contains("bash -n /repo/hooks/nanoswarm-agent.sh"));
    }

    #[test]
    fn run_host_checks_command_exit_status() {
        assert!(run_host(&["sh".into(), "-c".into(), "exit 0".into()]).is_ok());
        assert!(run_host(&["sh".into(), "-c".into(), "exit 7".into()]).is_err());
    }

    #[test]
    fn headless_preview_command_forces_offscreen_rendering() {
        let command = headless_preview_command("/repo", "/repo/preview.png");
        assert!(command.contains(&"QT_QPA_PLATFORM=offscreen".into()));
        assert!(command.contains(&"QT_QUICK_BACKEND=software".into()));
        assert!(!command.contains(&"-u".into()));
        assert!(!command.contains(&"HYPRLAND_INSTANCE_SIGNATURE".into()));
        assert!(command.contains(&"omarchy".into()));
        assert!(command.contains(&"/repo/preview.png".into()));
    }

    #[test]
    fn installed_plugin_dir_uses_the_plugin_id() {
        assert_eq!(
            installed_plugin_dir("/home/test"),
            "/home/test/.config/omarchy/plugins/io.github.andyholst.nanoswarm"
        );
    }

    #[test]
    fn cli_install_command_uses_lockfile_and_local_root() {
        assert_eq!(
            cli_install_command("/repo", "/home/test"),
            vec![
                "cargo".to_string(),
                "install".to_string(),
                "--locked".to_string(),
                "--path".to_string(),
                "/repo/rust".to_string(),
                "--root".to_string(),
                "/home/test/.local".to_string(),
            ]
        );
    }

    #[test]
    fn bounded_output_keeps_failure_diagnostics_small() {
        assert_eq!(bounded_output(&vec![b'x'; 1200]), "x".repeat(1000));
    }
}
