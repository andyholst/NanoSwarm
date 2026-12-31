//! Dagger SDK pipeline implementing Makefile stages for NanoSwarm.

use dagger_sdk::HostDirectoryOpts;
use eyre::{Result, eyre};
use std::{env, fs, path::Path, process::Command};

const RUST_IMAGE: &str = "cgr.dev/chainguard/rust@sha256:abb22cfd53fdd7bddf35d9c073911b7d09beaae5bca9baa663fa57d5afa77d71";
const WOLFI_IMAGE: &str = "cgr.dev/chainguard/wolfi-base@sha256:219f9c5cd1ecea53a219a1426dfb3da9df0fc42a9fafabe6e27a7cd9d8c1f233";
const TRIVY_VERSION: &str = "0.77.0";
const TRIVY_SHA256: &str = "c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6";
const PLUGIN_ID: &str = "io.github.andyholst.nanoswarm";

/// Executes a host command and returns an error on failure.
fn run_host(args: &[String]) -> Result<()> {
    let (program, rest) = args
        .split_first()
        .ok_or_else(|| eyre!("empty host command"))?;
    let status = Command::new(program).args(rest).status()?;
    if !status.success() {
        return Err(eyre!("host command failed: {}", args.join(" ")));
    }
    Ok(())
}

/// Builds the read-only Trivy image-scan command used inside the pinned Wolfi container.
fn trivy_exec(image_tarball: &str, report_path: &str) -> Vec<String> {
    vec![
        "/input/.trivy/trivy".into(),
        "image".into(),
        "--cache-dir".into(),
        "/input/.trivy-cache".into(),
        "--input".into(),
        image_tarball.into(),
        "--format".into(),
        "json".into(),
        "--scanners".into(),
        "vuln".into(),
        "--output".into(),
        report_path.into(),
    ]
}

/// Quotes command arguments for a direct shell invocation.
fn shell_command(args: &[String]) -> String {
    args.iter()
        .map(|arg| format!("'{}'", arg.replace('\'', "'\\''")))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Builds one container command that runs the pinned Trivy CLI for each image.
fn trivy_script(image_ids: &[String], local_scan: bool) -> String {
    let mut script = String::from("set -eu\n");
    for image_id in image_ids {
        let (input, output) = if local_scan {
            (
                format!("/input/images/{image_id}/image.tar"),
                format!("/input/images/{image_id}/report.json"),
            )
        } else {
            (
                "/input/image.tar".to_string(),
                "/input/report.json".to_string(),
            )
        };
        script.push_str(&shell_command(&trivy_exec(&input, &output)));
        script.push('\n');
    }
    script
}

/// Parses Docker image IDs, removing blank lines, duplicate tags, and Dagger's engine image.
fn parse_local_image_ids(text: &str) -> Vec<String> {
    let mut ids = std::collections::BTreeSet::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let mut fields = line.split_whitespace();
        let id = fields.next().unwrap_or_default();
        let image = fields.next().unwrap_or_default();
        if id.is_empty() || image.starts_with("registry.dagger.io/engine:") {
            continue;
        }
        ids.insert(id.to_string());
    }
    ids.into_iter().collect()
}

/// Lists local Docker image IDs so the scan uses images already downloaded on the host.
fn local_image_ids() -> Result<Vec<String>> {
    let output = std::process::Command::new("docker")
        .args([
            "image",
            "ls",
            "--format",
            "{{.ID}} {{.Repository}}:{{.Tag}}",
        ])
        .output()
        .map_err(|error| eyre!("run docker image ls: {error}"))?;
    if !output.status.success() {
        return Err(eyre!("docker image ls failed"));
    }
    let text = String::from_utf8(output.stdout)
        .map_err(|error| eyre!("read docker image ls output: {error}"))?;
    let ids = parse_local_image_ids(&text);
    if ids.is_empty() {
        return Err(eyre!("no local Docker images found"));
    }
    if ids
        .iter()
        .any(|id| !id.chars().all(|c| c.is_ascii_hexdigit()))
    {
        return Err(eyre!("invalid Docker image ID"));
    }
    Ok(ids)
}

fn run_plugin_validate(plugin_dir: &str) -> Result<()> {
    run_host(&[
        "omarchy".into(),
        "plugin".into(),
        "validate".into(),
        plugin_dir.into(),
    ])?;
    run_host(&[
        "omarchy".into(),
        "agent".into(),
        "look".into(),
        "plugin".into(),
        plugin_dir.into(),
        "--out".into(),
        format!("{plugin_dir}/preview.png"),
    ])
}

fn run_plugin_reinstall(plugin_dir: &str) -> Result<()> {
    run_host(&[
        "omarchy".into(),
        "plugin".into(),
        "remove".into(),
        PLUGIN_ID.into(),
        "--yes".into(),
    ])?;
    // Removing the plugin unloads it; adding with --enable reloads it without restarting the shell.
    run_host(&[
        "omarchy".into(),
        "plugin".into(),
        "add".into(),
        plugin_dir.into(),
        "--enable".into(),
        "--yes".into(),
    ])
}

fn run_plugin_test(plugin_dir: &str) -> Result<()> {
    run_plugin_reinstall(plugin_dir)?;
    run_plugin_validate(plugin_dir)?;
    run_host(&[
        "omarchy".into(),
        "plugin".into(),
        "list".into(),
        "--json".into(),
    ])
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
        run_host(&[
            "omarchy".into(),
            "agent".into(),
            "look".into(),
            "plugin".into(),
            plugin_dir.into(),
            "--out".into(),
            format!("{plugin_dir}/preview.png"),
        ])
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt::init();

    let args: Vec<String> = env::args().skip(1).collect();
    let stage = args.first().cloned().unwrap_or_else(|| "test".into());
    let plugin_dir = args.get(1).cloned().unwrap_or_else(|| ".".into());
    let install_root = args.get(2).cloned().unwrap_or_else(|| ".install".into());

    if stage == "lint" {
        let pipeline_manifest = format!("{}/Cargo.toml", env!("CARGO_MANIFEST_DIR"));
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
            "hook-check" => run_host(&[
                "bash".into(),
                "-n".into(),
                format!("{plugin_dir}/hooks/nanoswarm-agent.sh"),
            ])?,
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
        if stage == "scan-image" {
            let image = plugin_dir.clone();
            let report_dir = install_root.clone();
            let local_scan = image == "local";
            let image_ids = if local_scan {
                local_image_ids()?
            } else {
                vec![image.clone()]
            };
            fs::create_dir_all(&report_dir)?;
            if local_scan {
                let images_dir = format!("{report_dir}/images");
                if Path::new(&images_dir).exists() {
                    fs::remove_dir_all(&images_dir)?;
                }
            }
            let tool_dir = format!("{report_dir}/.trivy");
            let trivy_binary = format!("{tool_dir}/trivy");
            if !Path::new(&trivy_binary).exists() {
                fs::create_dir_all(&tool_dir)?;
                let trivy_tarball = format!("{tool_dir}/trivy.tar.gz");
                let trivy_url = format!(
                    "https://github.com/aquasecurity/trivy/releases/download/v{TRIVY_VERSION}/trivy_{TRIVY_VERSION}_Linux-64bit.tar.gz"
                );
                run_host(&[
                    "curl".into(),
                    "-fsSL".into(),
                    "--max-time".into(),
                    "300".into(),
                    "--max-filesize".into(),
                    "104857600".into(),
                    trivy_url,
                    "-o".into(),
                    trivy_tarball.clone(),
                ])?;
                run_host(&[
                    "sh".into(),
                    "-c".into(),
                    format!("echo '{}  {}' | sha256sum -c -", TRIVY_SHA256, trivy_tarball),
                ])?;
                run_host(&[
                    "tar".into(),
                    "-xzf".into(),
                    trivy_tarball.clone(),
                    "-C".into(),
                    tool_dir.clone(),
                ])?;
                fs::remove_file(&trivy_tarball)?;
            }
            for image_id in &image_ids {
                let image_report_dir = if local_scan {
                    format!("{report_dir}/images/{image_id}")
                } else {
                    report_dir.clone()
                };
                fs::create_dir_all(&image_report_dir)?;
                let image_tarball = format!("{image_report_dir}/image.tar");
                run_host(&[
                    "docker".into(),
                    "save".into(),
                    "-o".into(),
                    image_tarball,
                    image_id.clone(),
                ])?;
            }
            let input_dir = client.host().directory(report_dir.clone());
            let container = client
                .container()
                .from(WOLFI_IMAGE)
                .with_mounted_directory_opts(
                    "/input",
                    input_dir,
                    dagger_sdk::ContainerWithMountedDirectoryOpts {
                        expand: None,
                        inherit_owner: None,
                        owner: None,
                        read_only: Some(false),
                    },
                )
                .with_exec(vec![
                    "sh".into(),
                    "-c".into(),
                    trivy_script(&image_ids, local_scan),
                ]);
            for image_id in &image_ids {
                let image_report_dir = if local_scan {
                    format!("{report_dir}/images/{image_id}")
                } else {
                    report_dir.clone()
                };
                let container_report_path = if local_scan {
                    format!("/input/images/{image_id}/report.json")
                } else {
                    "/input/report.json".to_string()
                };
                let report_path = format!("{image_report_dir}/report.json");
                container
                    .file(container_report_path)
                    .export(report_path.clone())
                    .await?;
                let cve_report_path = format!("{image_report_dir}/docker-cve-report.json");
                run_host(&[
                    "nanoswarm".into(),
                    "write-image-report".into(),
                    report_path.clone(),
                    cve_report_path.clone(),
                    image_id.clone(),
                ])?;
                println!("Wrote {report_path} and {cve_report_path}");
            }
            for image_id in &image_ids {
                let image_report_dir = if local_scan {
                    format!("{report_dir}/images/{image_id}")
                } else {
                    report_dir.clone()
                };
                fs::remove_file(format!("{image_report_dir}/image.tar"))?;
            }
            if local_scan {
                let images_dir = format!("{report_dir}/images");
                let cve_report_path = format!("{report_dir}/docker-cve-report.json");
                run_host(&[
                    "nanoswarm".into(),
                    "write-local-image-report".into(),
                    cve_report_path.clone(),
                    images_dir,
                ])?;
                println!("Wrote {cve_report_path}");
            }
            return Ok(());
        }

        if stage == "scan-arch-packages" {
            let report_dir = install_root.clone();
            fs::create_dir_all(&report_dir)?;
            let tracker_path = format!("{report_dir}/arch-tracker.json");
            if !Path::new(&tracker_path).exists() {
                run_host(&[
                    "curl".into(),
                    "-fsSL".into(),
                    "--max-time".into(),
                    "60".into(),
                    "https://security.archlinux.org/all.json".into(),
                    "-o".into(),
                    tracker_path.clone(),
                ])?;
            }
            let report_path = format!("{report_dir}/arch-cve-report.json");
            run_host(&[
                "nanoswarm".into(),
                "scan-arch-packages".into(),
                tracker_path,
                report_path.clone(),
            ])?;
            println!("Wrote {report_path}");
            return Ok(());
        }

        if stage == "scan-omarchy-packages" {
            let report_dir = install_root.clone();
            fs::create_dir_all(&report_dir)?;
            let tracker_path = format!("{report_dir}/arch-tracker.json");
            if !Path::new(&tracker_path).exists() {
                run_host(&[
                    "curl".into(),
                    "-fsSL".into(),
                    "--max-time".into(),
                    "60".into(),
                    "https://security.archlinux.org/all.json".into(),
                    "-o".into(),
                    tracker_path.clone(),
                ])?;
            }
            let report_path = format!("{report_dir}/omarchy-cve-report.json");
            run_host(&[
                "nanoswarm".into(),
                "scan-omarchy-packages".into(),
                tracker_path,
                report_path.clone(),
            ])?;
            println!("Wrote {report_path}");
            return Ok(());
        }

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
                        "--manifest-path",
                        "/repo/rust/Cargo.toml",
                        "--bin",
                        "nanoswarm",
                    ])
                    .with_exec(vec![
                        "cargo",
                        "test",
                        "--manifest-path",
                        "/repo/rust/Cargo.toml",
                        "--test",
                        "cli",
                    ])
                    .stdout()
                    .await?;
                print!("{output}");
                run_host(&[
                    "cargo".into(),
                    "test".into(),
                    "--manifest-path".into(),
                    host_manifest.clone(),
                    "--test".into(),
                    "nanoswarm_gherkin".into(),
                ])?;
                run_host(&[
                    "cargo".into(),
                    "test".into(),
                    "--manifest-path".into(),
                    host_manifest,
                    "--test".into(),
                    "trivy_gherkin".into(),
                ])?;
                run_host(&[
                    "cargo".into(),
                    "test".into(),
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
                installed.directory("/tmp/install").export(install_root).await?;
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
    //! Tests for the Rust host-command and Trivy execution logic.
    use super::*;

    #[test]
    fn run_host_checks_command_exit_status() {
        assert!(run_host(&["sh".into(), "-c".into(), "exit 0".into()]).is_ok());
        assert!(run_host(&["sh".into(), "-c".into(), "exit 7".into()]).is_err());
    }

    #[test]
    fn trivy_exec_uses_read_only_input_and_json_output() {
        let args = trivy_exec("/input/image.tar", "/tmp/report.json");
        assert_eq!(args[0], "/input/.trivy/trivy");
        assert_eq!(args[1], "image");
        assert!(args.contains(&"--cache-dir".to_string()));
        assert!(args.contains(&"/input/.trivy-cache".to_string()));
        assert!(args.contains(&"--input".to_string()));
        assert!(args.contains(&"/input/image.tar".to_string()));
        assert!(args.contains(&"json".to_string()));
        assert!(args.contains(&"vuln".to_string()));
        assert!(args.contains(&"/tmp/report.json".to_string()));
    }

    #[test]
    fn trivy_script_runs_pinned_cli_for_each_local_image() {
        let image_ids = parse_local_image_ids("abc\ndef\n");
        let script = trivy_script(&image_ids, true);
        assert!(script.starts_with("set -eu\n"));
        assert!(script.contains("'/input/.trivy/trivy' 'image'"));
        assert!(script.contains("/input/images/abc/image.tar"));
        assert!(script.contains("/input/images/def/report.json"));
    }

    #[test]
    fn parse_local_image_ids_deduplicates_tags() {
        let ids = parse_local_image_ids("abc\n\nabc\ndef\n");
        assert_eq!(ids, vec!["abc".to_string(), "def".to_string()]);
    }

    #[test]
    fn parse_local_image_ids_excludes_dagger_engine() {
        let ids =
            parse_local_image_ids("abc registry.dagger.io/engine:v0.21.12\ndef alpine:latest\n");
        assert_eq!(ids, vec!["def".to_string()]);
    }

    #[test]
    fn make_local_scan_target_matches_scan_image_stage() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let repo_root = manifest_dir
            .parent()
            .and_then(|path| path.parent())
            .expect("repository root");
        let makefile = fs::read_to_string(repo_root.join("Makefile")).expect("read Makefile");
        assert!(makefile.contains("scan-local-images: dagger-version-check"));
        assert!(makefile.contains("scan-image local \"$(REPORT_DIR)\""));
    }
}
