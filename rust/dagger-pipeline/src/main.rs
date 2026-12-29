use dagger_sdk::HostDirectoryOpts;
use eyre::{Result, eyre};
use std::{env, fs, process::Command};

const RUST_IMAGE: &str = "rust:1.88-bookworm";
const PLUGIN_ID: &str = "io.github.andyholst.nanoswarm";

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
    run_host(&["omarchy".into(), "restart".into(), "shell".into()])?;
    std::thread::sleep(std::time::Duration::from_secs(2));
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
            .with_workdir("/repo/rust");

        match stage.as_str() {
            "test" => {
                let output = base
                    .with_exec(vec!["rustup", "component", "add", "clippy", "rustfmt"])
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
                    host_manifest,
                    "--test".into(),
                    "nanoswarm_gherkin".into(),
                ])?;
            }
            "lint" => {
                let output = base
                    .with_exec(vec!["rustup", "component", "add", "clippy", "rustfmt"])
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
                    "/install",
                ]);
                let output = installed.stdout().await?;
                print!("{output}");
                installed.directory("/install").export(install_root).await?;
            }
            _ => return Err(eyre!("unknown stage: {stage}")),
        }

        Ok(())
    })
    .await?;

    Ok(())
}
