//! Direct local Docker image scanning through the Docker API and pinned Trivy CLI.

use crate::scanner;
use bollard::{
    Docker,
    query_parameters::{ExportImageOptions, ListImagesOptions},
};
use futures_util::StreamExt;
use std::{collections::BTreeMap, fs, path::Path, process::Command};
use tokio::{fs::File, io::AsyncWriteExt};

const DAGGER_ENGINE_PREFIX: &str = "registry.dagger.io/engine:";
const TRIVY_CLI_SHA256: &str = "ced1c210b96d6c27142c6d08b2abcd5a818cc3248c9d98deb23e8f93ed39ac37";

/// Returns whether any repository tag identifies Dagger's own engine image.
fn is_dagger_engine_image(repo_tags: &[String]) -> bool {
    repo_tags
        .iter()
        .any(|tag| tag.starts_with(DAGGER_ENGINE_PREFIX))
}

/// Normalizes Docker API IDs to bare hexadecimal IDs for report paths.
fn normalize_image_id(id: &str) -> Result<String, String> {
    let id = id.strip_prefix("sha256:").unwrap_or(id);
    if id.is_empty() || !id.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("invalid Docker image ID".to_string());
    }
    Ok(id.to_string())
}

/// Selects a repository or digest reference accepted by Docker's image export API.
fn image_reference(repo_tags: &[String], repo_digests: &[String], image_id: &str) -> String {
    repo_digests
        .first()
        .or_else(|| repo_tags.first())
        .cloned()
        .unwrap_or_else(|| format!("sha256:{image_id}"))
}

/// Runs the pinned Trivy command and returns a bounded error when it fails.
pub(crate) fn run_command(program: &str, args: &[String]) -> Result<(), String> {
    let output = Command::new(program)
        .args(args)
        .output()
        .map_err(|error| format!("run {program}: {error}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let bounded: String = stderr.trim().chars().take(2000).collect();
        return Err(format!("{program} failed: {bounded}"));
    }
    Ok(())
}

/// Verifies that the Trivy CLI matches its immutable digest pin.
pub(crate) fn verify_trivy_cli(path: &Path) -> Result<(), String> {
    let actual = crate::pins::sha256_file(path)?;
    if actual != TRIVY_CLI_SHA256 {
        return Err(format!(
            "Trivy CLI digest mismatch at {}: expected {TRIVY_CLI_SHA256}, got {actual}",
            path.display()
        ));
    }
    Ok(())
}

/// Lists installed Docker images through the API, excluding Dagger's engine image.
async fn local_images(docker: &Docker) -> Result<Vec<(String, String)>, String> {
    let images = docker
        .list_images(None::<ListImagesOptions>)
        .await
        .map_err(|error| format!("list Docker images through Docker API: {error}"))?;
    let mut local = BTreeMap::new();
    for image in images {
        if is_dagger_engine_image(&image.repo_tags) {
            continue;
        }
        let id = normalize_image_id(&image.id)?;
        let reference = image_reference(&image.repo_tags, &image.repo_digests, &id);
        local.entry(id).or_insert(reference);
    }
    if local.is_empty() {
        return Err("no local Docker images found".to_string());
    }
    Ok(local.into_iter().collect())
}

/// Exports one Docker image archive directly through the Docker API.
pub(crate) async fn export_image(
    docker: &Docker,
    image_reference: &str,
    tarball: &Path,
) -> Result<(), String> {
    let mut file = File::create(tarball)
        .await
        .map_err(|error| format!("create Docker image archive {}: {error}", tarball.display()))?;
    let stream = docker.export_image(image_reference, None::<ExportImageOptions>);
    futures_util::pin_mut!(stream);
    while let Some(chunk) = stream.next().await {
        let bytes =
            chunk.map_err(|error| format!("export Docker image {image_reference}: {error}"))?;
        file.write_all(&bytes).await.map_err(|error| {
            format!("write Docker image archive {}: {error}", tarball.display())
        })?;
    }
    file.flush()
        .await
        .map_err(|error| format!("flush Docker image archive {}: {error}", tarball.display()))?;
    Ok(())
}

/// Scans installed Docker images directly with the pinned Trivy CLI and writes normalized reports.
pub async fn scan_local_images(report_dir: &str) -> Result<(), String> {
    let report_dir = Path::new(report_dir);
    let trivy = report_dir.join(".trivy/trivy");
    if !trivy.is_file() {
        return Err(format!("Trivy CLI not found at {}", trivy.display()));
    }
    verify_trivy_cli(&trivy)?;
    let docker = Docker::connect_with_local_defaults()
        .map_err(|error| format!("connect to Docker API: {error}"))?;
    let images_to_scan = local_images(&docker).await?;
    let images_dir = report_dir.join("images");
    if images_dir.exists() {
        fs::remove_dir_all(&images_dir)
            .map_err(|error| format!("clear old local image reports: {error}"))?;
    }
    fs::create_dir_all(&images_dir)
        .map_err(|error| format!("create local image report directory: {error}"))?;
    fs::create_dir_all(report_dir.join(".trivy-cache"))
        .map_err(|error| format!("create Trivy cache directory: {error}"))?;

    for (image_id, image_reference) in images_to_scan {
        let image_dir = images_dir.join(&image_id);
        fs::create_dir_all(&image_dir)
            .map_err(|error| format!("create image report directory: {error}"))?;
        let tarball = image_dir.join("image.tar");
        let raw_report = image_dir.join("report.json");
        let normalized_report = image_dir.join("docker-cve-report.json");
        export_image(&docker, &image_reference, &tarball).await?;
        run_command(
            &trivy.to_string_lossy(),
            &[
                "image".into(),
                "--cache-dir".into(),
                report_dir
                    .join(".trivy-cache")
                    .to_string_lossy()
                    .into_owned(),
                "--input".into(),
                tarball.to_string_lossy().into_owned(),
                "--format".into(),
                "json".into(),
                "--scanners".into(),
                "vuln".into(),
                "--output".into(),
                raw_report.to_string_lossy().into_owned(),
            ],
        )?;
        scanner::write_image_report(
            &raw_report.to_string_lossy(),
            &normalized_report.to_string_lossy(),
            &image_reference,
        )?;
    }

    scanner::write_local_image_report(
        &images_dir.to_string_lossy(),
        &report_dir.join("docker-cve-report.json").to_string_lossy(),
    )
}

#[cfg(test)]
mod tests {
    use super::{image_reference, is_dagger_engine_image, normalize_image_id};

    #[test]
    fn excludes_dagger_engine_with_any_repo_tag() {
        assert!(is_dagger_engine_image(&[
            "registry.dagger.io/engine:v0.21.12".to_string(),
            "local-engine:latest".to_string(),
        ]));
    }

    #[test]
    fn keeps_regular_images() {
        assert!(!is_dagger_engine_image(&["alpine:latest".to_string()]));
    }

    #[test]
    fn normalizes_api_ids_and_rejects_invalid_ids() {
        assert_eq!(
            normalize_image_id("sha256:abc123"),
            Ok("abc123".to_string())
        );
        assert_eq!(normalize_image_id("abc123"), Ok("abc123".to_string()));
        assert!(normalize_image_id("not-an-id").is_err());
    }

    #[test]
    fn selects_export_reference_without_a_bare_full_id() {
        assert_eq!(
            image_reference(&["archlinux@sha256:abc123".to_string()], &[], "abc123"),
            "archlinux@sha256:abc123"
        );
        assert_eq!(
            image_reference(&[], &["archlinux@sha256:abc123".to_string()], "abc123"),
            "archlinux@sha256:abc123"
        );
        assert_eq!(
            image_reference(
                &["archlinux:latest".to_string()],
                &["archlinux@sha256:abc123".to_string()],
                "abc123"
            ),
            "archlinux@sha256:abc123"
        );
        assert_eq!(image_reference(&[], &[], "abc123"), "sha256:abc123");
    }
}
