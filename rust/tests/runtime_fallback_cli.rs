//! Host integration tests for metadata parsing and digest-pinned fallback CLIs.
//!
//! These tests exercise real Arch and Omarchy metadata plus the pinned Omarchy and
//! Trivy binaries without running an application scan through Make or Dagger.

use bollard::Docker;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
/// Severity ranking required by the scanner module compiled into this test target.
pub(crate) enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Unknown,
}

impl Severity {
    /// Parses case-insensitive severity names for scanner module tests.
    pub(crate) fn parse(value: &str) -> Option<Self> {
        match value.to_ascii_lowercase().as_str() {
            "critical" => Some(Self::Critical),
            "high" => Some(Self::High),
            "medium" => Some(Self::Medium),
            "low" => Some(Self::Low),
            "unknown" => Some(Self::Unknown),
            _ => None,
        }
    }
    /// Returns normalized display text for actionable reports.
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Critical => "critical",
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
            Self::Unknown => "unknown",
        }
    }
}

#[allow(dead_code)]
#[path = "../src/advisories.rs"]
mod advisories;
#[allow(dead_code)]
#[path = "../src/local_scan.rs"]
mod local_scan;
#[allow(dead_code)]
#[path = "../src/packages.rs"]
mod packages;
#[allow(dead_code)]
#[path = "../src/pins.rs"]
mod pins;
#[allow(dead_code)]
#[path = "../src/provenance.rs"]
mod provenance;
#[allow(dead_code)]
#[path = "../src/reporting.rs"]
mod reporting;
#[allow(dead_code)]
#[path = "../src/scanner.rs"]
mod scanner;

/// Verifies Arch package enumeration reads the real pacman database directly.
#[test]
fn arch_metadata_integration() {
    let packages = packages::enumerate_arch_packages().expect("Arch metadata enumeration failed");
    assert!(!packages.is_empty(), "Arch database returned no packages");
    assert!(
        packages.iter().all(|package| package.source == "arch"),
        "Arch metadata returned an unexpected source"
    );
}

/// Verifies Omarchy plugin enumeration reads real plugin manifests directly.
#[test]
fn omarchy_metadata_integration() {
    let packages =
        packages::enumerate_omarchy_packages().expect("Omarchy metadata enumeration failed");
    assert!(
        !packages.is_empty(),
        "Omarchy manifests returned no plugins"
    );
    assert!(
        packages.iter().all(|package| package.source == "omarchy"),
        "Omarchy metadata returned an unexpected source"
    );
}

/// Verifies the installed Omarchy agent CLI matches its immutable digest pin.
#[test]
fn omarchy_agent_pin_integration() {
    packages::verify_omarchy_agent_cli().expect("Omarchy agent CLI pin verification failed");
}

/// Verifies the pinned Trivy CLI digest and direct `--version` invocation.
#[test]
fn trivy_fallback_cli_integration() {
    let home = std::env::var("HOME").expect("HOME is required for the pinned Trivy path");
    let trivy = std::path::PathBuf::from(home).join(".local/share/nanoswarm/reports/.trivy/trivy");
    local_scan::verify_trivy_cli(&trivy).expect("Trivy CLI pin verification failed");
    let args = vec!["--version".to_string()];
    local_scan::run_command(&trivy.to_string_lossy(), &args)
        .expect("pinned Trivy CLI --version failed");
}

/// Detects CVEs in a real digest-pinned Arch image without starting a container.
#[tokio::test]
async fn digest_pinned_arch_image_detection_integration() {
    let image = match std::env::var("NANOSWARM_ARCH_IMAGE") {
        Ok(image) if image.contains("@sha256:") => image,
        _ => {
            eprintln!("skipped: set NANOSWARM_ARCH_IMAGE to a digest-pinned Arch image");
            return;
        }
    };
    let docker = Docker::connect_with_local_defaults().expect("connect to Docker API");
    let root = std::env::temp_dir().join(format!(
        "nanoswarm-arch-image-{}-{:?}",
        std::process::id(),
        std::time::SystemTime::now()
    ));
    let storage_root = root.join(".local/share/nanoswarm/reports");
    let image_dir = storage_root.join("images").join("arch-image");
    std::fs::create_dir_all(&image_dir).expect("create Arch image report directory");
    let tarball = image_dir.join("image.tar");
    local_scan::export_image(&docker, &image, &tarball)
        .await
        .expect("export digest-pinned Arch image");
    let raw_report = image_dir.join("report.json");
    let home = std::env::var("HOME").expect("HOME is required for the pinned Trivy path");
    let trivy = std::path::PathBuf::from(home).join(".local/share/nanoswarm/reports/.trivy/trivy");
    let cache_dir = root.join(".trivy-cache");
    std::fs::create_dir_all(&cache_dir).expect("create Trivy cache directory");
    let args = vec![
        "image".into(),
        "--cache-dir".into(),
        cache_dir.to_string_lossy().into_owned(),
        "--input".into(),
        tarball.to_string_lossy().into_owned(),
        "--format".into(),
        "json".into(),
        "--scanners".into(),
        "vuln".into(),
        "--output".into(),
        raw_report.to_string_lossy().into_owned(),
    ];
    local_scan::run_command(&trivy.to_string_lossy(), &args)
        .expect("scan digest-pinned Arch image");
    let normalized_report = image_dir.join("docker-cve-report.json");
    scanner::write_image_report(
        raw_report.to_str().unwrap(),
        normalized_report.to_str().unwrap(),
        &image,
    )
    .expect("normalize Arch image report");
    let report: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&normalized_report).unwrap()).unwrap();
    let findings = report["findings"].as_array().expect("Arch findings array");
    assert!(
        !findings.is_empty(),
        "no CVEs detected in the older Arch image"
    );
    assert!(findings.iter().all(|finding| {
        finding["repository"].is_string()
            && finding["digest"]
                .as_str()
                .is_some_and(|digest| digest.starts_with("sha256:"))
            && finding["provenance_status"] == "known"
            && finding["maintainer"] == "unknown"
            && finding["advisory_url"].is_string()
    }));

    let made_up_report = storage_root.join("made-up-cve-report.json");
    std::fs::write(
        &made_up_report,
        r#"{"schema":"nanoswarm.cve-report.v1","section":"arch","findings":[{"cve":"CVE-2026-0002","package":"made-up-package","installed_version":"1.0","severity":"low","source":"made-up-fixture"}],"uncovered":[]}"#,
    )
    .expect("write made-up report in plugin storage");
    let actionable_report = storage_root.join("actionable-cve-report.json");
    let inputs = vec![made_up_report, normalized_report.clone()];
    reporting::write_actionable_report(&inputs, actionable_report.to_str().unwrap())
        .expect("aggregate made-up and older-Arch reports");
    assert!(actionable_report.starts_with(&storage_root));
    let actionable: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&actionable_report).unwrap()).unwrap();
    assert_eq!(actionable["schema"], "nanoswarm.cve-report.actionable.v1");
    assert_eq!(
        actionable["total_findings"].as_u64(),
        Some(findings.len() as u64 + 1)
    );
    let sections = actionable["sections"]
        .as_array()
        .expect("actionable sections array");
    assert!(
        sections
            .iter()
            .any(|section| section.as_str() == Some("arch"))
    );
    assert_eq!(
        actionable["policy"]["automatic_external_submissions"],
        false
    );
    assert_eq!(
        actionable["policy"]["per_report_user_confirmation_required"],
        true
    );
    assert_eq!(
        actionable["policy"]["hotfix_rescan_verification_tracked_by"],
        "#14"
    );
    let _ = std::fs::remove_dir_all(root);
}
