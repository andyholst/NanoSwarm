//! Host integration tests for metadata parsing and digest-pinned fallback CLIs.
//!
//! These tests exercise real Arch and Omarchy metadata plus the pinned Omarchy and
//! Trivy binaries without running an application scan through Make or Dagger.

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
}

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
