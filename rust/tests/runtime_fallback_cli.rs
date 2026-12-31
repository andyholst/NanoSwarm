//! Host integration tests for direct fallback CLIs used by the Rust backend.
//!
//! These tests exercise the real pacman, Omarchy, and pinned Trivy commands without
//! running an application scan through Make or Dagger.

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
#[path = "../src/scanner.rs"]
mod scanner;

/// Verifies Arch package enumeration executes the real pacman CLI directly.
#[test]
fn arch_fallback_cli_integration() {
    let packages = packages::enumerate_arch_packages().expect("pacman package enumeration failed");
    assert!(
        !packages.is_empty(),
        "pacman returned no installed packages"
    );
    assert!(
        packages.iter().all(|package| package.source == "arch"),
        "Arch package enumeration returned an unexpected source"
    );
}

/// Verifies Omarchy package enumeration executes the real plugin-list CLI directly.
#[test]
fn omarchy_fallback_cli_integration() {
    let packages =
        packages::enumerate_omarchy_packages().expect("omarchy plugin-list enumeration failed");
    assert!(
        packages.iter().all(|package| package.source == "omarchy"),
        "Omarchy package enumeration returned an unexpected source"
    );
}

/// Verifies the pinned Trivy CLI can be executed directly without starting a scan.
#[test]
fn trivy_fallback_cli_integration() {
    let home = std::env::var("HOME").expect("HOME is required for the pinned Trivy path");
    let trivy = std::path::PathBuf::from(home).join(".local/share/nanoswarm/reports/.trivy/trivy");
    let args = vec!["--version".to_string()];
    local_scan::run_command(&trivy.to_string_lossy(), &args)
        .expect("pinned Trivy CLI --version failed");
}
