//! Artifact provenance metadata and validated HTTPS browser links.

use crate::pins;
use eyre::{Result, eyre};
use serde_json::{Value, json};
use std::{path::Path, process::Command};
use url::Url;

const MAX_STRING_CHARS: usize = 4096;
const MAX_URL_CHARS: usize = 2048;
const XDG_OPEN_CLI: &str = "/usr/bin/xdg-open";
const XDG_OPEN_SHA256: &str = "7d759d54f0d4ce1beeb34ee62c587985b5042374e8de237b0dcb8cd47aa698cf";

/// Best-effort origin metadata for one installed artifact or finding.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Provenance {
    pub status: String,
    pub maintainer: String,
    pub upstream_url: String,
    pub repository_url: String,
    pub contribution_channel: String,
    pub sbom_provenance: String,
}

impl Default for Provenance {
    fn default() -> Self {
        Self::unknown()
    }
}

impl Provenance {
    /// Returns an explicitly unknown provenance record.
    pub fn unknown() -> Self {
        Self {
            status: "unknown".into(),
            maintainer: "unknown".into(),
            upstream_url: "unknown".into(),
            repository_url: "unknown".into(),
            contribution_channel: "unknown".into(),
            sbom_provenance: "unknown".into(),
        }
    }

    /// Bounds text, rejects unsafe links, and derives an explicit status.
    pub fn normalized(&self) -> Self {
        let provenance = Self {
            status: String::new(),
            maintainer: bounded_text(&self.maintainer),
            upstream_url: safe_url(&self.upstream_url),
            repository_url: safe_url(&self.repository_url),
            contribution_channel: bounded_text(&self.contribution_channel),
            sbom_provenance: bounded_text(&self.sbom_provenance),
        };
        Self {
            status: derive_status(&provenance),
            ..provenance
        }
    }

    /// Fills fixed HTTPS source defaults without inventing missing metadata.
    pub fn with_source_defaults(&self, source: &str, name: &str) -> Self {
        let mut provenance = self.normalized();
        match source {
            "arch" if provenance.upstream_url == "unknown" => {
                provenance.upstream_url = format!("https://archlinux.org/packages/?q={name}");
            }
            "aur" if provenance.upstream_url == "unknown" => {
                provenance.upstream_url = format!("https://aur.archlinux.org/packages/{name}");
                provenance.repository_url = "https://aur.archlinux.org/rpc.php".into();
            }
            "kernel" if provenance.upstream_url == "unknown" => {
                provenance.upstream_url = "https://kernel.org/".into();
                provenance.repository_url = "https://git.kernel.org/".into();
            }
            _ => {}
        }
        provenance.status = derive_status(&provenance);
        provenance
    }

    /// Serializes all provenance fields for report consumers.
    pub fn to_json(&self) -> Value {
        let provenance = self.normalized();
        json!({
            "status": provenance.status,
            "maintainer": provenance.maintainer,
            "upstream_url": provenance.upstream_url,
            "repository_url": provenance.repository_url,
            "contribution_channel": provenance.contribution_channel,
            "sbom_provenance": provenance.sbom_provenance,
        })
    }
}

/// Returns bounded text or an explicit unknown value.
fn bounded_text(value: &str) -> String {
    if value.is_empty() {
        "unknown".into()
    } else {
        value.chars().take(MAX_STRING_CHARS).collect()
    }
}

/// Returns only a bounded, validated HTTPS URL.
fn safe_url(value: &str) -> String {
    if valid_https_url(value) {
        value.to_string()
    } else {
        "unknown".into()
    }
}

/// Derives known, partial, or unknown without treating unknown as verified.
fn derive_status(provenance: &Provenance) -> String {
    let known = [
        &provenance.maintainer,
        &provenance.upstream_url,
        &provenance.repository_url,
        &provenance.contribution_channel,
        &provenance.sbom_provenance,
    ]
    .iter()
    .filter(|value| value.as_str() != "unknown")
    .count();
    match known {
        0 => "unknown".into(),
        5 => "known".into(),
        _ => "partial".into(),
    }
}

/// Parses pacman `desc` metadata without executing package content.
pub fn parse_pacman_provenance(text: &str) -> Provenance {
    let mut section = "";
    let mut maintainer = None;
    let mut upstream_url = None;
    let mut repository_url = None;
    let mut contribution_channel = None;
    let mut sbom_provenance = None;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('%') && line.ends_with('%') {
            section = line;
            continue;
        }
        if line.is_empty() {
            continue;
        }
        match section {
            "%PACKAGER%" if maintainer.is_none() => maintainer = Some(line.to_string()),
            "%URL%" if upstream_url.is_none() => upstream_url = Some(line.to_string()),
            "%REPOSITORY%" if repository_url.is_none() => repository_url = Some(line.to_string()),
            "%CONTRIBUTION_CHANNEL%" if contribution_channel.is_none() => {
                contribution_channel = Some(line.to_string());
            }
            "%SBOM%" if sbom_provenance.is_none() => sbom_provenance = Some(line.to_string()),
            _ => {}
        }
    }
    Provenance {
        maintainer: maintainer.unwrap_or_default(),
        upstream_url: upstream_url.unwrap_or_default(),
        repository_url: repository_url.unwrap_or_default(),
        contribution_channel: contribution_channel.unwrap_or_default(),
        sbom_provenance: sbom_provenance.unwrap_or_default(),
        ..Provenance::default()
    }
    .normalized()
}

/// Parses plugin manifest author and optional upstream metadata.
pub fn parse_plugin_provenance(manifest: &Value) -> Provenance {
    Provenance {
        maintainer: text_field(manifest, "author").unwrap_or_default(),
        upstream_url: text_field(manifest, "homepage")
            .or_else(|| text_field(manifest, "url"))
            .unwrap_or_default(),
        repository_url: text_field(manifest, "repository").unwrap_or_default(),
        contribution_channel: text_field(manifest, "contribution_channel").unwrap_or_default(),
        sbom_provenance: text_field(manifest, "sbom_provenance").unwrap_or_default(),
        ..Provenance::default()
    }
    .normalized()
}

/// Extracts optional image/package-layer/SBOM metadata from Trivy JSON.
pub fn image_provenance(result: &Value, vulnerability: &Value) -> Provenance {
    let metadata = result.get("Metadata").unwrap_or(result);
    Provenance {
        maintainer: first_text(&[vulnerability, result, metadata], &["Maintainer"])
            .unwrap_or_default(),
        upstream_url: first_text(
            &[vulnerability, result, metadata],
            &["UpstreamURL", "Homepage", "URL"],
        )
        .unwrap_or_default(),
        repository_url: first_text(
            &[vulnerability, result, metadata],
            &["Repository", "RepositoryURL"],
        )
        .unwrap_or_default(),
        contribution_channel: first_text(
            &[vulnerability, result, metadata],
            &["ContributionChannel"],
        )
        .unwrap_or_default(),
        sbom_provenance: first_text(
            &[vulnerability, result, metadata],
            &["SBOM", "SBOMProvenance"],
        )
        .unwrap_or_default(),
        ..Provenance::default()
    }
    .normalized()
}

/// Returns the first bounded non-empty text field from JSON values.
fn first_text(values: &[&Value], keys: &[&str]) -> Option<String> {
    values.iter().find_map(|value| {
        keys.iter().find_map(|key| {
            value
                .get(*key)
                .and_then(Value::as_str)
                .filter(|text| !text.is_empty())
                .map(str::to_string)
        })
    })
}

/// Returns a JSON string field when present and non-empty.
fn text_field(value: &Value, key: &str) -> Option<String> {
    value
        .get(key)
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty())
        .map(str::to_string)
}

/// Validates a bounded HTTPS URL with a host and no embedded credentials.
pub fn valid_https_url(value: &str) -> bool {
    if value.len() > MAX_URL_CHARS || value.contains(['\r', '\n', '\0']) {
        return false;
    }
    let Ok(url) = Url::parse(value) else {
        return false;
    };
    url.scheme() == "https"
        && url.host_str().is_some()
        && url.username().is_empty()
        && url.password().is_none()
}

/// Opens a validated HTTPS URL through the digest-pinned xdg-open CLI.
pub fn open_browser(url: &str) -> Result<()> {
    if !valid_https_url(url) {
        return Err(eyre!("only validated HTTPS URLs may be opened"));
    }
    let path = Path::new(XDG_OPEN_CLI);
    let actual = pins::sha256_file(path).map_err(|error| eyre!(error))?;
    if actual != XDG_OPEN_SHA256 {
        return Err(eyre!(
            "xdg-open digest mismatch at {}: expected {XDG_OPEN_SHA256}, got {actual}",
            path.display()
        ));
    }
    let status = Command::new(path).arg(url).status()?;
    if !status.success() {
        return Err(eyre!("browser opener failed"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Pacman metadata retains known fields and explicit unknown fields.
    #[test]
    fn pacman_metadata_is_explicit() {
        let provenance = parse_pacman_provenance(
            "%NAME%\nlinux\n%VERSION%\n6.12.0-arch1-1\n%PACKAGER%\nExample Packager\n%URL%\nhttps://example.test/linux\n%REPOSITORY%\nhttps://example.test/repo\n",
        );
        assert_eq!(provenance.maintainer, "Example Packager");
        assert_eq!(provenance.upstream_url, "https://example.test/linux");
        assert_eq!(provenance.repository_url, "https://example.test/repo");
        assert_eq!(provenance.contribution_channel, "unknown");
        assert_eq!(provenance.sbom_provenance, "unknown");
        assert_eq!(provenance.status, "partial");
    }

    /// Plugin manifests use author and only safe upstream links.
    #[test]
    fn plugin_metadata_is_explicit() {
        let manifest = json!({
            "author": "Example Author",
            "homepage": "https://example.test/plugin",
            "repository": "javascript:alert(1)"
        });
        let provenance = parse_plugin_provenance(&manifest);
        assert_eq!(provenance.maintainer, "Example Author");
        assert_eq!(provenance.upstream_url, "https://example.test/plugin");
        assert_eq!(provenance.repository_url, "unknown");
        assert_eq!(provenance.contribution_channel, "unknown");
    }

    /// Image metadata retains optional layer/SBOM provenance.
    #[test]
    fn image_metadata_is_explicit() {
        let result = json!({"Metadata": {"SBOM": "https://example.test/sbom.json"}});
        let vulnerability = json!({"Layer": "layer-1"});
        let provenance = image_provenance(&result, &vulnerability);
        assert_eq!(provenance.sbom_provenance, "https://example.test/sbom.json");
        assert_eq!(provenance.maintainer, "unknown");
    }

    /// Only HTTPS URLs without credentials are accepted.
    #[test]
    fn https_validation_rejects_unsafe_links() {
        assert!(valid_https_url("https://example.test/CVE-2026-0001"));
        for unsafe_url in [
            "http://example.test",
            "javascript:alert(1)",
            "file:///etc/passwd",
            "https://user:pass@example.test",
            "https://",
        ] {
            assert!(!valid_https_url(unsafe_url), "accepted {unsafe_url}");
            assert!(open_browser(unsafe_url).is_err());
        }
    }

    /// Fixed source defaults do not claim unknown metadata is verified.
    #[test]
    fn source_defaults_are_explicit() {
        let arch = Provenance::unknown().with_source_defaults("arch", "openssl");
        assert_eq!(
            arch.upstream_url,
            "https://archlinux.org/packages/?q=openssl"
        );
        assert_eq!(arch.maintainer, "unknown");
        assert_eq!(arch.status, "partial");
        let kernel = Provenance::unknown().with_source_defaults("kernel", "linux");
        assert_eq!(kernel.upstream_url, "https://kernel.org/");
        assert_eq!(kernel.status, "partial");
    }
}
