//! Trivy Docker image scanning and JSON finding parsing.

use crate::Severity;
use serde_json::{Value, json};

/// A vulnerability finding produced by a read-only image scan.
#[derive(Debug, Eq, PartialEq)]
pub struct ImageFinding {
    pub image: String,
    pub package: String,
    pub installed_version: String,
    pub cve: String,
    pub severity: Severity,
    pub fixed_version: Option<String>,
    pub references: Vec<String>,
    pub source: String,
}

/// Parses Trivy JSON results into normalized image findings.
pub fn parse_trivy_json(image: &str, json: &str) -> Result<Vec<ImageFinding>, String> {
    let root: Value =
        serde_json::from_str(json).map_err(|error| format!("invalid Trivy JSON: {error}"))?;
    let results = root
        .as_array()
        .or_else(|| root.get("Results").and_then(Value::as_array))
        .ok_or_else(|| "Trivy JSON must contain a results array".to_string())?;

    let mut findings = Vec::new();
    for result in results {
        let target = result
            .get("Target")
            .and_then(Value::as_str)
            .unwrap_or(image);
        let Some(vulnerabilities) = result.get("Vulnerabilities").and_then(Value::as_array) else {
            continue;
        };
        for vulnerability in vulnerabilities {
            let cve = vulnerability
                .get("VulnerabilityID")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let severity_text = vulnerability
                .get("Severity")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let severity = Severity::parse(severity_text)
                .ok_or_else(|| format!("invalid Trivy severity '{severity_text}'"))?;
            let package = vulnerability
                .get("PkgName")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let installed_version = vulnerability
                .get("InstalledVersion")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let fixed_version = vulnerability
                .get("FixedVersion")
                .and_then(Value::as_str)
                .filter(|version| !version.is_empty())
                .map(str::to_string);
            let references = vulnerability
                .get("References")
                .and_then(Value::as_array)
                .map(|values| {
                    values
                        .iter()
                        .map(|value| value.as_str().unwrap_or_default().to_string())
                        .collect()
                })
                .unwrap_or_default();
            findings.push(ImageFinding {
                image: target.to_string(),
                package,
                installed_version,
                cve: cve.to_string(),
                severity,
                fixed_version,
                references,
                source: "trivy".into(),
            });
        }
    }
    Ok(findings)
}

/// Sorts image findings by severity, image, package, and CVE.
pub fn triage_findings(mut findings: Vec<ImageFinding>) -> Vec<ImageFinding> {
    findings.sort_by(|a, b| {
        a.severity
            .cmp(&b.severity)
            .then_with(|| a.image.cmp(&b.image))
            .then_with(|| a.package.cmp(&b.package))
            .then_with(|| a.cve.cmp(&b.cve))
    });
    findings
}

/// Builds the normalized JSON report stored for the Docker section.
pub fn normalized_image_report(image: &str, findings: &[ImageFinding]) -> Value {
    let finding_values: Vec<Value> = findings
        .iter()
        .map(|finding| {
            let fix = match &finding.fixed_version {
                Some(version) => json!({
                    "status": "available",
                    "fixed_version": version,
                }),
                None => json!({
                    "status": "none",
                    "reason": "no fixed version published",
                }),
            };
            json!({
                "cve": finding.cve,
                "package": finding.package,
                "installed_version": finding.installed_version,
                "severity": format!("{:?}", finding.severity).to_ascii_lowercase(),
                "status": "affected",
                "fix": fix,
                "url": format!("https://nvd.nist.gov/vuln/{}", finding.cve),
                "references": finding.references,
                "image": finding.image,
                "source": finding.source,
            })
        })
        .collect();
    json!({
        "schema": "nanoswarm.cve-report.v1",
        "section": "docker",
        "source": {"type": "docker-image", "image": image, "scanner": "trivy"},
        "findings": finding_values,
        "uncovered": [],
    })
}

pub fn write_image_report(input_path: &str, output_path: &str, image: &str) -> Result<(), String> {
    let json_text = std::fs::read_to_string(input_path)
        .map_err(|error| format!("read Trivy report {input_path}: {error}"))?;
    let findings = triage_findings(parse_trivy_json(image, &json_text)?);
    let report = normalized_image_report(image, &findings);
    let pretty = serde_json::to_string_pretty(&report)
        .map_err(|error| format!("serialize normalized report: {error}"))?;
    std::fs::write(output_path, pretty)
        .map_err(|error| format!("write normalized report {output_path}: {error}"))
}

/// Combines per-image Trivy reports into one Docker report without replacing plugin files.
pub fn write_local_image_report(images_dir: &str, output_path: &str) -> Result<(), String> {
    let mut findings = Vec::new();
    for entry in std::fs::read_dir(images_dir)
        .map_err(|error| format!("read local image reports {images_dir}: {error}"))?
    {
        let entry = entry.map_err(|error| format!("read image report directory: {error}"))?;
        let image_dir = entry.path();
        if !image_dir.is_dir() {
            continue;
        }
        let raw_path = image_dir.join("report.json");
        if !raw_path.is_file() {
            continue;
        }
        let image = image_dir
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("local Docker image")
            .to_string();
        let json_text = std::fs::read_to_string(&raw_path)
            .map_err(|error| format!("read Trivy report {}: {error}", raw_path.display()))?;
        findings.extend(parse_trivy_json(&image, &json_text)?);
    }
    let findings = triage_findings(findings);
    let report = normalized_image_report("local Docker images", &findings);
    let pretty = serde_json::to_string_pretty(&report)
        .map_err(|error| format!("serialize local image report: {error}"))?;
    std::fs::write(output_path, pretty)
        .map_err(|error| format!("write local image report {output_path}: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_trivy_findings() {
        let json = r#"[{"Target":"example/image:latest","Vulnerabilities":[{"VulnerabilityID":"CVE-2026-0001","Severity":"HIGH","PkgName":"openssl","FixedVersion":"3.0.1","References":["https://example.test/CVE-2026-0001"]}]}]"#;
        let findings = parse_trivy_json("example/image:latest", json).unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::High);
        assert_eq!(findings[0].package, "openssl");
        assert_eq!(findings[0].fixed_version.as_deref(), Some("3.0.1"));
        assert_eq!(
            findings[0].references,
            vec!["https://example.test/CVE-2026-0001"]
        );
        assert_eq!(findings[0].source, "trivy");
    }

    #[test]
    fn sorts_made_up_findings_by_severity() {
        let json = r#"[{"Target":"older/arch:latest","Vulnerabilities":[{"VulnerabilityID":"CVE-2026-0002","Severity":"LOW","PkgName":"zlib"},{"VulnerabilityID":"CVE-2026-0001","Severity":"CRITICAL","PkgName":"openssl","FixedVersion":"3.0.1"}]}]"#;
        let findings = triage_findings(parse_trivy_json("older/arch:latest", json).unwrap());
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].cve, "CVE-2026-0001");
        assert_eq!(findings[0].severity, Severity::Critical);
        assert_eq!(findings[1].cve, "CVE-2026-0002");
        assert_eq!(findings[1].severity, Severity::Low);
    }

    #[test]
    fn normalized_report_has_detail_url_and_references() {
        let findings = parse_trivy_json(
            "example/image:latest",
            r#"[{"Target":"example/image:latest","Vulnerabilities":[{"VulnerabilityID":"CVE-2026-0001","Severity":"HIGH","PkgName":"openssl","References":["https://example.test/CVE-2026-0001"]}]}]"#,
        )
        .unwrap();
        let report = normalized_image_report("example/image:latest", &findings);
        let finding = &report["findings"][0];
        assert_eq!(
            finding["url"].as_str(),
            Some("https://nvd.nist.gov/vuln/CVE-2026-0001")
        );
        assert_eq!(
            finding["references"][0].as_str(),
            Some("https://example.test/CVE-2026-0001")
        );
    }

    #[test]
    fn parses_trivy_results_object() {
        let json = r#"{"SchemaVersion":2,"Results":[{"Target":"older/arch:latest","Class":"os-pkgs","Vulnerabilities":[{"VulnerabilityID":"CVE-2026-0001","Severity":"HIGH","PkgName":"openssl","InstalledVersion":"3.0.0","FixedVersion":"3.0.2"}]}]}"#;
        let findings = parse_trivy_json("older/arch:latest", json).unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].image, "older/arch:latest");
        assert_eq!(findings[0].cve, "CVE-2026-0001");
        assert_eq!(findings[0].severity, Severity::High);
        assert_eq!(findings[0].fixed_version.as_deref(), Some("3.0.2"));
    }

    #[test]
    fn write_image_report_round_trip() {
        let input =
            std::env::temp_dir().join(format!("nanoswarm-trivy-input-{}.json", std::process::id()));
        let output =
            std::env::temp_dir().join(format!("nanoswarm-report-{}.json", std::process::id()));
        std::fs::write(
            &input,
            r#"{"SchemaVersion":2,"Results":[{"Target":"older/arch:latest","Vulnerabilities":[{"VulnerabilityID":"CVE-2026-0001","Severity":"CRITICAL","PkgName":"openssl","FixedVersion":"3.0.1"}]}]}"#,
        )
        .unwrap();
        write_image_report(
            input.to_str().unwrap(),
            output.to_str().unwrap(),
            "older/arch:latest",
        )
        .unwrap();
        let report: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&output).unwrap()).unwrap();
        assert_eq!(report["schema"].as_str(), Some("nanoswarm.cve-report.v1"));
        assert_eq!(report["findings"][0]["cve"].as_str(), Some("CVE-2026-0001"));
        assert_eq!(report["findings"][0]["severity"].as_str(), Some("critical"));
        let _ = std::fs::remove_file(input);
        let _ = std::fs::remove_file(output);
    }

    #[test]
    fn rejects_invalid_trivy_json() {
        assert!(parse_trivy_json("example/image:latest", "{}").is_err());
        assert!(parse_trivy_json("older/arch:latest", "not JSON").is_err());
    }

    #[test]
    fn write_local_image_report_combines_images() {
        let root =
            std::env::temp_dir().join(format!("nanoswarm-local-images-{}", std::process::id()));
        let images_dir = root.join("images");
        let first = images_dir.join("image-a");
        let second = images_dir.join("image-b");
        std::fs::create_dir_all(&first).unwrap();
        std::fs::create_dir_all(&second).unwrap();
        std::fs::write(
            first.join("report.json"),
            r#"[{"Target":"image-a:latest","Vulnerabilities":[{"VulnerabilityID":"CVE-2026-0001","Severity":"HIGH","PkgName":"openssl"}]}]"#,
        )
        .unwrap();
        std::fs::write(
            second.join("report.json"),
            r#"[{"Target":"image-b:latest","Vulnerabilities":[{"VulnerabilityID":"CVE-2026-0002","Severity":"LOW","PkgName":"zlib"}]}]"#,
        )
        .unwrap();
        let report_path = root.join("docker-cve-report.json");
        write_local_image_report(images_dir.to_str().unwrap(), report_path.to_str().unwrap())
            .unwrap();
        let report: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&report_path).unwrap()).unwrap();
        let findings = report["findings"].as_array().unwrap();
        assert_eq!(findings.len(), 2);
        let images: Vec<&str> = findings
            .iter()
            .map(|finding| finding["image"].as_str().unwrap())
            .collect();
        assert!(images.contains(&"image-a:latest"));
        assert!(images.contains(&"image-b:latest"));
        let _ = std::fs::remove_dir_all(root);
    }
}
