//! NanoSwarm Rust vulnerability-triage CLI and unit tests.
//!
//! Parses `name|severity` input, sorts findings, provides a TNG-style stardate,
//! scans artifacts through pinned tools, and aggregates actionable CVE reports.

mod advisories;
mod agent;
mod all_views;
mod dashboard;
mod guard;
mod hardening;
mod hotfix;
mod inventory;
mod kernel;
mod local_scan;
mod packages;
mod pins;
mod provenance;
mod reporting;
mod scanner;
mod view_status;

use std::{
    env, fs,
    io::{self, Read},
    path::Path,
    process::ExitCode,
    time::{SystemTime, UNIX_EPOCH},
};

/// Severity ranking used for vulnerability reports.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Unknown,
}

impl Severity {
    /// Parses case-insensitive severity names.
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

/// A single vulnerability finding.
#[derive(Debug, Eq, PartialEq)]
struct Vulnerability {
    name: String,
    severity: Severity,
}

/// Parses one `name|severity` line.
fn parse_line(line: &str, index: usize) -> Result<Vulnerability, String> {
    let mut parts = line.split('|');
    let name = parts.next().unwrap_or_default().trim();
    let severity_text = parts.next().unwrap_or_default().trim();

    if name.is_empty() || severity_text.is_empty() || parts.next().is_some() {
        return Err(format!("line {} must use name|severity", index + 1));
    }

    let severity = Severity::parse(severity_text)
        .ok_or_else(|| format!("line {} has invalid severity '{severity_text}'", index + 1))?;

    Ok(Vulnerability {
        name: name.to_string(),
        severity,
    })
}

/// Parses all non-empty input lines.
fn parse_input(input: &str) -> Result<Vec<Vulnerability>, String> {
    let mut vulnerabilities = Vec::new();

    for (index, line) in input.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        vulnerabilities.push(parse_line(line, index)?);
    }

    Ok(vulnerabilities)
}

/// Sorts vulnerabilities by severity and then name.
fn triage(mut vulnerabilities: Vec<Vulnerability>) -> Vec<Vulnerability> {
    vulnerabilities.sort_unstable_by(|a, b| {
        a.severity
            .cmp(&b.severity)
            .then_with(|| a.name.cmp(&b.name))
    });
    vulnerabilities
}

// Howard Hinnant's civil-calendar algorithms, using days since 1970-01-01.
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let year = year - i64::from(month <= 2);
    let era = year.div_euclid(400);
    let year_of_era = year - era * 400;
    let month = i64::from(month);
    let day = i64::from(day);
    let month_prime = (month + 9) % 12;
    let day_of_year = (153 * month_prime + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = month_prime + if month_prime < 10 { 3 } else { -9 };
    let year = year + i64::from(month <= 2);
    (year, month as u32, day as u32)
}

// TNG-style fan mapping: add 340 years to the Gregorian UTC year, then use
// 2323 as stardate zero and 1000 stardate units per UTC year.
fn stardate_from_unix(unix_seconds: i64) -> f64 {
    let days = unix_seconds.div_euclid(86_400);
    let seconds_of_day = unix_seconds.rem_euclid(86_400);
    let (year, _, _) = civil_from_days(days);
    let year_start = days_from_civil(year, 1, 1);
    let next_year_start = days_from_civil(year + 1, 1, 1);
    let days_in_year = next_year_start - year_start;
    let elapsed_days = (days - year_start) as f64 + seconds_of_day as f64 / 86_400.0;
    let year_fraction = elapsed_days / days_in_year as f64;
    let tng_year = year + 340;
    (tng_year - 2323) as f64 * 1000.0 + year_fraction * 1000.0
}

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();

    if args.len() == 1 && args[0] == "stardate" {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|error| format!("could not read UTC time: {error}"))
            .map(|duration| duration.as_secs() as i64);
        match now {
            Ok(seconds) => {
                println!("{:.1}", stardate_from_unix(seconds));
                return ExitCode::SUCCESS;
            }
            Err(error) => {
                eprintln!("{error}");
                return ExitCode::from(1);
            }
        }
    }

    if args.len() == 2 && args[0] == "parse-image-report" {
        let json = match std::fs::read_to_string(&args[1]) {
            Ok(json) => json,
            Err(error) => {
                eprintln!("could not read report: {error}");
                return ExitCode::from(1);
            }
        };
        match scanner::parse_trivy_json(&args[1], &json) {
            Ok(findings) => {
                for finding in scanner::triage_findings(findings) {
                    println!(
                        "{}|{}|{}|{}|{}",
                        finding.image,
                        finding.package,
                        finding.cve,
                        finding.severity.label(),
                        finding.fixed_version.as_deref().unwrap_or("")
                    );
                }
                return ExitCode::SUCCESS;
            }
            Err(error) => {
                eprintln!("{error}");
                return ExitCode::from(1);
            }
        }
    }

    if args.len() == 4 && args[0] == "write-image-report" {
        match scanner::write_image_report(&args[1], &args[2], &args[3]) {
            Ok(()) => return ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("{error}");
                return ExitCode::from(1);
            }
        }
    }

    if args.len() == 3 && args[0] == "write-local-image-report" {
        match scanner::write_local_image_report(&args[2], &args[1]) {
            Ok(()) => return ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("{error}");
                return ExitCode::from(1);
            }
        }
    }

    if args.len() == 2 && args[0] == "scan-all-views" {
        match all_views::scan_all_views(Path::new(&args[1])).await {
            Ok(report) => {
                println!("{report}");
                return ExitCode::SUCCESS;
            }
            Err(error) => {
                eprintln!("{error}");
                return ExitCode::from(1);
            }
        }
    }

    if args.len() == 2 && args[0] == "scan-local-images" {
        match local_scan::scan_local_images(&args[1]).await {
            Ok(()) => return ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("{error}");
                return ExitCode::from(1);
            }
        }
    }

    if args.len() == 2 && args[0] == "guard-status" {
        println!("{}", guard::guard_status(Path::new(&args[1])));
        return ExitCode::SUCCESS;
    }

    if args.len() == 2 && args[0] == "list-cves" {
        match packages::list_cves(&args[1]) {
            Ok(report) => {
                print!("{report}");
                return ExitCode::SUCCESS;
            }
            Err(error) => {
                eprintln!("{error}");
                return ExitCode::from(1);
            }
        }
    }

    if args.len() == 3 && args[0] == "cve-detail" {
        let index = match args[2].parse::<usize>() {
            Ok(index) => index,
            Err(error) => {
                eprintln!("invalid CVE index: {error}");
                return ExitCode::from(2);
            }
        };
        match packages::cve_detail(&args[1], index) {
            Ok(detail) => {
                println!("{detail}");
                return ExitCode::SUCCESS;
            }
            Err(error) => {
                eprintln!("{error}");
                return ExitCode::from(1);
            }
        }
    }

    if args.len() == 3 && args[0] == "cve-detail-by-id" {
        match packages::cve_detail_by_id(&args[1], &args[2]) {
            Ok(detail) => {
                println!("{detail}");
                return ExitCode::SUCCESS;
            }
            Err(error) => {
                eprintln!("{error}");
                return ExitCode::from(1);
            }
        }
    }

    if args.len() == 2 && args[0] == "cve-live" {
        match packages::cve_live_detail(&args[1]) {
            Ok(detail) => {
                println!("{detail}");
                return ExitCode::SUCCESS;
            }
            Err(error) => {
                eprintln!("{error}");
                return ExitCode::from(1);
            }
        }
    }

    if args.len() == 3 && args[0] == "cve-detail-live" {
        let index = match args[2].parse::<usize>() {
            Ok(index) => index,
            Err(error) => {
                eprintln!("invalid CVE index: {error}");
                return ExitCode::from(2);
            }
        };
        match packages::cve_detail_live(&args[1], index) {
            Ok(detail) => {
                println!("{detail}");
                return ExitCode::SUCCESS;
            }
            Err(error) => {
                eprintln!("{error}");
                return ExitCode::from(1);
            }
        }
    }

    if args.len() == 4 && args[0] == "kernel-inventory" {
        match kernel::write_kernel_inventory(&args[1], &args[2], &args[3]) {
            Ok(()) => return ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("{error}");
                return ExitCode::from(1);
            }
        }
    }

    if args.len() == 6 && args[0] == "kernel-scan" {
        match kernel::scan_kernel(&args[1], &args[2], &args[3], &args[4], &args[5]) {
            Ok(()) => return ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("{error}");
                return ExitCode::from(1);
            }
        }
    }

    if args.len() == 2 && args[0] == "kernel-view-scan" {
        match kernel::scan_kernel_view(&args[1]) {
            Ok(()) => return ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("{error}");
                return ExitCode::from(1);
            }
        }
    }

    if args.len() == 10 && args[0] == "verify-hotfix" {
        let request = hotfix::HotfixRequest {
            section: args[1].clone(),
            package_name: args[2].clone(),
            before_path: args[3].clone(),
            after_path: args[4].clone(),
            tracker_path: args[5].clone(),
            osv_path: args[6].clone(),
            nvd_path: args[7].clone(),
            hotfix_version: args[8].clone(),
            output_dir: args[9].clone(),
        };
        match hotfix::write_hotfix_report(request) {
            Ok(()) => return ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("{error}");
                return ExitCode::from(1);
            }
        }
    }

    if args.len() == 2 && args[0] == "scan-hardening" {
        match hardening::write_hardening_report(&args[1]) {
            Ok(()) => return ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("{error}");
                return ExitCode::from(1);
            }
        }
    }

    if args.len() == 6 && args[0] == "match-package-advisories" {
        match advisories::write_advisory_report(&args[1], &args[2], &args[3], &args[4], &args[5]) {
            Ok(()) => return ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("{error}");
                return ExitCode::from(1);
            }
        }
    }

    if args.len() == 3 && args[0] == "scan-arch-packages" {
        match packages::write_arch_report(&args[1], &args[2]) {
            Ok(()) => return ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("{error}");
                return ExitCode::from(1);
            }
        }
    }

    if args.len() == 3 && args[0] == "scan-omarchy-packages" {
        match packages::write_omarchy_report(&args[1], &args[2]) {
            Ok(()) => return ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("{error}");
                return ExitCode::from(1);
            }
        }
    }

    if args.len() == 2 && args[0] == "dashboard-status" {
        println!("{}", dashboard::dashboard_status(Path::new(&args[1])));
        return ExitCode::SUCCESS;
    }

    if args.len() == 2 && args[0] == "package-status" {
        println!("{}", view_status::package_status(Path::new(&args[1])));
        return ExitCode::SUCCESS;
    }

    if args.len() >= 3 && args[0] == "write-actionable-report" {
        let inputs: Vec<std::path::PathBuf> = args[1..args.len() - 1]
            .iter()
            .map(std::path::PathBuf::from)
            .collect();
        match reporting::write_actionable_report(&inputs, &args[args.len() - 1]) {
            Ok(()) => return ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("{error}");
                return ExitCode::from(1);
            }
        }
    }

    if args.len() == 1 && args[0] == "inventory" {
        match inventory::write_package_inventory() {
            Ok(()) => return ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("{error}");
                return ExitCode::from(1);
            }
        }
    }

    if args.len() == 2 && args[0] == "open-browser" {
        match provenance::open_browser(&args[1]) {
            Ok(()) => return ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("{error}");
                return ExitCode::from(1);
            }
        }
    }

    if args.len() == 3 && args[0] == "agent-pentest-prompt" {
        match agent::pentest_prompt(Path::new(&args[1]), &args[2]) {
            Ok(prompt) => {
                println!("{prompt}");
                return ExitCode::SUCCESS;
            }
            Err(error) => {
                eprintln!("{error}");
                return ExitCode::from(1);
            }
        }
    }

    if args.len() == 3 && args[0] == "agent-pentest-report" {
        match agent::run_pentest_report(Path::new(&args[1]), &args[2]) {
            Ok(report) => {
                println!("{report}");
                return ExitCode::SUCCESS;
            }
            Err(error) => {
                eprintln!("{error}");
                return ExitCode::from(1);
            }
        }
    }

    if args.len() == 3 && args[0] == "agent-pentest" {
        match agent::run_pentest(Path::new(&args[1]), &args[2]) {
            Ok(()) => return ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("{error}");
                return ExitCode::from(1);
            }
        }
    }

    if args.len() == 4 && args[0] == "agent-finding-prompt" {
        let index = match args[3].parse::<usize>() {
            Ok(index) => index,
            Err(error) => {
                eprintln!("invalid finding index: {error}");
                return ExitCode::from(2);
            }
        };
        match agent::finding_prompt(Path::new(&args[1]), &args[2], index) {
            Ok(prompt) => {
                println!("{prompt}");
                return ExitCode::SUCCESS;
            }
            Err(error) => {
                eprintln!("{error}");
                return ExitCode::from(1);
            }
        }
    }

    if args.len() == 4 && args[0] == "agent-finding" {
        let index = match args[3].parse::<usize>() {
            Ok(index) => index,
            Err(error) => {
                eprintln!("invalid finding index: {error}");
                return ExitCode::from(2);
            }
        };
        match agent::run_finding(Path::new(&args[1]), &args[2], index) {
            Ok(()) => return ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("{error}");
                return ExitCode::from(1);
            }
        }
    }

    if args.len() == 3 && args[0] == "lookup" {
        match packages::lookup(&args[1], &args[2], None) {
            Ok(value) => {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&value).unwrap_or_default()
                );
                return ExitCode::SUCCESS;
            }
            Err(error) => {
                eprintln!("{error}");
                return ExitCode::from(1);
            }
        }
    }

    if args.len() == 4 && args[0] == "lookup" {
        match packages::lookup(&args[1], &args[2], Some(&args[3])) {
            Ok(value) => {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&value).unwrap_or_default()
                );
                return ExitCode::SUCCESS;
            }
            Err(error) => {
                eprintln!("{error}");
                return ExitCode::from(1);
            }
        }
    }

    if args.len() == 2 && args[0] == "agent-prompt" {
        match packages::agent_prompt(&args[1]) {
            Ok(()) => return ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("{error}");
                return ExitCode::from(1);
            }
        }
    }

    if args.len() > 1 {
        eprintln!(
            "usage: nanoswarm [FILE] | nanoswarm stardate | nanoswarm parse-image-report FILE | \
nanoswarm write-image-report INPUT_JSON OUTPUT_JSON IMAGE | nanoswarm write-local-image-report IMAGES_DIR OUTPUT_JSON | \
nanoswarm scan-local-images REPORT_DIR | nanoswarm scan-all-views REPORT_DIR | nanoswarm list-cves FILE | nanoswarm cve-detail FILE INDEX | \
nanoswarm cve-detail-by-id FILE CVE | nanoswarm cve-live CVE | nanoswarm cve-detail-live FILE INDEX | \
nanoswarm verify-hotfix SECTION PACKAGE BEFORE_PACKAGES AFTER_PACKAGES TRACKER_JSON OSV_JSON NVD_JSON HOTFIX_VERSION OUTPUT_DIR | \
nanoswarm scan-hardening OUTPUT_JSON | \
nanoswarm match-package-advisories SECTION TRACKER_JSON OSV_JSON NVD_JSON OUTPUT_JSON | \
nanoswarm scan-arch-packages TRACKER_JSON OUTPUT_JSON | nanoswarm scan-omarchy-packages TRACKER_JSON OUTPUT_JSON | \
nanoswarm kernel-view-scan REPORT_DIR | nanoswarm package-status REPORT_JSON | nanoswarm dashboard-status REPORT_DIR | \
nanoswarm write-actionable-report INPUT_REPORT... OUTPUT_JSON | nanoswarm lookup PACKAGE VERSION [CVE] | nanoswarm inventory | nanoswarm agent-pentest-prompt REPORT_JSON SECTION | nanoswarm agent-pentest REPORT_JSON SECTION | nanoswarm agent-pentest-report REPORT_JSON SECTION | nanoswarm agent-finding-prompt REPORT_JSON SECTION INDEX | nanoswarm agent-finding REPORT_JSON SECTION INDEX | nanoswarm agent-prompt PROMPT | nanoswarm open-browser HTTPS_URL"
        );
        return ExitCode::from(2);
    }

    let input = if let Some(path) = args.first() {
        fs::read_to_string(path).map_err(|error| format!("could not read {path}: {error}"))
    } else {
        let mut input = String::new();
        io::stdin()
            .read_to_string(&mut input)
            .map_err(|error| format!("could not read stdin: {error}"))
            .map(|_| input)
    };

    let input = match input {
        Ok(input) => input,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::from(1);
        }
    };

    let vulnerabilities = match parse_input(&input) {
        Ok(vulnerabilities) => vulnerabilities,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::from(1);
        }
    };

    let vulnerabilities = triage(vulnerabilities);
    if vulnerabilities.is_empty() {
        println!("No vulnerabilities found.");
        return ExitCode::SUCCESS;
    }

    for vulnerability in vulnerabilities {
        println!("{}|{}", vulnerability.severity.label(), vulnerability.name);
    }

    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::{
        Severity, civil_from_days, days_from_civil, parse_input, stardate_from_unix, triage,
    };

    fn unix_from_civil(year: i64, month: u32, day: u32, seconds_of_day: i64) -> i64 {
        days_from_civil(year, month, day) * 86_400 + seconds_of_day
    }

    #[test]
    fn triage_sorts_by_severity_then_name() {
        let input = "z|low\na|critical\nb|high\na|high\n";
        let vulnerabilities = triage(parse_input(input).unwrap());
        let rows: Vec<String> = vulnerabilities
            .iter()
            .map(|vulnerability| {
                format!("{}|{}", vulnerability.severity.label(), vulnerability.name)
            })
            .collect();

        assert_eq!(rows, vec!["critical|a", "high|a", "high|b", "low|z"]);
    }

    #[test]
    fn rejects_invalid_lines() {
        assert!(parse_input("missing-separator").is_err());
        assert!(parse_input("name|invalid").is_err());
        assert!(parse_input("name|unknown").is_ok());
    }

    #[test]
    fn ignores_blank_lines() {
        let vulnerabilities = parse_input("\n  \nname|low\n").unwrap();
        assert_eq!(vulnerabilities.len(), 1);
    }

    #[test]
    fn accepts_case_insensitive_severity() {
        let vulnerabilities = parse_input("package|HIGH\n").unwrap();
        assert_eq!(vulnerabilities[0].severity, Severity::High);
    }

    #[test]
    fn benchmark_parse_input() {
        let input = (0..1000)
            .map(|index| format!("package-{index}|high\n"))
            .collect::<String>();
        let start = std::time::Instant::now();
        let vulnerabilities = parse_input(&input).unwrap();
        let elapsed = start.elapsed();
        assert_eq!(vulnerabilities.len(), 1000);
        println!("parsed 1000 lines in {elapsed:?}");
    }

    #[test]
    fn civil_calendar_round_trip() {
        for (year, month, day) in [(1970, 1, 1), (2024, 2, 29), (2026, 12, 31)] {
            let days = days_from_civil(year, month, day);
            assert_eq!(civil_from_days(days), (year, month, day));
        }
    }

    #[test]
    fn stardate_anchors_tng_first_season() {
        let stardate = stardate_from_unix(unix_from_civil(2024, 1, 1, 0));
        assert!((stardate - 41_000.0).abs() < 1e-9);
    }

    #[test]
    fn next_day_in_non_leap_year() {
        let first = stardate_from_unix(unix_from_civil(2026, 1, 1, 0));
        let next = stardate_from_unix(unix_from_civil(2026, 1, 2, 0));
        assert!((next - first - 1000.0 / 365.0).abs() < 1e-9);
    }

    #[test]
    fn next_day_in_leap_year() {
        let first = stardate_from_unix(unix_from_civil(2024, 1, 1, 0));
        let next = stardate_from_unix(unix_from_civil(2024, 1, 2, 0));
        assert!((next - first - 1000.0 / 366.0).abs() < 1e-9);
    }

    #[test]
    fn year_boundary_is_continuous() {
        let last_second = stardate_from_unix(unix_from_civil(2026, 12, 31, 86_399));
        let next_year = stardate_from_unix(unix_from_civil(2027, 1, 1, 0));
        assert!((next_year - 44_000.0).abs() < 1e-9);
        assert!(last_second < next_year);
        assert!((next_year - last_second) < 0.001);
    }
}
