Feature: NanoSwarm PR #11 acceptance criteria
  As a NanoSwarm maintainer
  I want every acceptance criterion to have a test
  So that the PR is verified

  @serial
  Scenario: Made-up Trivy JSON is parsed and sorted
    Given made-up Trivy JSON
    When the JSON is parsed and sorted
    Then image, package, CVE, severity, fixed version, and source are preserved

  @serial
  Scenario: CLI prints made-up image findings
    Given a made-up image report file
    When `nanoswarm parse-image-report` is run
    Then findings are printed in severity order

  @serial
  Scenario: Dagger validation pipeline never executes application scans
    Given the Dagger validation pipeline
    When the pipeline and Makefile are read
    Then application scan stages and Make scan targets are absent while Rust report tests remain

  @serial
  Scenario: Report destination is outside the plugin watch directory
    Given the plugin report directory
    When the Makefile is read
    Then the default report directory is `~/.local/share/nanoswarm/reports`, outside `~/.config/omarchy/plugins`

  @serial
  Scenario: Direct CLI image scanning is configured
    Given the direct installed NanoSwarm CLI
    When the README is read
    Then the direct scan command and user data report path are documented

  @serial
  Scenario: Docker section displays local CVE report
    Given the mounted NanoSwarm reports folder
    When the Docker images section is selected
    Then `docker-cve-report.json` is displayed in a clickable full-screen detail window; Escape closes it, and the clicked finding shows readable package, severity, fix, and NVD text instead of raw JSON.
