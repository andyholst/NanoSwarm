Feature: NanoSwarm issue #7 installed package inventory
  As a NanoSwarm maintainer
  I want direct installed-package inventory with Omarchy packages first
  So that vulnerability matching has explicit package versions and coverage status

  @serial
  Scenario: Omarchy and Arch package metadata is enumerated directly in Rust
    Given installed package metadata and validation sources
    When the sources are read
    Then Omarchy and Arch package metadata is enumerated directly in Rust

  @serial
  Scenario: Omarchy packages are placed before Arch packages in inventory and UI sections
    Given installed package metadata and validation sources
    When the sources are read
    Then Omarchy packages are placed before Arch packages in inventory and UI sections

  @serial
  Scenario: Inventory reports include package version and explicit uncovered or unavailable status
    Given installed package metadata and validation sources
    When the sources are read
    Then Inventory reports include package version and explicit uncovered or unavailable status

  @serial
  Scenario: Made-up Omarchy and Arch fixtures verify inventory ordering and uncovered status
    Given installed package metadata and validation sources
    When the sources are read
    Then Made-up Omarchy and Arch fixtures verify inventory ordering and uncovered status
