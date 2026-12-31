# Package inventory

## Feature Description
Expose direct installed-package inventory with Omarchy packages before Arch packages.

## Motivation
Vulnerability matching depends on knowing installed packages, their versions, sources, and whether coverage or metadata is unavailable.

## Proposed Solution
Read Omarchy plugin manifests and Arch pacman `desc` files directly in Rust. Combine Omarchy packages before Arch packages, deduplicate by source and name, and normalize each entry with package, installed version, source, and an explicit `uncovered` or `unavailable` status. Include Arch uncovered packages in normalized reports. Expose the combined inventory through the direct `nanoswarm inventory` CLI command and test made-up Omarchy and Arch fixtures.

Test mapping: `rust/tests/package_inventory_gherkin.rs`, `rust/src/inventory.rs`, `rust/src/packages.rs`, and `Panel.qml`.

### Scenario: Omarchy and Arch package metadata is enumerated directly in Rust
Given installed package metadata and validation sources
When the sources are read
Then Omarchy and Arch package metadata is enumerated directly in Rust

### Scenario: Omarchy packages are placed before Arch packages in inventory and UI sections
Given installed package metadata and validation sources
When the sources are read
Then Omarchy packages are placed before Arch packages in inventory and UI sections

### Scenario: Inventory reports include package version and explicit uncovered or unavailable status
Given installed package metadata and validation sources
When the sources are read
Then Inventory reports include package version and explicit uncovered or unavailable status

### Scenario: Made-up Omarchy and Arch fixtures verify inventory ordering and uncovered status
Given installed package metadata and validation sources
When the sources are read
Then Made-up Omarchy and Arch fixtures verify inventory ordering and uncovered status
