# Per-view scanner buttons

## Feature Description
Add explicit read-only scan buttons to the Omarchy/AUR, Arch, and kernel package views.

## Motivation
Issue #38 requires direct per-view scan actions. The current dashboard only exposes a Docker image scan button.

## Proposed Solution
Add QML buttons that invoke the installed pinned `nanoswarm` CLI directly. Reuse the existing Omarchy and Arch package scans and add a kernel-view command that reuses kernel inventory and scanning. Add a `package-status` command to distinguish vulnerable, uncovered, unavailable, and no-known-vulnerability results. No Docker image or Make/Dagger application runtime is required.

Test mapping: `rust/tests/scanner_buttons_gherkin.rs`, `view_status` unit tests, and Omarchy plugin validation/rendering.

### Scenario: The Omarchy/AUR package view exposes an explicit read-only scan button.
Given scanner button sources
When the sources are read
Then The Omarchy/AUR package view exposes an explicit read-only scan button.

### Scenario: The Arch package view exposes an explicit read-only scan button.
Given scanner button sources
When the sources are read
Then The Arch package view exposes an explicit read-only scan button.

### Scenario: The kernel view exposes an explicit read-only scan button.
Given scanner button sources
When the sources are read
Then The kernel view exposes an explicit read-only scan button.

### Scenario: Each button invokes the pinned nanoswarm CLI directly and does not require Docker images or Make/Dagger application runtime.
Given scanner button sources
When the sources are read
Then Each button invokes the pinned nanoswarm CLI directly and does not require Docker images or Make/Dagger application runtime.

### Scenario: Scan results distinguish vulnerable, uncovered, unavailable, and no-known-vulnerability states.
Given scanner button sources
When the sources are read
Then Scan results distinguish vulnerable, uncovered, unavailable, and no-known-vulnerability states.

### Scenario: QML validation and Rust tests cover button actions, CLI boundaries, and explicit statuses.
Given scanner button sources
When the sources are read
Then QML validation and Rust tests cover button actions, CLI boundaries, and explicit statuses.
