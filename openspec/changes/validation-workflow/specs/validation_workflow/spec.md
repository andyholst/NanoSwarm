# Validation workflow

## Feature Description
Add local Rust and Omarchy plugin validation checks for every repository change.

## Motivation
Changes must be validated with the same Dagger and Omarchy pipeline used for local setup and installation. GitHub Actions runners and workflows must never be run, and an unavailable check must not be claimed as passing.

## Proposed Solution
Run the complete suite through the Makefile and Rust Dagger SDK pipeline. Verify Dagger and SDK versions before stages, exact dependency and image pins, a single patch increment, OpenSpec/Gherkin mapping, installation, plugin testing, and hooks. Use `qmllint` when available and otherwise state that it was not run while using `omarchy agent look plugin`.

Test mapping: `rust/tests/validation_workflow_gherkin.rs`, `Makefile`, `hooks/`, and `rust/dagger-pipeline/src/main.rs`.

### Scenario: Dagger CLI and SDK pins are verified before stages
Given the validation pipeline and Makefile
When the validation sources are read
Then Dagger and SDK version checks precede every validation stage

### Scenario: Rust tests and lint run through the Dagger pipeline
Given the validation pipeline and Makefile
When the validation sources are read
Then every registered Gherkin target runs through the Dagger pipeline

### Scenario: Omarchy validation validates the manifest and renders the preview
Given the validation pipeline and Makefile
When the validation sources are read
Then plugin validation and preview rendering are validation stages

### Scenario: Package validation verifies the Rust package
Given the validation pipeline and Makefile
When the validation sources are read
Then the package stage verifies the Rust package

### Scenario: Installation verifies installation into a chosen root
Given the validation pipeline and Makefile
When the validation sources are read
Then the install stage exports into the chosen installation root

### Scenario: Plugin testing removes and reinstalls, enables, validates, renders, and lists the plugin
Given the validation pipeline and Makefile
When the validation sources are read
Then plugin-test performs the complete Omarchy lifecycle

### Scenario: Hook checking validates the Omarchy hook scripts
Given the validation pipeline and Makefile
When the validation sources are read
Then hook-check validates the hook scripts in the pinned Wolfi image

### Scenario: PR preflight checks mapping and the complete suite against latest origin/main
Given the validation pipeline and Makefile
When the validation sources are read
Then PR preflight fetches latest origin/main, checks mapping and version increment, runs the complete suite, and checks the diff

### Scenario: Every acceptance criterion is mapped to a concrete test or validation stage
Given the validation pipeline and Makefile
When the validation sources are read
Then the dedicated spec, feature, and registered Cucumber target cover the workflow

### Scenario: The qmllint fallback states the omission
Given the validation pipeline and Makefile
When the validation sources are read
Then qmllint fallback is explicit and documented

### Scenario: No GitHub Actions runners or workflows are run
Given the validation pipeline and Makefile
When the validation sources are read
Then GitHub Actions workflows are absent and prohibited
