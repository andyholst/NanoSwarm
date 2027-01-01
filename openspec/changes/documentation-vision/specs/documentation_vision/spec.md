# Documentation hierarchy and vision

## Feature Description
Maintain NanoSwarm Markdown documentation with consistent `#`, `##`, and `###` sections, explicit cross-references, and a clear vision and rationale for the plugin.

## Motivation
Issue #40 requires documentation to stay synchronized with behavior and validation, rather than serving as a one-time prose update.

## Proposed Solution
Update `README.md` and `vision.md` with a documentation map, source/command/test references, explicit plugin necessity, and a continuous maintenance rule. Register a dedicated `documentation_vision_gherkin` target in Cargo and the Dagger pipeline so the complete preflight checks the documentation contract. Do not run GitHub Actions runners or workflows.

Test mapping: `rust/tests/documentation_vision_gherkin.rs` and the complete `hooks/pr-preflight.sh` validation suite.

### Scenario: Markdown documentation uses consistent #, ##, and ### hierarchy.
Given documentation sources
When the sources are read
Then Markdown documentation uses consistent #, ##, and ### hierarchy.

### Scenario: Sections cross-reference relevant issues, source files, commands, and tests.
Given documentation sources
When the sources are read
Then Sections cross-reference relevant issues, source files, commands, and tests.

### Scenario: The vision and rationale for having the plugin are explicit.
Given documentation sources
When the sources are read
Then The vision and rationale for having the plugin are explicit.

### Scenario: Documentation is updated when corresponding behavior or validation changes.
Given documentation sources
When the sources are read
Then Documentation is updated when corresponding behavior or validation changes.

### Scenario: No GitHub Actions runner or workflow is run.
Given documentation sources
When the sources are read
Then No GitHub Actions runner or workflow is run.
