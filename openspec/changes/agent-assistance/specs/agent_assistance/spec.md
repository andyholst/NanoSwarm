# Agent-assisted vulnerability explanation

## Feature Description
Let users explicitly invoke the Omarchy default agent from a selected vulnerability finding to explain impact and remediation without automatic changes or external submissions.

## Motivation
Issue #22 requires actionable, exact prompts rather than raw CVE rows or generic agent requests.

## Proposed Solution
Add `nanoswarm agent-finding-prompt REPORT_JSON SECTION INDEX` for safe prompt generation and `nanoswarm agent-finding REPORT_JSON SECTION INDEX` for explicit runtime invocation. Generate the prompt from the original normalized row with artifact/layer, installed version, CVE/advisory, severity, fixed version, source, report path, provenance, upstream links, and contribution channel; unknown fields remain `unknown`. Extend the existing Omarchy hook with an explicit finding mode while preserving direct CLI boundaries. Register `agent_assistance_gherkin` in Cargo and the Dagger pipeline and keep #9 approval and #14 rescan controls explicit.

Test mapping: `rust/tests/agent_assistance_gherkin.rs`, agent unit tests, hotfix tests, and `hooks/pr-preflight.sh`.

### Scenario: Agent invocation is explicit and read-only.
Given agent runtime sources
When runtime sources are read
Then agent invocation is explicit and read-only.

### Scenario: The prompt contains exact finding metadata.
Given made-up finding report
When `nanoswarm agent-finding-prompt` is run
Then the prompt contains exact artifact, layer, version, CVE, severity, fixed version, source, report path, provenance, links, and contribution channel.

### Scenario: Unknown provenance and contribution metadata are explicit.
Given unknown finding report
When `nanoswarm agent-finding-prompt` is run
Then unknown provenance and contribution metadata are stated explicitly.

### Scenario: The agent explains impact and remediation without unrelated modifications.
Given agent runtime sources
When runtime sources are read
Then the agent is instructed to explain impact and remediation without modifying unrelated files.

### Scenario: External submissions follow explicit per-report approval under #9.
Given agent runtime sources
When runtime sources are read
Then external submissions require explicit per-report approval under #9.

### Scenario: Hotfix closure requires before/after rescan evidence under #14.
Given hotfix sources
When hotfix sources are read
Then hotfix closure requires before/after rescan evidence under #14.

### Scenario: QML and hook validation cover prompt generation and safety boundaries.
Given validation sources
When validation sources are read
Then QML, hook, prompt generation, provenance, and safety boundaries are covered.
