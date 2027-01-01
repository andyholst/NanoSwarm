# Agent-assisted vulnerability explanation tasks

- [x] Invoke the Omarchy agent only through an explicit read-only selected-finding action.
- [x] Include exact artifact/layer, version, CVE/advisory, severity, fixed version, source, report path, provenance, links, and contribution channel in prompts.
- [x] State unknown provenance and contribution metadata explicitly.
- [x] Instruct the agent to explain impact and remediation without modifying unrelated files.
- [x] Require explicit per-report approval for external submissions under #9.
- [x] Require before/after rescan evidence for hotfix closure under #14.
- [x] Cover QML, hook, prompt generation, provenance, and safety boundaries with dedicated validation.
