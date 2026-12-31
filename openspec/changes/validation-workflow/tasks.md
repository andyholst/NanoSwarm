# Validation workflow tasks

- [x] Dagger CLI and SDK pins are verified before stages — make dagger-version-check rc=0.
- [x] Rust tests and lint run through the Dagger pipeline — hooks/pr-preflight.sh rc=0.
- [x] Omarchy validation validates the manifest and renders the preview — make omarchy-plugin-validation rc=0.
- [x] Package validation verifies the Rust package — make package rc=0.
- [x] Installation verifies installation into a chosen root — make install INSTALL_ROOT=/tmp/nanoswarm-install rc=0.
- [x] Plugin testing removes and reinstalls, enables, validates, renders, and lists the plugin — make plugin-test rc=0.
- [x] Hook checking validates the Omarchy hook scripts — make hook-check rc=0.
- [x] PR preflight checks mapping and the complete suite against latest origin/main — hooks/pr-preflight.sh rc=0.
- [x] Every acceptance criterion is mapped to a concrete test or validation stage — cargo test --locked --manifest-path rust/Cargo.toml --test validation_workflow_gherkin rc=0.
- [x] The qmllint fallback states the omission — make lint rc=0.
- [x] No GitHub Actions runners or workflows are run — cargo test --locked --manifest-path rust/Cargo.toml --test validation_workflow_gherkin rc=0.
