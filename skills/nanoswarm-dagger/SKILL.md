---
name: nanoswarm-dagger
description: Use when running NanoSwarm tests, linting, Omarchy validation, packaging, and installation through Dagger.
---

# NanoSwarm Dagger workflow

- All Makefile stages are defined in the Rust Dagger SDK pipeline at `rust/dagger-pipeline` and invoked through `dagger run`; do not call stage commands directly in the Makefile.
- QML runtime actions must invoke the installed Rust CLI directly; Make targets are for development and test validation only.
- QML and hook Rust application runtime actions invoke the installed pinned `nanoswarm` CLI directly; the Rust application invokes its Omarchy fallback CLI directly; runtime fallback CLI calls are direct. Make/Dagger is only for Rust tests, linting, CI, packaging, installation, and plugin validation. Containerized Dagger stages use digest-pinned Wolfi-based Chainguard images with pinned CLIs; host-only validation and integration tests remain direct and never execute the `nanoswarm` application through Make/Dagger.
- Run `make dagger-version-check` before stages to verify the Dagger CLI and pinned SDK versions.
- Run `make test` and `make lint` before packaging.
- Run `make omarchy-plugin-validation` to validate the manifest and render the plugin preview.
- Run `make package` to verify the Rust package.
- Run `make install INSTALL_ROOT=/path/to/install/root` to verify installation into a chosen root.
- Run `make plugin-test` before creating or updating a PR: completely remove/reinstall and enable the plugin, validate the installed plugin, render it with forced-offscreen `omarchy agent look plugin`, and verify it is enabled with `omarchy plugin list --json`. Unit/source checks or an on-screen preview do not replace this integration test.
- For every PR, run the complete suite: `make test`, `make lint`, `make omarchy-plugin-validation`, `make package`, `make install INSTALL_ROOT=/path/to/install/root`, `make plugin-test`, and `make hook-check`.
- Bump the patch version by `0.0.1` in both `rust/Cargo.toml` and `manifest.json` for each PR.
- Do not push directly to `main` or merge without user approval.
- For PR metadata, follow `skills/nanoswarm-pr/SKILL.md` and run `hooks/pr-close-check.sh` before creating or updating the PR.
