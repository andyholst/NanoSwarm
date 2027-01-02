# Agent behavior for NanoSwarm

## Scope and runtime

NanoSwarm is an Omarchy 4.5/4.6+ shell plugin with a Rust backend. Use `skills/omarchy-plugin/SKILL.md` and `skills/nanoswarm-dagger/SKILL.md` as the repository's agent skills. Treat the installed Omarchy runtime as the compatibility authority. Inspect `$OMARCHY_PATH/docs/omarchy-shell.md` when present, `$OMARCHY_PATH/shell/Ui/PluginBarApi.qml`, and the closest built-in plugin before writing code. Never modify packaged files under `$OMARCHY_PATH`.

## Required plugin structure

- Keep `manifest.json`, `README.md`, `LICENSE`, and a root preview image at the repository root. Do not use symlinks.
- The plugin kind is `bar-widget`; the plugin ID is `io.github.andyholst.nanoswarm`.
- Use manifest `schemaVersion: 1`, a unique lowercase namespaced ID such as `io.github.andyholst.nanoswarm`, author, description, SPDX license, kinds, and entry points.
- The Omarchy shell UI must be QML. Rust may provide the backend, CLI, and tooling, but cannot replace the QML shell UI.
- Use Qt 6.12-safe imports such as `import qs.Commons as Commons`, qualified `Commons.Color`, `Style.space()`, `Style.font.*`, and `root.barForeground`.
- Support horizontal/vertical and transparent bars where applicable. Use a valid `barWidget.defaultSection` and the capability-scoped `PluginBarApi` facade.
- Do not rely on raw host-Bar/Shell internals, other plugins' services, or authentication services. Do not start a second Quickshell process.
- Ship flat JSON `i18n/` catalogs and use `Commons.Translations`. Render plugin-owned dynamic text as plain text.

## Security baseline

- Never use curl/wget pipe-to-shell, unpinned `cargo install --git`, remote git execution, wildcard NOPASSWD sudoers rules, or `/tmp` PID files for privileged control.
- Treat network, file, IPC, settings, and command output as untrusted. Bound downloaded data and use explicit HTTPS sources with timeouts and size limits.
- Do not file maintainer issues or other external reports without explicit per-report user confirmation.

## Agent integration hooks

- Keep Omarchy hook scripts in `hooks/` and use `make hook-check` and `make hook-install`.
- A hook may invoke the Omarchy default agent only when the hook is explicitly run; never start an agent automatically.
- Never file maintainer issues automatically or publicly without per-report user confirmation.

## Runtime boundaries

- The Rust application itself must never run through Make or the Dagger engine. QML and hook Rust application runtime actions invoke the installed pinned `nanoswarm` CLI directly; the Rust application invokes its Omarchy fallback CLI directly; runtime fallback CLI calls are direct.
- Make/Dagger is only for Rust tests, linting, CI, packaging, installation, and plugin validation. Containerized Dagger stages use digest-pinned Wolfi-based Chainguard images with pinned CLIs; host-only validation and integration tests remain direct and never execute the `nanoswarm` application through Make/Dagger. Existing Make scan targets that invoke the Rust application through Dagger are noncompliant and must be removed or refactored under #25.

## Validation before commit or PR

- Before creating or updating a PR, and after every commit intended for that PR, run `make plugin-test` from the issue worktree. It must completely remove, reinstall, and enable `io.github.andyholst.nanoswarm`; validate the installed plugin; render its real QML with `omarchy agent look plugin` forced offscreen; and verify that `omarchy plugin list --json` reports the plugin enabled. Unit/source checks or an on-screen preview are not sufficient.
- The preview-only path must skip layer-shell panels because Omarchy cannot instantiate them offscreen; the real shell must still load `Panel.qml` normally.
- Every complete plugin reinstall must install the matching CLI with `cargo install --locked --path <plugin-dir>/rust --root "$HOME/.local"` before plugin validation. Both `make plugin-reinstall` and `make plugin-test` must then execute `nanoswarm dashboard-status` and assert exit status, stdout, stderr, and parsed JSON; a Cargo test binary or exit status alone is not enough.
- The committed `tests/gui-buttons/shell.qml` harness must exercise all six per-view buttons and the global scan button in the active Hyprland session. `hooks/gui-button-test.sh` and its Rust Gherkin target must assert each clicked command's stdout, stderr, and exit status, including failure output.

For every PR, run the complete suite rather than only the tests touched by the change:

```sh
make dagger-version-check
make test
make lint
make omarchy-plugin-validation
make package
make install INSTALL_ROOT=/path/to/install/root
make plugin-test
make hook-check
```

`make plugin-test` installs the matching CLI, removes and reinstalls the plugin, enables it, validates the installed plugin, renders it headlessly, verifies the real dashboard JSON, and verifies with `omarchy plugin list --json` that it is enabled. The GUI button harness is run by its dedicated Gherkin target in an active Hyprland session. Every target invokes `dagger run` to execute the Rust pipeline; do not bypass Dagger by calling Cargo or Omarchy directly in the Makefile. All Makefile stages are defined in the Rust Dagger SDK pipeline at `rust/dagger-pipeline` and invoked through `dagger run`; the Makefile does not call stage commands directly. Rust coverage includes unit tests in `rust/src/main.rs` and CLI integration tests in `rust/tests/cli.rs`. Omarchy coverage includes plugin validation, headless preview rendering, installation, enablement, and plugin listing.

`make dagger-version-check` verifies the expected Dagger CLI version and the pinned `dagger-sdk` version before any stage runs. Use exactly one `0.0.1` patch increment per PR, not per commit; a new package whose files are absent from upstream `main` starts at `0.0.1`. Update both `rust/Cargo.toml` and `manifest.json`. Let Cargo update `rust/Cargo.lock`. If `qmllint` is unavailable, the lint target uses `omarchy agent look plugin`; state plainly that `qmllint` was not run. Never claim a check that was not run. Keep changes on a branch and open a PR; do not push directly to `main` or merge without user approval.

## PR commits, OpenSpec, and Gherkin

- Squash PR commits into coherent, atomic commits before pushing. Do not push directly to `main` or merge without user approval.
- Use OpenSpec for issue plans. Each PR change must have an OpenSpec change under `openspec/changes/` that mirrors the GitHub issue acceptance criteria.
- Every acceptance criterion must be tested. Map each criterion to a Gherkin scenario in `features/*.feature` and to a concrete test or validation stage.
- OpenSpec specs and feature files contain `Given`, `When`, and `Then` steps that mirror each other.
- Each OpenSpec `spec.md` must map to exactly one `features/<spec>.feature` and one dedicated Rust Cucumber target `rust/tests/<spec>_gherkin.rs`, registered in `rust/Cargo.toml`. Do not share test files between specs or use a generic `gherkin.rs`.
- `hooks/openspec-gherkin-check.sh` enforces this mapping; `hooks/pr-preflight.sh` runs it before the full suite.
- Plugin UI acceptance criteria may invoke Omarchy validation stages from the Cucumber steps or through the corresponding Make targets.
- Do not mark an acceptance criterion tested until its mapped test or validation stage has actually run and passed.
- Before updating or creating a PR, run `make pr-preflight` or `hooks/pr-preflight.sh`. The hook fetches the latest `origin/main`, diffs against it, and runs the full suite through Make and the Rust Dagger pipeline.
- Squash each PR into one atomic commit. Use exactly one literal `closes #N` in the commit message and exactly one in the PR body. Do not add a separate `Issue #N` line, repeat `#N` in the PR title, or add a full issue URL to the PR body. Run `hooks/pr-close-check.sh <pr-title> <pr-body-file>` before creating or updating the PR.
- Before starting work in a new worktree, fetch the upstream remote and pull or rebase onto the latest upstream `main`; never start from a stale branch.
- After a PR is merged, fetch and rebase or fast-forward the local `main` onto the latest upstream `main`. From that updated main worktree, run `make plugin-test` for a complete CLI/plugin reinstall and enablement validation, and run `make test`, including the registered `agent_pentest_gherkin` target, to exercise pentest prompt generation and direct CLI failure paths. Then clean up the related worktree and merged local branch; preserve unrelated worktrees. Never start an agent-assisted pentest automatically. After a PR is merged, clean up its related worktree and any merged local branch after fetching or pulling the latest upstream `main`; do not leave stale worktrees behind.

## Issue completion and delivery

- Complete one issue at a time in a separate worktree. After its required tests and validation pass, squash the work into one atomic commit, push the issue branch to the verified repository remote, and create or update a PR related to that issue before ending the task.
- Do not end with only local changes. Never push directly to `main` or merge without explicit user approval, and never run GitHub Actions runners or workflows.

## Rust code standards

- All Rust code and tests must have module documentation and clear function/type documentation.
- Follow clean design patterns, reuse common functions and generics, use snake_case for functions/models, lowercase hyphenated package names, and dedicated test-target names.
- Keep every `.rs` file at most 1000 lines; split modules when needed.
- Pin every direct Rust dependency with an exact `=version` in `Cargo.toml` and commit `Cargo.lock`; pin all Dagger engine images by `sha256` digest.
- Containerized Dagger stages use digest-pinned Wolfi-based Chainguard images with pinned CLIs; host-only validation and integration tests remain direct and never execute the `nanoswarm` application through Make/Dagger.
- `hooks/rust-pin-check.sh` enforces exact pins and runs from `hooks/pr-preflight.sh`.
- `hooks/rust-style-check.sh` enforces the line limit and module documentation and runs from `hooks/pr-preflight.sh`.

## Rust refactoring standards

- Document Rust code and tests; reuse common helpers and generics.
- Benchmark performance changes before and after refactoring.
- Never run GitHub Actions runners or workflows at any time.
