# Dependency and CLI pin acceptance tasks

- [x] Every direct Rust dependency has an exact `=version` pin and a committed `Cargo.lock` — cargo test --locked --manifest-path rust/Cargo.toml --test dependency_pins_gherkin rc=0.
- [x] Rust libraries are preferred whenever a suitable library exists — cargo test --locked --manifest-path rust/Cargo.toml --test runtime_fallback_cli rc=0.
- [x] Those runtime CLI calls are direct and are not executed through Make or Dagger — cargo test --locked --manifest-path rust/Cargo.toml --test runtime_boundary_gherkin rc=0.
- [x] Every CLI binary invoked by the Rust application is pinned to the same immutable version tag or digest — cargo test --locked --manifest-path rust/Cargo.toml --test runtime_fallback_cli rc=0.
- [x] No mutable tags, floating branches, remote git execution, or unpinned `cargo install --git` is allowed — hooks/rust-pin-check.sh rc=0.
- [x] Make and Dagger are used only for tests, linting, CI, packaging, installation, and plugin validation — make test rc=0.
- [x] `hooks/rust-pin-check.sh` and `make dagger-version-check` verify dependency pins — hooks/rust-pin-check.sh rc=0.
- [x] Tests cover missing pins, mutable tags, lockfile drift, direct CLI fallback behavior, pinned CLI invocation, and Wolfi-based Dagger images — cargo test --locked --manifest-path rust/Cargo.toml --test dependency_pins_gherkin rc=0.
- [x] Application runtime obeys #25 — cargo test --locked --manifest-path rust/Cargo.toml --test runtime_boundary_gherkin rc=0.
