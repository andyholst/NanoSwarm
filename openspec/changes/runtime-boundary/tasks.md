# Runtime boundary acceptance tasks

- [x] QML and hook runtime actions invoke the installed pinned Rust application CLI directly — cargo test --locked --manifest-path rust/Cargo.toml --test runtime_boundary_gherkin rc=0.
- [x] The Rust application may invoke pinned fallback CLI binaries directly at runtime when no Rust library exists — cargo test --locked --manifest-path rust/Cargo.toml --test runtime_fallback_cli rc=0.
- [x] Those runtime CLI calls are direct and are not executed through Make or Dagger — cargo test --locked --manifest-path rust/Cargo.toml --test runtime_boundary_gherkin rc=0.
- [x] No Make target or Dagger engine stage executes nanoswarm application runtime commands — cargo test --locked --manifest-path rust/Cargo.toml --test runtime_boundary_gherkin rc=0.
- [x] The existing Make scan targets are removed or refactored so they cannot invoke the Rust application through Dagger — cargo test --locked --manifest-path rust/Cargo.toml --test runtime_boundary_gherkin rc=0.
- [x] Direct CLI runtime commands and fallback CLI integration are documented for users — cargo test --locked --manifest-path rust/Cargo.toml --test runtime_boundary_gherkin rc=0.
- [x] make test runs tests and validation of the application only and does not invoke make scan or application runtime — make test rc=0.
- [x] Make/Dagger test and CI validation stages run in digest-pinned Wolfi images with pinned CLIs — hooks/rust-pin-check.sh rc=0; make hook-check rc=0.
- [x] Tests verify direct runtime execution and fallback CLI integration work, while Make/Dagger runtime execution is rejected or absent — nanoswarm stardate rc=0 and cargo test --locked --manifest-path rust/Cargo.toml --test runtime_fallback_cli rc=0.
- [x] No second Quickshell process or Dagger-based application runtime path is introduced — cargo test --locked --manifest-path rust/Cargo.toml --test runtime_boundary_gherkin rc=0.
