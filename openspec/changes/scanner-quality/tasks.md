# Cross-cutting scanner quality and safety tasks

- [x] `cargo test`, `cargo clippy -- -D warnings`, and `cargo fmt --check` pass. — hooks/pr-preflight.sh rc=0.
- [x] Tests cover the scanner modules and fixtures tracked in #7/#8/#12/#13/#14/#15. — cargo test --locked --manifest-path rust/Cargo.toml --test scanner_quality_gherkin rc=0.
- [x] Scanning logic is read-only and does not execute untrusted package content. — cargo test --locked --manifest-path rust/Cargo.toml --bin nanoswarm kernel::tests:: rc=0.
- [x] Rust code and tests are documented, clean, consistently named, reusable, and keep each `.rs` file at most 1000 lines. — hooks/rust-style-check.sh rc=0.
- [x] CI and local validation follow #5. — hooks/pr-preflight.sh rc=0.
