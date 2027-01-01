# Aggregated guard icon tasks

- [x] Aggregate normalized reports into one critical/high/uncovered/unavailable summary. — cargo test --locked --manifest-path rust/Cargo.toml guard::tests::rc=0.
- [x] Select red for critical, yellow for high-only, green for complete clean coverage, and neutral unavailable. — cargo test --locked --manifest-path rust/Cargo.toml guard::tests::rc=0.
- [x] Render a plain-text guard glyph with translated tooltip and aggregated color. — make omarchy-plugin-validation rc=0.
- [x] Keep the guard action read-only and invoke the pinned CLI directly. — cargo test --locked --manifest-path rust/Cargo.toml --test guard_icon_gherkin rc=0.
- [x] Cover aggregation, colors, and unavailable states with Rust and QML validation. — hooks/pr-preflight.sh rc=0.
