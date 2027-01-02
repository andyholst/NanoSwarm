# Package dashboard bounds tasks

- [x] Large sections are capped at 256 entries with truncated/shown/total_entries and preserved totals. — cargo test --locked --manifest-path rust/Cargo.toml --bin nanoswarm dashboard::tests::large_sections_are_capped_not_discarded rc=0.
- [x] Invalid CVE entries are quarantined individually and counted as unavailable. — cargo test --locked --manifest-path rust/Cargo.toml --bin nanoswarm dashboard::tests::invalid_cve_is_quarantined_not_fatal rc=0.
- [x] Zero findings with uncovered artifacts renders uncovered and incomplete. — cargo test --locked --manifest-path rust/Cargo.toml --bin nanoswarm dashboard::tests::zero_findings_with_uncovered_is_not_clean rc=0.
- [x] Long report paths are bounded to 256 characters and deterministic. — cargo test --locked --manifest-path rust/Cargo.toml --bin nanoswarm dashboard::tests::long_report_path_is_bounded_and_kept rc=0.
- [x] Permutation: all affected/uncovered/unavailable combinations keep status, completeness, and totals invariants. — cargo test --locked --manifest-path rust/Cargo.toml --bin nanoswarm dashboard::tests::status_permutations_keep_invariants rc=0.
- [x] Permutation: entry counts 0, 1, 255, 256, 257, 300, 512 keep shown/total/truncated invariants. — cargo test --locked --manifest-path rust/Cargo.toml --bin nanoswarm dashboard::tests::cap_permutations_keep_invariants rc=0.
- [x] Ports section reports truncated/shown/total_entries consistently with other sections. — cargo test --locked --manifest-path rust/Cargo.toml --bin nanoswarm dashboard::tests::ports_include_inventory_and_are_derived rc=0.
