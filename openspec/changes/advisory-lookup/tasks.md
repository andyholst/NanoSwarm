# Advisory lookup tasks

- [x] Lookup classifies found, no-match, and unknown metadata. — cargo test --locked --manifest-path rust/Cargo.toml --bin nanoswarm packages::tests::lookup_classification_permutations rc=0.
- [x] Invalid lookup input fails before any network access. — cargo test --locked --manifest-path rust/Cargo.toml --bin nanoswarm packages::tests::lookup_input_validation_permutations rc=0 and cargo test --locked --manifest-path rust/Cargo.toml --test cli lookup rc=0.
- [x] Unavailable lookups never fabricate findings or claim safety. — cargo test --locked --manifest-path rust/Cargo.toml --bin nanoswarm packages::tests::unavailable_lookup_is_explicit rc=0.
- [x] Agent prompts analyze uncovered packages without inferring safety. — cargo test --locked --manifest-path rust/Cargo.toml --bin nanoswarm agent::tests::pentest_prompt_eval_missing_cve_is_not_safe rc=0.
