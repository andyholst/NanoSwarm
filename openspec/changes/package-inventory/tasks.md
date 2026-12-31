# Package inventory tasks

- [x] Omarchy and Arch package metadata is enumerated directly in Rust — cargo test --locked --manifest-path rust/Cargo.toml --bin nanoswarm packages::tests:: rc=0.
- [x] Omarchy packages are placed before Arch packages in inventory and UI sections — cargo test --locked --manifest-path rust/Cargo.toml --bin nanoswarm inventory::tests::omarchy_first_inventory_and_uncovered_status rc=0.
- [x] Inventory reports include package version and explicit uncovered or unavailable status — cargo test --locked --manifest-path rust/Cargo.toml --test package_inventory_gherkin rc=0.
- [x] Made-up Omarchy and Arch fixtures verify inventory ordering and uncovered status — cargo test --locked --manifest-path rust/Cargo.toml --bin nanoswarm inventory::tests::omarchy_first_inventory_and_uncovered_status rc=0.
