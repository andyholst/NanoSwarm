# Kernel scanning tasks

- [x] Running kernel version and installed kernel packages are collected read-only. — cargo test --locked --manifest-path rust/Cargo.toml --bin nanoswarm kernel::tests::kernel_inventory_collects_kernel_packages_and_metadata rc=0.
- [x] Inventory includes kernel version/package and explicit uncovered or unavailable status. — cargo test --locked --manifest-path rust/Cargo.toml --bin nanoswarm kernel::tests::kernel_inventory_marks_unavailable_sources rc=0.
- [x] Findings include kernel version/package, severity, CVE/advisory, fixed version when known, and source. — cargo test --locked --manifest-path rust/Cargo.toml --bin nanoswarm kernel::tests::vulnerable_kernel_package_detects_cve rc=0.
- [x] Kernel provenance, maintainer, and upstream links use #23 when known; unknown metadata is explicit. — cargo test --locked --manifest-path rust/Cargo.toml --bin nanoswarm kernel::tests::vulnerable_kernel_package_detects_cve rc=0.
- [x] Unavailable or uncovered kernel data sources are reported explicitly rather than treated as safe. — cargo test --locked --manifest-path rust/Cargo.toml --bin nanoswarm kernel::tests::uncovered_kernel_package_is_not_safe rc=0.
- [x] Tests include made-up vulnerable kernel package fixtures to verify CVE detection. — cargo test --locked --manifest-path rust/Cargo.toml --bin nanoswarm kernel::tests::vulnerable_kernel_package_detects_cve rc=0.
