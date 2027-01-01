# Artifact provenance and validated links tasks

- [x] Pacman metadata supplies maintainer, upstream URL, repository URL, and explicit unknown values. — cargo test --locked --manifest-path rust/Cargo.toml provenance::tests::rc=0.
- [x] Omarchy plugin manifests supply author and upstream metadata, with unknown values when absent. — cargo test --locked --manifest-path rust/Cargo.toml provenance::tests::rc=0.
- [x] Docker image findings retain repository, digest, layer, and package-layer or SBOM provenance when available. — cargo test --locked --manifest-path rust/Cargo.toml scanner::tests::rc=0.
- [x] Only validated HTTPS links open a browser; unsafe or malformed links are rejected. — cargo test --locked --manifest-path rust/Cargo.toml provenance::tests::rc=0.
- [x] Every vulnerability detail view exposes labeled CVE, advisory, maintainer, and repository links using plain text and browser navigation. — cargo test --locked --manifest-path rust/Cargo.toml --test provenance_links_gherkin rc=0; make omarchy-plugin-validation rc=0.
