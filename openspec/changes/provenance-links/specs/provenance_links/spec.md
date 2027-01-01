# Artifact provenance and validated links

## Feature Description
Expose best-effort origin, maintainer/author, upstream homepage/repository, Docker image identity, and package-layer/SBOM metadata for installed artifacts and vulnerability findings. Unknown metadata remains explicit and is never treated as verified or safe.

## Motivation
Issue #23 requires provenance across Omarchy, AUR/Arch, kernel, and Docker artifacts, plus clickable validated HTTPS links in vulnerability detail views. Existing package reports lack maintainer/upstream fields and the detail view has no browser action.

## Proposed Solution
Add a provenance module for bounded pacman/plugin metadata parsing and HTTPS URL validation. Extend package and image reports with provenance fields while preserving existing inventory types and explicit unknown values. Add a digest-pinned `nanoswarm open-browser` command and QML detail actions for labeled CVE, advisory, maintainer, and repository links. Keep all plugin-owned dynamic text as plain text and do not modify packaged Omarchy files.

Test mapping: `rust/tests/provenance_links_gherkin.rs`, provenance unit tests, and Omarchy plugin validation/rendering.

### Scenario: Pacman metadata supplies maintainer, upstream URL, repository URL, and explicit unknown values.
Given provenance link sources
When the sources are read
Then Pacman metadata supplies maintainer, upstream URL, repository URL, and explicit unknown values.

### Scenario: Omarchy plugin manifests supply author and upstream metadata, with unknown values when absent.
Given provenance link sources
When the sources are read
Then Omarchy plugin manifests supply author and upstream metadata, with unknown values when absent.

### Scenario: Docker image findings retain repository, digest, layer, and package-layer or SBOM provenance when available.
Given provenance link sources
When the sources are read
Then Docker image findings retain repository, digest, layer, and package-layer or SBOM provenance when available.

### Scenario: Only validated HTTPS links open a browser; unsafe or malformed links are rejected.
Given provenance link sources
When the sources are read
Then Only validated HTTPS links open a browser; unsafe or malformed links are rejected.

### Scenario: Every vulnerability detail view exposes labeled CVE, advisory, maintainer, and repository links using plain text and browser navigation.
Given provenance link sources
When the sources are read
Then Every vulnerability detail view exposes labeled CVE, advisory, maintainer, and repository links using plain text and browser navigation.
