# NanoSwarm

NanoSwarm is an Omarchy 4.5/4.6+ bar widget with a Rust vulnerability-triage backend. The Omarchy shell UI requires QML; Rust provides the backend CLI and tests.

## Install

This development repository is private. Make it public before marketplace submission. Private GitHub clones require authentication.

Verified local install:

```sh
omarchy plugin add /home/asimov/repository/git/NanoSwarm --enable --yes
```

From GitHub after authentication or making the repository public:

```sh
omarchy plugin add https://github.com/andyholst/NanoSwarm.git --enable --yes
```

## Rust backend

```sh
cd rust
cargo build --release
```

Install the resulting `nanoswarm` binary on `PATH`, or adjust the fixed command in `BarWidget.qml`.

The CLI accepts `name|severity` lines from a file or stdin. Severity is `critical`, `high`, `medium`, or `low`; output is sorted by severity and then name.

```sh
printf 'CVE-2026-0002|low\nCVE-2026-0001|high\n' | nanoswarm
```

`nanoswarm stardate` prints the current TNG-style stardate from the UTC clock. There is no official universal stardate; this uses the fan mapping `TNG year = Gregorian UTC year + 340`, stardate zero at year 2323, and 1000 units per UTC year:

```text
stardate = (UTC_year + 340 - 2323) * 1000 + elapsed_fraction_of_UTC_year * 1000
```

## Usage

Click the swarm icon in the Omarchy bar to open the full-screen system console. The console provides mouse and keyboard navigation across Omarchy packages, Arch packages, configuration files, Docker images, and open ports. The Rust CLI remains available separately. The widget and panel use `Commons.Translations` and the flat JSON catalog in `i18n/en.json`.

## Agent integration hook

Run `make hook-check` to validate the hook script and `make hook-install` to install it as the `nanoswarm-agent` Omarchy hook. Then run:

```sh
omarchy hook nanoswarm-agent <package-or-config-path>
```

The hook invokes the Omarchy default agent with a read-only analysis prompt. It never files maintainer issues automatically.

## Dependencies

- Omarchy 4.5/4.6+ with Qt 6.12
- Rust and Cargo for the backend
- The `nanoswarm` binary on `PATH` for bar-button execution

## Development

All Makefile targets invoke the Rust Dagger SDK pipeline at `rust/dagger-pipeline` through `dagger run`:

```sh
make dagger-version-check
make test
make lint
make omarchy-plugin-validation
make package
make install INSTALL_ROOT=/path/to/install/root
make plugin-test
make hook-check
```

Before pushing a PR, run the complete suite and bump the patch version by `0.0.1` in both `rust/Cargo.toml` and `manifest.json`.

## Remove

```sh
omarchy plugin remove io.github.andyholst.nanoswarm
```
