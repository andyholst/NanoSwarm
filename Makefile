# NanoSwarm Makefile stages invoke the Rust Dagger pipeline; do not call stage commands directly.

DAGGER ?= dagger
DAGGER_VERSION ?= 0.21.12
DAGGER_SDK_VERSION ?= 1.0.0
DAGGER_SESSION = $(DAGGER) run --progress plain
PIPELINE_MANIFEST ?= $(CURDIR)/rust/dagger-pipeline/Cargo.toml
PLUGIN_DIR ?= $(CURDIR)
INSTALL_ROOT ?= $(CURDIR)/.install
REPORT_DIR ?= $(HOME)/.local/share/nanoswarm/reports

.PHONY: dagger-version-check test lint omarchy-plugin-validation plugin-test package install plugin-reinstall hook-check hook-install clean pr-preflight pr-acceptance-check

dagger-version-check:
	@version="$$($(DAGGER) version)"; \
	case "$$version" in *"v$(DAGGER_VERSION)"*) ;; *) printf 'expected Dagger CLI v%s, got: %s\n' "$(DAGGER_VERSION)" "$$version" >&2; exit 1;; esac
	@grep -F "dagger-sdk = \"=$(DAGGER_SDK_VERSION)\"" "$(PIPELINE_MANIFEST)" >/dev/null || { printf 'dagger-sdk pin mismatch in %s\n' "$(PIPELINE_MANIFEST)" >&2; exit 1; }

# Run the complete Dagger-backed test suite (tests only — no application runtime).
test: dagger-version-check
	$(DAGGER_SESSION) cargo run --manifest-path "$(PIPELINE_MANIFEST)" -- test "$(PLUGIN_DIR)"

# Run formatting and clippy through Dagger.
lint: dagger-version-check
	$(DAGGER_SESSION) cargo run --manifest-path "$(PIPELINE_MANIFEST)" -- lint "$(PLUGIN_DIR)"

omarchy-plugin-validation: dagger-version-check
	$(DAGGER_SESSION) cargo run --manifest-path "$(PIPELINE_MANIFEST)" -- plugin-validate "$(PLUGIN_DIR)"

plugin-test: dagger-version-check
	$(DAGGER_SESSION) cargo run --manifest-path "$(PIPELINE_MANIFEST)" -- plugin-test "$(PLUGIN_DIR)"

package: dagger-version-check
	$(DAGGER_SESSION) cargo run --manifest-path "$(PIPELINE_MANIFEST)" -- package "$(PLUGIN_DIR)"

install: dagger-version-check
	$(DAGGER_SESSION) cargo run --manifest-path "$(PIPELINE_MANIFEST)" -- install "$(PLUGIN_DIR)" "$(INSTALL_ROOT)"

plugin-reinstall: dagger-version-check
	$(DAGGER_SESSION) cargo run --manifest-path "$(PIPELINE_MANIFEST)" -- plugin-reinstall "$(PLUGIN_DIR)"

hook-check: dagger-version-check
	$(DAGGER_SESSION) cargo run --manifest-path "$(PIPELINE_MANIFEST)" -- hook-check "$(PLUGIN_DIR)"

hook-install: dagger-version-check
	$(DAGGER_SESSION) cargo run --manifest-path "$(PIPELINE_MANIFEST)" -- hook-install "$(PLUGIN_DIR)"

clean:
	@test -n "$(REPORT_DIR)" || { printf 'REPORT_DIR is required\n' >&2; exit 1; }
	@rm -f "$(REPORT_DIR)/report.json" "$(REPORT_DIR)/docker-cve-report.json" "$(REPORT_DIR)/arch-cve-report.json" "$(REPORT_DIR)/omarchy-cve-report.json" "$(REPORT_DIR)/cve-report.txt" "$(REPORT_DIR)/arch-cve-report.txt" "$(REPORT_DIR)/omarchy-cve-report.txt" "$(REPORT_DIR)/arch-tracker.json" "$(REPORT_DIR)/image.tar"
	@rm -rf "$(REPORT_DIR)/.trivy"
	@rm -rf "$(REPORT_DIR)/.trivy-cache"
	@rm -rf "$(REPORT_DIR)/images"

pr-preflight:
	git fetch origin main
	hooks/rust-pin-check.sh
	hooks/rust-style-check.sh
	hooks/openspec-gherkin-check.sh
	hooks/version-check.sh
	$(MAKE) INSTALL_ROOT="$(INSTALL_ROOT)" dagger-version-check test lint omarchy-plugin-validation package install plugin-test hook-check
	git diff --check origin/main

# After committing, supply PR_BODY, ISSUE_BODY, OPENSPEC_TASKS, and PR_TITLE.
pr-acceptance-check:
	@test -n "$(PR_BODY)" || { printf 'PR_BODY is required\n' >&2; exit 1; }
	@test -n "$(ISSUE_BODY)" || { printf 'ISSUE_BODY is required\n' >&2; exit 1; }
	@test -n "$(OPENSPEC_TASKS)" || { printf 'OPENSPEC_TASKS is required\n' >&2; exit 1; }
	@test -n "$(PR_TITLE)" || { printf 'PR_TITLE is required\n' >&2; exit 1; }
	COMMIT_MESSAGE="$$(git log -1 --format=%B)" hooks/pr-acceptance-check.sh "$(PR_BODY)" "$(ISSUE_BODY)" "$(OPENSPEC_TASKS)"
	hooks/pr-close-check.sh "$(PR_TITLE)" "$(PR_BODY)"
