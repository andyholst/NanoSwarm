DAGGER ?= dagger
DAGGER_VERSION ?= 0.21.12
DAGGER_SDK_VERSION ?= 1.0.0
DAGGER_SESSION = $(DAGGER) run --progress plain
PIPELINE_MANIFEST ?= $(CURDIR)/rust/dagger-pipeline/Cargo.toml
PLUGIN_DIR ?= $(CURDIR)
INSTALL_ROOT ?= $(CURDIR)/.install

.PHONY: dagger-version-check test lint omarchy-plugin-validation plugin-test package install plugin-reinstall hook-check hook-install pr-preflight

dagger-version-check:
	@version="$$($(DAGGER) version)"; \
	case "$$version" in *"v$(DAGGER_VERSION)"*) ;; *) printf 'expected Dagger CLI v%s, got: %s\n' "$(DAGGER_VERSION)" "$$version" >&2; exit 1;; esac
	@grep -F "dagger-sdk = \"=$(DAGGER_SDK_VERSION)\"" "$(PIPELINE_MANIFEST)" >/dev/null || { printf 'dagger-sdk pin mismatch in %s\n' "$(PIPELINE_MANIFEST)" >&2; exit 1; }

test: dagger-version-check
	$(DAGGER_SESSION) cargo run --manifest-path "$(PIPELINE_MANIFEST)" -- test "$(PLUGIN_DIR)"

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

pr-preflight:
	$(MAKE) INSTALL_ROOT="$(INSTALL_ROOT)" dagger-version-check test lint omarchy-plugin-validation package install plugin-test hook-check
	git fetch origin main
	git diff --check origin/main
