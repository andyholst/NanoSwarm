# Plugin security and localization acceptance tasks

- [x] The plugin root contains manifest.json, README.md, LICENSE, preview.png, and no symlinks; the manifest is valid and uses barWidget.defaultSection — cargo test --locked --manifest-path rust/Cargo.toml --test plugin_security_gherkin rc=0.
- [x] Horizontal and vertical bars and transparent-bar foreground cases are supported through the scoped bar API — cargo test --locked --manifest-path rust/Cargo.toml --test plugin_security_gherkin rc=0.
- [x] Every plugin-owned dynamic text element renders as plain text — cargo test --locked --manifest-path rust/Cargo.toml --test plugin_security_gherkin rc=0.
- [x] Regression coverage includes markup-shaped input in dynamic tooltip and notification sinks — cargo test --locked --manifest-path rust/Cargo.toml --test plugin_security_gherkin rc=0.
- [x] Downloaded data is bounded by collection-size, string-length, identifier, and timestamp limits — cargo test --locked --manifest-path rust/Cargo.toml rc=0.
- [x] Network lookups use fixed HTTPS sources with timeouts and response-size limits — cargo test --locked --manifest-path rust/Cargo.toml --test plugin_security_gherkin rc=0.
- [x] Plugin strings use Commons.Translations and flat JSON i18n/ catalogs with fallback behavior — cargo test --locked --manifest-path rust/Cargo.toml --test plugin_security_gherkin rc=0.
- [x] The plugin uses the capability-scoped PluginBarApi facade without raw host identity or IPC internals, other plugins' services, authentication services, or a second Quickshell process — cargo test --locked --manifest-path rust/Cargo.toml --test plugin_security_gherkin rc=0.
- [x] Omarchy validation, preview rendering, installation, enablement, and plugin listing are covered by validation stages — make plugin-test rc=0.
