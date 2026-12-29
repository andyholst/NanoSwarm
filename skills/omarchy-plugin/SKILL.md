---
name: omarchy-plugin
description: Use when creating, installing, validating, or maintaining Omarchy shell plugins with QML UIs and Rust backends.
---

# Omarchy plugin development

- Inspect `$OMARCHY_PATH/docs/omarchy-shell.md` when present, `shell/Ui/PluginBarApi.qml`, and the closest built-in plugin before writing code.
- Keep `manifest.json`, `README.md`, `LICENSE`, and a root preview image at the repository root. Do not use symlinks.
- Use manifest `schemaVersion: 1`, a unique lowercase namespaced ID, author, description, SPDX license, kinds, and entry points.
- The Omarchy shell UI must be QML. Rust may provide backend, CLI, and tooling code, but not the shell UI.
- Use Qt 6.12-safe imports, `Commons.Color`, `Style.space()`, `Style.font.*`, and `root.barForeground`.
- Support horizontal/vertical and transparent bars where applicable. Use a valid `barWidget.defaultSection` and the capability-scoped `PluginBarApi` facade.
- Do not rely on raw host-Bar/Shell internals, other plugins' services, or authentication services. Do not start a second Quickshell process.
- Ship flat JSON `i18n/` catalogs and use `Commons.Translations`. Render plugin-owned dynamic text as plain text.

## Security baseline

- Never use curl/wget pipe-to-shell, unpinned `cargo install --git`, remote git execution, wildcard NOPASSWD sudoers rules, or `/tmp` PID files for privileged control.
- Treat network, file, IPC, settings, and command output as untrusted. Bound downloaded data and use explicit HTTPS sources with timeouts and size limits.
- Do not file maintainer issues or other external reports without explicit per-report user confirmation.

## Install, validate, and remove

```sh
omarchy plugin add <git-url> --enable --yes
omarchy plugin validate <plugin-dir>
qmllint -I "$OMARCHY_PATH/shell" <plugin-dir>/*.qml
omarchy agent look plugin <plugin-dir> --out <plugin-dir>/preview.png
omarchy-shell shell rescanPlugins
omarchy plugin list --json
omarchy plugin remove <plugin-id>
```

If `qmllint` is unavailable, use `omarchy agent look plugin` and state plainly that `qmllint` was not run. Never claim a check that was not run.
