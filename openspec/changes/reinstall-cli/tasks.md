# Reinstall CLI and GUI button tasks

- [x] AGENTS.md requires locked CLI installation and real dashboard output verification during every complete reinstall.
- [x] Both reinstall pipeline paths install the current CLI into `$HOME/.local` and verify dashboard JSON.
- [x] The committed QML harness clicks all six per-view buttons and the global button in Hyprland.
- [x] The dedicated Rust target asserts click events, stdout, stderr, exit statuses, failure diagnostics, and global six-view JSON.
- [x] OpenSpec, feature, Cargo target, and pipeline registration pass the mapping hook.
