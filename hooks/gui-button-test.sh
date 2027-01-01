#!/bin/bash
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
omarchy_path=${OMARCHY_PATH:-/usr/share/omarchy}

if [[ -z ${WAYLAND_DISPLAY:-} || -z ${HYPRLAND_INSTANCE_SIGNATURE:-} ]]; then
  echo "GUI button test requires the active Hyprland session" >&2
  exit 2
fi

work=$(mktemp -d "${TMPDIR:-/tmp}/nanoswarm-gui-buttons.XXXXXX")
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/config" "$work/reports"

for item in "$omarchy_path"/shell/*; do
  [[ $(basename "$item") == "shell.qml" ]] || ln -s "$item" "$work/config/$(basename "$item")"
done
cp "$repo_root/tests/gui-buttons/shell.qml" "$work/config/shell.qml"

export NANOSWARM_PANEL_QML=${NANOSWARM_PANEL_QML:-"file://$repo_root/Panel.qml"}
export NANOSWARM_REPORT_DIR="$work/reports"
export NANOSWARM_TEST_MODE=1

QT_QPA_PLATFORM=wayland QT_QPA_PLATFORMTHEME= QT_STYLE_OVERRIDE= \
  timeout 180 quickshell -p "$work/config" --no-color
