import QtQuick
import qs.Commons
import qs.Ui
import qs.Commons as Commons

BarWidget {
  id: root
  moduleName: "io.github.andyholst.nanoswarm"

  Commons.Translations {
    id: strings
    directory: Qt.resolvedUrl("i18n")
  }

  /// Returns a distinct glyph per guard state so state is not color-only.
  function guardGlyph(status) {
    if (status === "critical") return "\u{F0ECC}" // md-shield_alert
    if (status === "high") return "\u{F0029}" // md-alert_octagon
    if (status === "green") return "\u{F113B}" // md-shield_star (Starfleet-style shield)
    return "\u{F02D7}" // md-help_circle
  }

  function neutralizeText(value) {
    return String(value || "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;")
  }

  readonly property bool previewMode: moduleName === "preview"
  readonly property bool opened: panelLoader.item ? panelLoader.item.opened === true : false
  readonly property real openPanelIndicatorWidth: button.implicitWidth
  readonly property real openPanelIndicatorHeight: Math.max(Style.space(10), Math.round(Style.bar.iconSlot * 0.55))
  readonly property bool popoutSwitchClosing: false

  function open() {
    if (panelLoader.item) panelLoader.item.open()
  }

  function close() {
    if (panelLoader.item) panelLoader.item.close()
  }

  function togglePanel() {
    if (panelLoader.item) panelLoader.item.toggle()
  }

  function closeForPopoutSwitch() {
    root.close()
  }

  function injectPanel() {
    var target = panelLoader.item
    if (!target) return
    if ("bar" in target) target.bar = root.bar
    if ("anchorItem" in target) target.anchorItem = button
    if ("panelOwner" in target) target.panelOwner = root
  }

  implicitWidth: button.implicitWidth
  implicitHeight: button.implicitHeight

  onBarChanged: injectPanel()

  Loader {
    id: panelLoader
    // Omarchy's offscreen preview cannot instantiate layer-shell panels.
    // The real shell uses the plugin module name and loads the panel normally.
    active: !root.previewMode
    source: Qt.resolvedUrl("Panel.qml")
    visible: false
    onLoaded: {
      root.injectPanel()
      Qt.callLater(root.injectPanel)
    }
  }

  BarIconButton {
    id: button
    anchors.fill: parent
    bar: root.bar
    iconComponent: Component {
      Text {
        textFormat: Text.PlainText
        text: root.guardGlyph(panelLoader.item ? panelLoader.item.guardStatus : "unavailable")
        color: panelLoader.item ? panelLoader.item.guardColor : "#8ec9ff"
        font.family: "JetBrainsMono Nerd Font"
        font.pixelSize: Style.bar.iconFont
        horizontalAlignment: Text.AlignHCenter
        verticalAlignment: Text.AlignVCenter
        width: Style.bar.iconCanvas
        height: Style.bar.iconCanvas
      }
    }
    labelText: opened ? strings.t("bar.open") : (panelLoader.item && panelLoader.item.guardStatus !== "green" ? panelLoader.item.guardStatus : "")
    tooltipText: root.neutralizeText(panelLoader.item ? panelLoader.item.guardTooltip : strings.t("guard.unavailable"))
    onPressed: function(buttonCode) {
      root.togglePanel()
    }
  }
}
