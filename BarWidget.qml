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

  function neutralizeText(value) {
    return String(value || "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;")
  }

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
    active: true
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
      Image {
        source: Qt.resolvedUrl("icon.png")
        width: 128
        height: 128
        fillMode: Image.PreserveAspectFit
        smooth: true
      }
    }
    labelText: opened ? strings.t("bar.open") : ""
    tooltipText: root.neutralizeText(strings.t("bar.tooltip"))
    onPressed: function(buttonCode) {
      root.togglePanel()
    }
  }
}
