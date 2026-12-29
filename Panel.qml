import QtQuick
import Quickshell
import Quickshell.Io
import qs.Commons
import qs.Commons as Commons
import qs.Ui

Panel {
  id: root
  moduleName: "io.github.andyholst.nanoswarm"
  ipcTarget: "io.github.andyholst.nanoswarm"
  manageIpc: false

  property var anchorItem: null
  property var hostWidget: null
  readonly property var barIdentity: hostWidget || root

  function open() {
    root.controller.show()
    stardateProcess.running = false
    stardateProcess.running = true
  }

  function close() {
    root.controller.hide()
  }

  function toggle() {
    if (root.opened) root.close()
    else root.open()
  }

  property int selectedIndex: 0
  property string currentStardate: "--------"
  readonly property var sections: [
    "Omarchy packages",
    "Arch packages",
    "Configuration files",
    "Docker images",
    "Open ports"
  ]
  readonly property var stars: [
    {x: 0.06, y: 0.10}, {x: 0.18, y: 0.24}, {x: 0.31, y: 0.08},
    {x: 0.46, y: 0.18}, {x: 0.62, y: 0.06}, {x: 0.78, y: 0.22},
    {x: 0.92, y: 0.12}, {x: 0.12, y: 0.72}, {x: 0.28, y: 0.88},
    {x: 0.44, y: 0.66}, {x: 0.58, y: 0.92}, {x: 0.72, y: 0.74},
    {x: 0.88, y: 0.86}, {x: 0.95, y: 0.58}, {x: 0.08, y: 0.48},
    {x: 0.36, y: 0.42}, {x: 0.54, y: 0.36}, {x: 0.82, y: 0.44}
  ]

  Commons.Translations {
    id: strings
    directory: Qt.resolvedUrl("i18n")
  }

  readonly property color contentForeground: bar ? bar.foreground : Commons.Color.foreground
  readonly property color consoleBackground: "#050810"
  readonly property color consolePanel: "#0b1020"
  readonly property color lcarsPurple: "#d9b8ff"
  readonly property color lcarsBlue: "#8ec9ff"
  readonly property color lcarsGreen: "#8ef0c0"
  readonly property color lcarsAmber: "#f0c674"

  function switchPanel(direction) {
    if (root.bar && typeof root.bar.switchPanelFrom === "function")
      return root.bar.switchPanelFrom(root.barIdentity, direction)
    return false
  }

  function moveSelection(delta) {
    root.selectedIndex = Math.max(0, Math.min(root.sections.length - 1, root.selectedIndex + delta))
  }

  Component.onCompleted: panel.ensureContent()

  KeyboardPanel {
    id: panel
    anchorItem: root.anchorItem
    owner: root.barIdentity
    bar: root.bar
    open: root.opened
    centerOnBar: true
    focusTarget: panel.loadedContent
    contentWidth: panel.fittedContentWidth(Math.max(Style.space(560), panel.availableCardWidth))
    contentHeight: panel.fittedContentHeight(Math.max(Style.space(480), panel.availableCardHeight))

    content: PanelKeyCatcher {
      id: keyCatcher
      anchors.fill: parent
      implicitHeight: Style.space(480)

      onMoveRequested: function(dx, dy) {
        if (dy !== 0) root.moveSelection(dy)
      }
      onActivateRequested: function() {
        // Navigation is active; scanning remains tracked in issues #7-#10.
      }
      onCloseRequested: root.close()
      onTabRequested: function(direction) { root.switchPanel(direction) }

      Item {
        id: consoleRoot
        anchors.fill: parent

        Rectangle {
          anchors.fill: parent
          color: root.consoleBackground
          radius: Style.space(6)
        }

        Repeater {
          model: root.stars
          delegate: Rectangle {
            required property var modelData
            width: 2
            height: 2
            radius: 1
            color: "#cfe8ff"
            x: modelData.x * consoleRoot.width
            y: modelData.y * consoleRoot.height
          }
        }

        Rectangle {
          id: header
          anchors.left: parent.left
          anchors.right: parent.right
          anchors.top: parent.top
          height: Style.space(104)
          color: "#241b3a"
          radius: Style.space(12)

          Text {
            id: titleText
            x: Style.space(16)
            y: Style.space(14)
            text: strings.t("panel.title")
            textFormat: Text.PlainText
            color: root.lcarsPurple
            font.family: "monospace"
            font.pixelSize: 24
          }

          Text {
            x: Style.space(16)
            y: titleText.y + titleText.implicitHeight + Style.space(8)
            text: strings.t("panel.subtitle")
            textFormat: Text.PlainText
            color: root.lcarsAmber
            font.family: "monospace"
            font.pixelSize: Style.font.body
          }

          Rectangle {
            anchors.right: parent.right
            anchors.rightMargin: Style.space(16)
            anchors.top: parent.top
            anchors.topMargin: Style.space(16)
            width: Style.space(150)
            height: Style.space(36)
            radius: Style.space(12)
            color: root.lcarsBlue

            Text {
              anchors.centerIn: parent
              text: root.currentStardate
              textFormat: Text.PlainText
              color: "#050810"
              font.family: "monospace"
              font.pixelSize: Style.font.body
            }
          }
        }

        Text {
          id: statusText
          anchors.left: parent.left
          anchors.right: parent.right
          anchors.bottom: parent.bottom
          anchors.leftMargin: Style.space(12)
          anchors.rightMargin: Style.space(12)
          anchors.bottomMargin: Style.space(12)
          text: strings.t("panel.status")
          textFormat: Text.PlainText
          color: root.lcarsAmber
          font.family: "monospace"
          font.pixelSize: Style.font.bodySmall
        }

        Row {
          id: bodyRow
          anchors.left: parent.left
          anchors.right: parent.right
          anchors.top: header.bottom
          anchors.bottom: statusText.top
          anchors.leftMargin: Style.space(12)
          anchors.rightMargin: Style.space(12)
          anchors.topMargin: Style.space(12)
          anchors.bottomMargin: Style.space(12)
          spacing: Style.space(12)

          Column {
            id: navColumn
            width: Style.space(240)
            height: bodyRow.height
            spacing: Style.space(6)

            Repeater {
              model: root.sections
              delegate: Item {
                required property string modelData
                width: navColumn.width
                height: Style.space(36)

                Rectangle {
                  anchors.fill: parent
                  color: modelData === root.sections[root.selectedIndex] ? root.lcarsPurple : root.consolePanel
                  radius: Style.space(12)
                }

                Text {
                  anchors.centerIn: parent
                  textFormat: Text.PlainText
                  text: (modelData === root.sections[root.selectedIndex] ? "> " : "  ") + modelData
                  color: modelData === root.sections[root.selectedIndex] ? "#050810" : root.contentForeground
                  font.family: "monospace"
                  font.pixelSize: Style.font.body
                }

                MouseArea {
                  anchors.fill: parent
                  onClicked: root.selectedIndex = root.sections.indexOf(modelData)
                }
              }
            }
          }

          Rectangle {
            width: bodyRow.width - navColumn.width - bodyRow.spacing
            height: bodyRow.height
            color: root.consolePanel
            radius: Style.space(12)

            Rectangle {
              anchors.left: parent.left
              anchors.right: parent.right
              anchors.top: parent.top
              height: Style.space(6)
              color: root.lcarsBlue
              radius: Style.space(3)
            }

            Text {
              x: Style.space(16)
              y: Style.space(20)
              text: root.sections[root.selectedIndex]
              textFormat: Text.PlainText
              color: root.lcarsGreen
              font.family: "monospace"
              font.pixelSize: 20
            }

            Text {
              x: Style.space(16)
              y: Style.space(56)
              text: strings.t("panel.detail")
              textFormat: Text.PlainText
              color: root.contentForeground
              font.family: "monospace"
              font.pixelSize: Style.font.body
            }
          }
        }
      }
    }
  }

  Process {
    id: stardateProcess
    command: ["nanoswarm", "stardate"]
    stdout: StdioCollector {
      id: stardateOutput
      waitForEnd: true
      onStreamFinished: {
        var value = text.trim()
        if (value) root.currentStardate = value
      }
    }
    onExited: function(exitCode) {
      if (exitCode !== 0) root.currentStardate = "unavailable"
    }
    Component.onCompleted: stardateProcess.running = true
  }
}
