import QtQuick
import Quickshell

// Offscreen Qt cannot instantiate Omarchy's layer-shell window types. Run this
// harness in the existing Hyprland session; testMode keeps only the panel content
// alive so the real MouseArea buttons and Process objects can be exercised.
ShellRoot {
  id: root
  property var panel
  property int step: 0
  property int testIndex: 0
  property int resultWait: 0
  property var tests: [
    {name: "omarchy", section: 0, button: "packageScanButton"},
    {name: "arch", section: 1, button: "packageScanButton"},
    {name: "kernel", section: 2, button: "packageScanButton"},
    {name: "configuration", section: 3, button: "hardeningScanButton"},
    {name: "docker", section: 4, button: "dockerScanButton"},
    {name: "ports", section: 5, button: "hardeningScanButton"},
    {name: "all", section: 0, button: "allViewsScanButton"}
  ]

  function findButton(item, name) {
    if (!item) return null
    if (item.objectName === name) return item
    var children = item.children
    for (var i = 0; i < children.length; i++) {
      var found = root.findButton(children[i], name)
      if (found) return found
    }
    return null
  }

  function fail(message) {
    console.log("GUI_TEST_ERROR " + message)
    Qt.exit(1)
  }

  FloatingWindow {
    id: win
    implicitWidth: 900
    implicitHeight: 600
    color: "#16161e"
    Item {
      id: host
      anchors.fill: parent
    }
  }

  Timer {
    interval: 250
    repeat: true
    running: true
    onTriggered: {
      if (root.step === 0) {
        var panelUrl = Quickshell.env("NANOSWARM_PANEL_QML")
        if (panelUrl === "") panelUrl = Qt.resolvedUrl("../../Panel.qml")
        var component = Qt.createComponent(panelUrl)
        if (component.status !== Component.Ready) {
          root.fail("could not load panel: " + component.errorString())
          return
        }
        root.panel = component.createObject(host, {testMode: true, width: 900, height: 600})
        if (!root.panel) {
          root.fail("could not create panel: " + component.errorString())
          return
        }
        root.step = 1
      } else if (root.step === 1) {
        if (!root.panel.previewContent) return
        console.log("GUI_TEST_READY")
        root.step = 2
      } else if (root.step === 2) {
        if (root.testIndex >= root.tests.length) {
          console.log("GUI_TEST_DONE")
          Qt.quit()
          return
        }
        var test = root.tests[root.testIndex]
        root.panel.selectedIndex = test.section
        root.panel.scanStdout = ""
        root.panel.scanStderr = ""
        root.panel.scanExitCode = -1
        root.panel.scanCommand = test.name
        var button = root.findButton(root.panel.previewContent, test.button)
        if (!button) {
          root.fail("button not found: " + test.button)
          return
        }
        button.clicked(null)
        console.log("GUI_TEST_CLICK " + test.name)
        root.resultWait = 0
        root.step = 3
      } else if (root.step === 3) {
        if (root.panel.scanExitCode < 0) {
          root.resultWait++
          if (root.resultWait > 480) {
            root.fail("scan timeout: " + root.tests[root.testIndex].name)
            return
          }
          return
        }
        // Let both StdioCollectors finish after Process.onExited.
        root.resultWait++
        if (root.resultWait < 2) return
        var test = root.tests[root.testIndex]
        var result = {
          name: test.name,
          command: root.panel.scanCommand,
          exitCode: root.panel.scanExitCode,
          stdout: root.panel.scanStdout,
          stderr: root.panel.scanStderr
        }
        console.log("GUI_TEST_RESULT " + JSON.stringify(result))
        root.testIndex++
        root.step = 2
      }
    }
  }
}
