import QtQuick
import Quickshell
import Quickshell.Io
import Quickshell.Wayland
import qs.Commons
import qs.Commons as Commons
import qs.Ui

Panel {
  id: root
  moduleName: "io.github.andyholst.nanoswarm"

  property var anchorItem: null
  property var panelOwner: null
  property bool testMode: false
  readonly property bool previewMode: moduleName === "preview" || testMode || Quickshell.env("NANOSWARM_TEST_MODE") === "1"

  function open() {
    root.controller.show()
    root.refreshGuardStatus()
    if (root.isPackageView(root.sections[root.selectedIndex])) root.refreshPackageReport()
    else root.refreshDashboard()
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
  property string stardateText: "--------"
  property bool stardateFailed: false
  readonly property string currentStardate: stardateFailed ? strings.t("status.unavailable") : stardateText
  property string reportStatus: "noDocker"
  property string reportOutput: ""
  property string guardStatus: "unavailable"
  readonly property color guardColor: {
    if (guardStatus === "critical") return "#ff4d4d"
    if (guardStatus === "high") return "#ff9f43"
    if (guardStatus === "green") return "#8ef0c0"
    return "#8ec9ff"
  }
  property bool guardStale: false
  property int guardAgeSeconds: -1
  readonly property string guardTooltip: guardStale && guardAgeSeconds >= 0 ? strings.t("guard.stale").arg(Commons.I18n.formatNumber(guardAgeSeconds)) : (guardStale ? strings.t("guard.stale") : strings.t("guard." + guardStatus))
  property string packageReportStatus: "unavailable"
  property string packageReportError: ""
  property bool packageScanRunning: false
  property bool hardeningScanRunning: false
  property bool allViewsScanRunning: false
  property string allViewsError: ""
  property string scanStdout: ""
  property string scanStderr: ""
  property int scanExitCode: -1
  property string scanCommand: ""
  property var packageReportLines: []
  property var dashboardEntries: []
  property string dashboardSummary: ""
  property string dashboardError: ""
  property var selectedDashboardEntry: null
  readonly property string currentPackageStatus: {
    if (packageReportStatus === "unavailable" && packageReportError) return packageReportError
    if (packageReportStatus === "scanning") return strings.t("status.scanning")
    if (packageReportStatus === "vulnerable") return strings.t("status.vulnerable")
    if (packageReportStatus === "uncovered") return strings.t("status.uncovered")
    if (packageReportStatus === "no-known-vulnerability") return strings.t("status.noKnownVulnerability")
    return strings.t("status.unavailable")
  }
  readonly property var sections: ["omarchy", "arch", "kernel", "configuration", "docker", "ports"]
  readonly property string currentImageReport: {
    if (reportStatus === "generating") return strings.t("report.generating")
    if (reportStatus === "generated") return strings.t("report.generated")
    if (reportStatus === "failed") return strings.t("report.failed").arg(imageReportError)
    if (reportStatus === "noDocker") return strings.t("report.noDocker")
    if (reportStatus === "noFindings") return strings.t("report.noFindings")
    return reportOutput
  }
  property var currentImageReportLines: []
  property string selectedImageReportLine: ""
  property string selectedImageReportCve: ""
  property int selectedImageReportIndex: -1
  property string detailStatus: ""
  property string detailOutput: ""
  property string detailBrowserUrl: ""
  readonly property string currentImageReportDetail: {
    if (detailStatus === "loading") return strings.t("detail.loading").arg(selectedImageReportLine)
    if (detailStatus === "failed") return strings.t("detail.failed").arg(imageReportError + "\n" + selectedImageReportLine)
    if (detailStatus === "output") return detailOutput
    return selectedImageReportLine
  }
  property string imageReportError: ""
  property string pentestOutput: ""
  property string pentestError: ""
  property bool cveReportsGenerating: false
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

  readonly property bool barVertical: root.bar ? root.bar.vertical : false
  readonly property color contentForeground: root.bar ? root.bar.barForeground : Commons.Color.foreground

  function neutralizeText(value) {
    return String(value || "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;")
  }

  function sectionLabel(id) {
    return strings.t("section." + id)
  }

  function notifyReportStatus() {
    reportNotificationProcess.running = false
    reportNotificationProcess.running = true
  }

  readonly property color consoleBackground: "#050810"
  readonly property color consolePanel: "#0b1020"
  readonly property color lcarsPurple: "#d9b8ff"
  readonly property color lcarsBlue: "#8ec9ff"
  readonly property color lcarsGreen: "#8ef0c0"
  readonly property color lcarsAmber: "#f0c674"

  function switchPanel(direction) {
    if (root.bar && root.panelOwner && typeof root.bar.switchPanelFrom === "function")
      return root.bar.switchPanelFrom(root.panelOwner, direction)
    return false
  }

  function moveSelection(delta) {
    root.selectedIndex = Math.max(0, Math.min(root.sections.length - 1, root.selectedIndex + delta))
  }

  function reportDirectory() {
    var override = Quickshell.env("NANOSWARM_REPORT_DIR")
    if (override !== "") return override
    return Quickshell.env("HOME") + "/.local/share/nanoswarm/reports"
  }

  function nanoswarmCommand(command) {
    return [Quickshell.env("HOME") + "/.local/bin/nanoswarm"].concat(command)
  }

  function imageReportPath() {
    return root.reportDirectory() + "/docker-cve-report.json"
  }

  function isPackageView(section) {
    return ["omarchy", "arch", "kernel"].indexOf(section) >= 0
  }

  function packageReportPath() {
    var section = root.sections[root.selectedIndex]
    if (section === "omarchy") return root.reportDirectory() + "/omarchy-cve-report.json"
    if (section === "arch") return root.reportDirectory() + "/arch-cve-report.json"
    if (section === "kernel") return root.reportDirectory() + "/kernel-cve.json"
    return ""
  }

  function packageScanCommand() {
    var section = root.sections[root.selectedIndex]
    var directory = root.reportDirectory()
    if (section === "omarchy") return ["scan-omarchy-packages", directory + "/arch-tracker.json", directory + "/omarchy-cve-report.json"]
    if (section === "arch") return ["scan-arch-packages", directory + "/arch-tracker.json", directory + "/arch-cve-report.json"]
    if (section === "kernel") return ["kernel-view-scan", directory]
    return []
  }

  function refreshDashboard() {
    root.dashboardEntries = []
    root.dashboardSummary = strings.t("dashboard.loading")
    root.dashboardError = ""
    dashboardStatusProcess.running = false
    dashboardStatusProcess.running = true
  }

  function showDashboardEntry(entry) {
    root.selectedImageReportLine = entry.line
    root.selectedImageReportCve = entry.line.split("|")[0]
    root.selectedImageReportIndex = -1
    root.selectedDashboardEntry = entry
    root.detailStatus = "output"
    root.detailOutput = entry.detail
    root.imageReportError = ""
  }

  function refreshPackageReport() {
    if (!root.isPackageView(root.sections[root.selectedIndex])) return
    root.packageReportStatus = "unavailable"
    root.packageReportError = ""
    root.packageReportLines = []
    root.refreshDashboard()
  }

  function scanPackageView() {
    if (!root.isPackageView(root.sections[root.selectedIndex]) || root.packageScanRunning || root.hardeningScanRunning || root.allViewsScanRunning || root.cveReportsGenerating) return
    root.packageScanRunning = true
    root.packageReportStatus = "scanning"
    root.packageReportError = ""
    root.packageReportLines = []
    root.dashboardEntries = []
    root.dashboardSummary = strings.t("status.scanning")
    root.dashboardError = ""
    packageScanProcess.running = false
    packageScanProcess.running = true
  }

  function scanHardeningView() {
    var section = root.sections[root.selectedIndex]
    if ((section !== "configuration" && section !== "ports") || root.hardeningScanRunning || root.allViewsScanRunning || root.packageScanRunning || root.cveReportsGenerating) return
    root.hardeningScanRunning = true
    root.dashboardEntries = []
    root.dashboardSummary = strings.t("status.scanning")
    root.dashboardError = ""
    root.allViewsError = ""
    hardeningScanProcess.running = false
    hardeningScanProcess.running = true
  }

  function severityColor(line) {
    var fields = line.split("|")
    var severity = fields.length > 2 ? fields[2].toLowerCase() : ""
    if (severity === "critical") return "#ff4d4d"
    if (severity === "high") return "#ff9f43"
    if (severity === "medium") return "#f0c674"
    if (severity === "low") return "#8ef0c0"
    return root.contentForeground
  }

  function runAgentForCve(line) {
    var reportPath = root.imageReportPath()
    var section = root.sections[root.selectedIndex]
    var index = root.selectedImageReportIndex
    if (root.selectedDashboardEntry !== null) {
      reportPath = root.selectedDashboardEntry.report_path
      section = root.selectedDashboardEntry.section
      index = root.selectedDashboardEntry.finding_index
    }
    if (!reportPath || index === undefined || index < 0) {
      root.imageReportError = "The selected finding has no valid report row."
      return
    }
    agentProcess.command = root.nanoswarmCommand(["agent-finding", reportPath, section, String(index)])
    agentProcess.running = false
    root.closeImageReportDetail()
    root.close()
    agentProcess.running = true
  }

  function runPentestAnalysis() {
    var entry = root.selectedDashboardEntry
    if (!entry || !entry.report_path || !entry.section ||
        ["docker", "arch", "omarchy", "configuration", "kernel"].indexOf(entry.section) < 0) {
      root.imageReportError = "The selected report has no valid pentest target."
      root.detailStatus = "failed"
      return
    }
    root.pentestOutput = ""
    root.pentestError = ""
    root.imageReportError = ""
    root.detailStatus = "loading"
    root.detailOutput = ""
    pentestProcess.command = root.nanoswarmCommand(["agent-pentest-report", entry.report_path, entry.section])
    pentestProcess.running = false
    pentestProcess.running = true
  }

  function showImageReportDetail(line) {
    root.selectedDashboardEntry = null
    root.selectedImageReportLine = line
    root.selectedImageReportCve = line.split("|")[0]
    root.selectedImageReportIndex = root.currentImageReportLines.indexOf(line)
    root.detailStatus = "loading"
    root.detailOutput = ""
    root.imageReportError = ""
    imageDetailProcess.running = false
    imageDetailProcess.running = true
  }

  function closeImageReportDetail() {
    root.selectedDashboardEntry = null
    root.selectedImageReportLine = ""
    root.selectedImageReportCve = ""
    root.selectedImageReportIndex = -1
    root.detailStatus = ""
    root.detailOutput = ""
    root.detailBrowserUrl = ""
  }

  function detailObject() {
    if (root.selectedDashboardEntry !== null)
      return root.selectedDashboardEntry.finding || root.selectedDashboardEntry
    try {
      var value = JSON.parse(root.detailOutput)
      return value && typeof value === "object" ? value : ({})
    } catch (error) {
      return ({})
    }
  }

  function detailValue(field) {
    var value = root.detailObject()
    var provenance = value.provenance && typeof value.provenance === "object" ? value.provenance : ({})
    if (field === "cve") return value.cve || root.selectedImageReportCve || "unknown"
    if (field === "advisory") return value.advisory_url || value.url || "unknown"
    if (field === "maintainer") return value.maintainer || provenance.maintainer || "unknown"
    if (field === "upstream") return value.upstream_url || provenance.upstream_url || "unknown"
    if (field === "repository") return value.repository_url || provenance.repository_url || value.repository || "unknown"
    if (field === "repositoryUrl") return value.repository_url || provenance.repository_url || "unknown"
    return "unknown"
  }

  function detailLink(field) {
    if (field === "cve") {
      var cve = root.detailValue("cve")
      if (!cve || cve === "unknown") return ""
      return "https://nvd.nist.gov/vuln/" + encodeURIComponent(cve)
    }
    if (field === "advisory") return root.detailValue("advisory")
    if (field === "maintainer") return root.detailValue("upstream")
    return root.detailValue("repositoryUrl")
  }

  function openDetailLink(url) {
    if (!url || url === "unknown" || !url.startsWith("https://") || /\s/.test(url)) {
      root.imageReportError = "Only validated HTTPS links can be opened."
      root.detailStatus = "failed"
      return
    }
    root.detailBrowserUrl = url
    browserOpenProcess.running = false
    browserOpenProcess.running = true
  }

  function refreshImageReport() {
    imageReportProcess.running = false
    imageReportProcess.running = true
  }

  function refreshGuardStatus() {
    guardStatusProcess.running = false
    guardStatusProcess.running = true
  }

  function generateCveReports() {
    if (root.cveReportsGenerating || root.packageScanRunning || root.hardeningScanRunning || root.allViewsScanRunning) return
    root.cveReportsGenerating = true
    root.imageReportError = ""
    root.reportStatus = "generating"
    root.dashboardEntries = []
    root.dashboardSummary = strings.t("report.generating")
    root.dashboardError = ""
    cveReportGenerationProcess.running = false
    cveReportGenerationProcess.running = true
  }

  function scanAllViews() {
    if (root.allViewsScanRunning || root.packageScanRunning || root.hardeningScanRunning || root.cveReportsGenerating) return
    root.allViewsScanRunning = true
    root.allViewsError = ""
    root.dashboardEntries = []
    root.dashboardSummary = strings.t("status.scanning")
    root.dashboardError = ""
    allViewsScanProcess.running = false
    allViewsScanProcess.running = true
  }

  onSelectedIndexChanged: function() {
    if (root.sections[root.selectedIndex] === "docker") root.refreshImageReport()
    if (root.isPackageView(root.sections[root.selectedIndex])) root.refreshPackageReport()
    else root.refreshDashboard()
  }

  Component.onCompleted: {
    if (panelLoader.item) panelLoader.item.ensureContent()
    root.refreshGuardStatus()
    if (root.sections[root.selectedIndex] === "docker") root.refreshImageReport()
    if (root.isPackageView(root.sections[root.selectedIndex])) root.refreshPackageReport()
    else root.refreshDashboard()
  }

  Component {
    id: panelContentComponent
    PanelKeyCatcher {
      id: keyCatcher
      anchors.fill: parent
      implicitHeight: Style.space(480)

      onMoveRequested: function(dx, dy) {
        root.moveSelection(root.barVertical ? dy : dx)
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

          Rectangle {
            anchors.left: parent.left
            anchors.bottom: parent.bottom
            anchors.leftMargin: Style.space(16)
            anchors.bottomMargin: Style.space(12)
            width: Style.space(150)
            height: Style.space(24)
            radius: Style.space(12)
            color: root.allViewsScanRunning ? root.lcarsAmber : root.lcarsBlue

            Text {
              anchors.centerIn: parent
              text: root.allViewsScanRunning ? strings.t("status.scanning") : strings.t("scan.all")
              textFormat: Text.PlainText
              color: "#050810"
              font.family: "monospace"
              font.pixelSize: Style.font.bodySmall
            }

            MouseArea {
              objectName: "allViewsScanButton"
              anchors.fill: parent
              onClicked: root.scanAllViews()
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
                  text: (modelData === root.sections[root.selectedIndex] ? "> " : "  ") + sectionLabel(modelData)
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
              text: sectionLabel(root.sections[root.selectedIndex])
              textFormat: Text.PlainText
              color: root.lcarsGreen
              font.family: "monospace"
              font.pixelSize: 20
            }

            Rectangle {
              anchors.right: parent.right
              anchors.top: parent.top
              anchors.rightMargin: Style.space(16)
              anchors.topMargin: Style.space(16)
              width: Style.space(220)
              height: Style.space(36)
              radius: Style.space(12)
              color: root.packageScanRunning ? root.lcarsAmber : root.lcarsBlue
              visible: root.isPackageView(root.sections[root.selectedIndex])

              Text {
                anchors.centerIn: parent
                textFormat: Text.PlainText
                text: root.packageScanRunning ? strings.t("report.generating") : strings.t("scan." + root.sections[root.selectedIndex])
                color: "#050810"
                font.family: "monospace"
                font.pixelSize: Style.font.body
              }

              MouseArea {
                objectName: "packageScanButton"
                anchors.fill: parent
                onClicked: root.scanPackageView()
              }
            }

            Rectangle {
              anchors.right: parent.right
              anchors.top: parent.top
              anchors.rightMargin: Style.space(16)
              anchors.topMargin: Style.space(16)
              width: Style.space(220)
              height: Style.space(36)
              radius: Style.space(12)
              color: root.hardeningScanRunning ? root.lcarsAmber : root.lcarsBlue
              visible: root.sections[root.selectedIndex] === "configuration" || root.sections[root.selectedIndex] === "ports"

              Text {
                anchors.centerIn: parent
                text: root.hardeningScanRunning ? strings.t("report.generating") : strings.t("scan." + root.sections[root.selectedIndex])
                textFormat: Text.PlainText
                color: "#050810"
                font.family: "monospace"
                font.pixelSize: Style.font.body
              }

              MouseArea {
                objectName: "hardeningScanButton"
                anchors.fill: parent
                onClicked: root.scanHardeningView()
              }
            }

            Rectangle {
              anchors.right: parent.right
              anchors.top: parent.top
              anchors.rightMargin: Style.space(16)
              anchors.topMargin: Style.space(16)
              width: Style.space(220)
              height: Style.space(36)
              radius: Style.space(12)
              color: root.cveReportsGenerating ? root.lcarsAmber : root.lcarsBlue
              visible: root.sections[root.selectedIndex] === "docker"

              Text {
                anchors.centerIn: parent
                text: root.cveReportsGenerating ? strings.t("report.generating") : strings.t("scan.docker")
                textFormat: Text.PlainText
                color: "#050810"
                font.family: "monospace"
                font.pixelSize: Style.font.body
              }

              MouseArea {
                objectName: "dockerScanButton"
                anchors.fill: parent
                onClicked: root.generateCveReports()
              }
            }

            ListView {
              id: dockerReportList
              anchors.left: parent.left
              anchors.right: parent.right
              anchors.top: parent.top
              anchors.bottom: parent.bottom
              anchors.leftMargin: Style.space(16)
              anchors.rightMargin: Style.space(16)
              anchors.topMargin: Style.space(112)
              anchors.bottomMargin: Style.space(12)
              visible: root.sections[root.selectedIndex] === "docker"
              clip: true
              model: root.currentImageReportLines
              delegate: Item {
                required property string modelData
                width: dockerReportList.width
                height: Style.space(36)

                Row {
                  anchors.fill: parent
                  spacing: Style.space(8)

                  Text {
                    width: dockerReportList.width - Style.space(90)
                    text: modelData
                    textFormat: Text.PlainText
                    color: root.severityColor(modelData)
                    elide: Text.ElideRight
                    font.family: "monospace"
                    font.pixelSize: Style.font.bodySmall
                    MouseArea {
                      anchors.fill: parent
                      onClicked: root.showImageReportDetail(modelData)
                    }
                  }

                  Text {
                    text: strings.t("action.agent")
                    textFormat: Text.PlainText
                    color: root.lcarsBlue
                    font.family: "monospace"
                    font.pixelSize: Style.font.body
                    MouseArea {
                      anchors.fill: parent
                      onClicked: root.runAgentForCve(modelData)
                    }
                  }
                }
              }
            }

            Text {
              anchors.left: parent.left
              anchors.right: parent.right
              y: Style.space(56)
              visible: root.isPackageView(root.sections[root.selectedIndex])
              text: root.currentPackageStatus
              textFormat: Text.PlainText
              color: root.contentForeground
              wrapMode: Text.WordWrap
              font.family: "monospace"
              font.pixelSize: Style.font.body
            }

            ListView {
              id: packageReportList
              anchors.left: parent.left
              anchors.right: parent.right
              anchors.top: parent.top
              anchors.bottom: parent.bottom
              anchors.leftMargin: Style.space(16)
              anchors.rightMargin: Style.space(16)
              anchors.topMargin: Style.space(112)
              anchors.bottomMargin: Style.space(12)
              visible: root.isPackageView(root.sections[root.selectedIndex])
              clip: true
              model: root.dashboardEntries
              delegate: Item {
                required property var modelData
                width: packageReportList.width
                height: Style.space(36)

                Text {
                  anchors.fill: parent
                  textFormat: Text.PlainText
                  text: modelData.line
                  color: root.severityColor(modelData.line)
                  elide: Text.ElideRight
                  font.family: "monospace"
                  font.pixelSize: Style.font.bodySmall
                  MouseArea {
                    anchors.fill: parent
                    onClicked: root.showDashboardEntry(modelData)
                  }
                }
              }
            }

            ListView {
              id: configurationReportList
              anchors.left: parent.left
              anchors.right: parent.right
              anchors.top: parent.top
              anchors.bottom: parent.bottom
              anchors.leftMargin: Style.space(16)
              anchors.rightMargin: Style.space(16)
              anchors.topMargin: Style.space(112)
              anchors.bottomMargin: Style.space(12)
              visible: root.sections[root.selectedIndex] === "configuration" || root.sections[root.selectedIndex] === "ports"
              clip: true
              model: root.dashboardEntries
              delegate: Item {
                required property var modelData
                width: configurationReportList.width
                height: Style.space(36)

                Text {
                  anchors.fill: parent
                  textFormat: Text.PlainText
                  text: modelData.line
                  color: root.severityColor(modelData.line)
                  elide: Text.ElideRight
                  font.family: "monospace"
                  font.pixelSize: Style.font.bodySmall
                  MouseArea {
                    anchors.fill: parent
                    onClicked: root.showDashboardEntry(modelData)
                  }
                }
              }
            }

            Text {
              x: Style.space(16)
              y: Style.space(80)
              text: root.dashboardSummary + (root.dashboardError ? "\n" + root.dashboardError : "") + (root.allViewsError ? "\n" + root.allViewsError : "")
              textFormat: Text.PlainText
              color: root.contentForeground
              wrapMode: Text.WordWrap
              font.family: "monospace"
              font.pixelSize: Style.font.bodySmall
            }

            Text {
              x: Style.space(16)
              y: Style.space(56)
              visible: !root.isPackageView(root.sections[root.selectedIndex]) && root.sections[root.selectedIndex] !== "docker"
              text: strings.t("panel.detail")
              textFormat: Text.PlainText
              color: root.contentForeground
              font.family: "monospace"
              font.pixelSize: Style.font.body
            }

            Text {
              x: Style.space(16)
              y: Style.space(56)
              visible: root.sections[root.selectedIndex] === "docker" && root.currentImageReportLines.length === 0
              text: root.currentImageReport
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

  Loader {
    id: imageReportWindowLoader
    active: !root.previewMode
    sourceComponent: Component {
      OverlayWindow {
        id: imageReportWindow
    shown: root.selectedImageReportLine !== ""
    shownKeyboardFocus: WlrKeyboardFocus.Exclusive
    WlrLayershell.namespace: "nanoswarm-cve-detail"

    Item {
      id: imageReportKeyCatcher
      anchors.fill: parent
      visible: root.selectedImageReportLine !== ""
      focus: true
      Keys.priority: Keys.BeforeItem
      Keys.onPressed: function(event) {
        if (event.key === Qt.Key_Escape) {
          root.closeImageReportDetail()
          root.close()
          event.accepted = true
        }
      }
      onVisibleChanged: {
        if (visible) Qt.callLater(function() { imageReportKeyCatcher.forceActiveFocus() })
      }
    }

    Rectangle {
      anchors.fill: parent
      color: "#050810"
      opacity: 0.75
    }

    MouseArea {
      anchors.fill: parent
      onClicked: root.closeImageReportDetail()
    }

    Rectangle {
      anchors.fill: parent
      color: root.consolePanel
      radius: Style.space(12)

      MouseArea {
        anchors.fill: parent
        onClicked: {}
      }

      Flickable {
        anchors.fill: parent
        anchors.margins: Style.space(16)
        anchors.bottomMargin: Style.space(150)
        contentWidth: width
        contentHeight: detailText.implicitHeight
        clip: true

        Text {
          id: detailText
          width: parent.width - 2 * Style.space(16)
          text: root.currentImageReportDetail
          textFormat: Text.PlainText
          color: root.contentForeground
          font.family: "monospace"
          font.pixelSize: Style.font.bodySmall
          wrapMode: Text.WordWrap
        }
      }

      Column {
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.bottom: parent.bottom
        anchors.leftMargin: Style.space(16)
        anchors.rightMargin: Style.space(16)
        anchors.bottomMargin: Style.space(56)
        spacing: Style.space(4)

        Text {
          width: parent.width
          text: strings.t("action.cve").arg(root.detailValue("cve"))
          textFormat: Text.PlainText
          color: root.lcarsGreen
          font.family: "monospace"
          font.pixelSize: Style.font.bodySmall
          MouseArea {
            anchors.fill: parent
            onClicked: root.openDetailLink(root.detailLink("cve"))
          }
        }
        Text {
          width: parent.width
          text: strings.t("action.advisory").arg(root.detailValue("advisory"))
          textFormat: Text.PlainText
          color: root.lcarsBlue
          font.family: "monospace"
          font.pixelSize: Style.font.bodySmall
          MouseArea {
            anchors.fill: parent
            onClicked: root.openDetailLink(root.detailLink("advisory"))
          }
        }
        Text {
          width: parent.width
          text: strings.t("action.maintainer").arg(root.detailValue("maintainer"))
          textFormat: Text.PlainText
          color: root.lcarsAmber
          font.family: "monospace"
          font.pixelSize: Style.font.bodySmall
          MouseArea {
            anchors.fill: parent
            onClicked: root.openDetailLink(root.detailLink("maintainer"))
          }
        }
        Text {
          width: parent.width
          text: strings.t("action.repository").arg(root.detailValue("repository"))
          textFormat: Text.PlainText
          color: root.lcarsPurple
          font.family: "monospace"
          font.pixelSize: Style.font.bodySmall
          MouseArea {
            anchors.fill: parent
            onClicked: root.openDetailLink(root.detailLink("repository"))
          }
        }
      }

      Text {
        anchors.left: parent.left
        anchors.bottom: parent.bottom
        anchors.leftMargin: Style.space(16)
        anchors.bottomMargin: Style.space(56)
        visible: root.selectedDashboardEntry !== null &&
          ["docker", "arch", "omarchy", "configuration", "kernel"].indexOf(root.selectedDashboardEntry.section) >= 0 &&
          (root.selectedDashboardEntry.dashboard_status === "vulnerable" || root.selectedDashboardEntry.dashboard_status === "uncovered")
        text: strings.t("action.pentest")
        textFormat: Text.PlainText
        color: root.lcarsBlue
        font.family: "monospace"
        font.pixelSize: Style.font.body
        MouseArea {
          objectName: "pentestButton"
          anchors.fill: parent
          onClicked: root.runPentestAnalysis()
        }
      }

      Text {
        anchors.left: parent.left
        anchors.bottom: parent.bottom
        anchors.leftMargin: Style.space(16)
        anchors.bottomMargin: Style.space(16)
        visible: (root.selectedDashboardEntry === null && root.selectedImageReportIndex >= 0 && root.selectedImageReportCve !== "uncovered") || (root.selectedDashboardEntry !== null && root.selectedDashboardEntry.dashboard_status === "vulnerable")
        text: strings.t("action.agent")
        textFormat: Text.PlainText
        color: root.lcarsBlue
        font.family: "monospace"
        font.pixelSize: Style.font.body
        MouseArea {
          anchors.fill: parent
          onClicked: root.runAgentForCve(root.selectedImageReportLine)
        }
      }

      Text {
        anchors.right: parent.right
        anchors.bottom: parent.bottom
        anchors.rightMargin: Style.space(16)
        anchors.bottomMargin: Style.space(16)
        text: strings.t("action.close")
        textFormat: Text.PlainText
        color: root.lcarsAmber
        font.pixelSize: Style.font.body
        MouseArea {
          anchors.fill: parent
          onClicked: root.closeImageReportDetail()
        }
      }
    }
  }
    }
  }

  Loader {
    id: contentLoader
    active: root.previewMode
    sourceComponent: panelContentComponent
    anchors.fill: parent
  }

  Loader {
    id: panelLoader
    active: !root.previewMode
    sourceComponent: Component {
      KeyboardPanel {
        id: panel
        anchorItem: root.anchorItem
        owner: root.panelOwner
        bar: root.bar
        open: root.opened
        centerOnBar: true
        focusTarget: panel.loadedContent
        contentWidth: panel.fittedContentWidth(Math.max(Style.space(560), panel.availableCardWidth))
        contentHeight: panel.fittedContentHeight(Math.max(Style.space(480), panel.availableCardHeight))
        content: panelContentComponent
      }
    }
  }

  readonly property Item previewContent: contentLoader.item

  Process {
    id: cveReportGenerationProcess
    command: root.nanoswarmCommand(["scan-local-images", root.reportDirectory()])
    stdout: StdioCollector {
      id: cveGenerationOutput
      waitForEnd: true
      onStreamFinished: root.scanStdout = text
    }
    stderr: StdioCollector {
      id: cveGenerationError
      waitForEnd: true
      onStreamFinished: {
        var value = text.trim()
        root.scanStderr = text
        root.imageReportError = value.length > 200 ? value.substring(value.length - 200) : value
      }
    }
    onExited: function(exitCode) {
      root.scanExitCode = exitCode
      root.cveReportsGenerating = false
      if (exitCode === 0) {
        root.reportStatus = "generated"
        root.refreshImageReport()
        root.refreshDashboard()
        root.refreshGuardStatus()
      } else {
        root.reportStatus = "failed"
        root.currentImageReportLines = []
      }
      root.notifyReportStatus()
    }
  }

  Process {
    id: browserOpenProcess
    command: root.nanoswarmCommand(["open-browser", root.detailBrowserUrl])
    stderr: StdioCollector {
      id: browserOpenError
      waitForEnd: true
      onStreamFinished: root.imageReportError = text.trim()
    }
    onExited: function(exitCode) {
      if (exitCode !== 0) {
        root.detailStatus = "failed"
        if (root.imageReportError === "") root.imageReportError = "Browser opener failed."
      }
    }
  }

  Process {
    id: imageDetailProcess
    command: root.nanoswarmCommand(root.selectedImageReportIndex >= 0
      ? ["cve-detail-live", root.imageReportPath(), String(root.selectedImageReportIndex)]
      : ["cve-live", root.selectedImageReportCve])
    stdout: StdioCollector {
      id: imageDetailOutput
      waitForEnd: true
      onStreamFinished: {
        var value = text.trim()
        root.detailOutput = value || root.selectedImageReportLine
        root.detailStatus = "output"
      }
    }
    stderr: StdioCollector {
      id: imageDetailError
      waitForEnd: true
      onStreamFinished: root.imageReportError = text.trim()
    }
    onExited: function(exitCode) {
      if (exitCode !== 0) root.detailStatus = "failed"
    }
  }

  Process {
    id: agentProcess
    command: root.nanoswarmCommand(["agent-prompt", "Inspect the selected NanoSwarm CVE."])
  }

  Process {
    id: pentestProcess
    command: root.nanoswarmCommand(["agent-pentest-prompt", root.reportDirectory(), "configuration"])
    stdout: StdioCollector {
      id: pentestOutputCollector
      waitForEnd: true
      onStreamFinished: root.pentestOutput = text
    }
    stderr: StdioCollector {
      id: pentestErrorCollector
      waitForEnd: true
      onStreamFinished: root.pentestError = text.trim()
    }
    onExited: function(exitCode) {
      root.detailStatus = exitCode === 0 ? "output" : "failed"
      root.detailOutput = root.pentestOutput || "Pentest analysis returned no report."
      if (exitCode !== 0)
        root.imageReportError = root.pentestError || "Pentest analysis failed."
    }
  }

  Process {
    id: imageReportProcess
    command: root.nanoswarmCommand(["list-cves", root.imageReportPath()])
    stdout: StdioCollector {
      id: imageReportOutput
      waitForEnd: true
      onStreamFinished: {
        var value = text.trim()
        root.reportOutput = value
        root.reportStatus = value ? "output" : "noFindings"
        root.currentImageReportLines = value ? value.split("\n") : []
      }
    }
    onExited: function(exitCode) {
      if (exitCode !== 0) {
        root.reportStatus = "noDocker"
        root.currentImageReportLines = []
      }
    }
  }

  Process {
    id: stardateProcess
    command: root.nanoswarmCommand(["stardate"])
    stdout: StdioCollector {
      id: stardateOutput
      waitForEnd: true
      onStreamFinished: {
        var value = text.trim()
        if (value) {
          root.stardateText = value
          root.stardateFailed = false
        }
      }
    }
    onExited: function(exitCode) {
      if (exitCode !== 0) root.stardateFailed = true
    }
    Component.onCompleted: stardateProcess.running = true
  }

  Process {
    id: reportNotificationProcess
    command: ["omarchy-notification-send", "NanoSwarm", root.neutralizeText(root.currentImageReport)]
    running: false
  }

  Process {
    id: hardeningScanProcess
    command: root.nanoswarmCommand(["scan-hardening", root.reportDirectory() + "/configuration-cve-report.json"])
    stdout: StdioCollector {
      id: hardeningScanOutput
      waitForEnd: true
      onStreamFinished: root.scanStdout = text
    }
    stderr: StdioCollector {
      id: hardeningScanError
      waitForEnd: true
      onStreamFinished: {
        var value = text.trim()
        root.scanStderr = text
        root.dashboardError = value.length > 200 ? value.substring(value.length - 200) : value
      }
    }
    onExited: function(exitCode) {
      root.scanExitCode = exitCode
      root.hardeningScanRunning = false
      if (exitCode === 0) {
        root.dashboardError = ""
        root.refreshDashboard()
        root.refreshGuardStatus()
      } else {
        root.dashboardEntries = []
        root.dashboardSummary = strings.t("status.unavailable")
        if (root.dashboardError === "") root.dashboardError = strings.t("status.scanFailed")
      }
    }
  }

  Process {
    id: allViewsScanProcess
    command: root.nanoswarmCommand(["scan-all-views", root.reportDirectory()])
    stdout: StdioCollector {
      id: allViewsOutput
      waitForEnd: true
      onStreamFinished: {
        root.scanStdout = text
        try {
          var value = JSON.parse(text)
          var views = Array.isArray(value.views) ? value.views : []
          var unavailable = views.filter(function(view) { return view.status === "unavailable" || view.coverage === "unavailable" })
          root.allViewsError = unavailable.length
            ? "Unavailable views: " + unavailable.map(function(view) { return view.id }).join(", ")
            : ""
        } catch (error) {
          root.allViewsError = "Global scan result is unavailable."
        }
      }
    }
    stderr: StdioCollector {
      id: allViewsErrorOutput
      waitForEnd: true
      onStreamFinished: {
        var value = text.trim()
        root.scanStderr = text
        root.allViewsError = value.length > 200 ? value.substring(value.length - 200) : value
      }
    }
    onExited: function(exitCode) {
      root.scanExitCode = exitCode
      root.allViewsScanRunning = false
      if (exitCode !== 0 && root.allViewsError === "") root.allViewsError = strings.t("status.scanFailed")
      root.refreshDashboard()
      if (root.sections[root.selectedIndex] === "docker") root.refreshImageReport()
      root.refreshGuardStatus()
    }
  }

  Process {
    id: packageScanProcess
    command: root.nanoswarmCommand(root.packageScanCommand())
    stdout: StdioCollector {
      id: packageScanOutput
      waitForEnd: true
      onStreamFinished: root.scanStdout = text
    }
    stderr: StdioCollector {
      id: packageScanError
      waitForEnd: true
      onStreamFinished: {
        var value = text.trim()
        root.scanStderr = text
        root.packageReportError = value.length > 200 ? value.substring(value.length - 200) : value
      }
    }
    onExited: function(exitCode) {
      root.scanExitCode = exitCode
      root.packageScanRunning = false
      if (exitCode === 0) {
        root.packageReportError = ""
        root.refreshPackageReport()
        root.refreshGuardStatus()
      } else {
        root.packageReportStatus = "unavailable"
        root.packageReportLines = []
        if (root.packageReportError === "") root.packageReportError = strings.t("status.scanFailed")
      }
    }
  }

  Process {
    id: packageStatusProcess
    command: root.nanoswarmCommand(["package-status", root.packageReportPath()])
    stdout: StdioCollector {
      id: packageStatusOutput
      waitForEnd: true
      onStreamFinished: {
        try {
          var value = JSON.parse(text)
          var status = String(value.status)
          if (status === "vulnerable" || status === "uncovered" || status === "unavailable" || status === "no-known-vulnerability") {
            root.packageReportStatus = status
            root.packageReportLines = Array.isArray(value.lines) ? value.lines : []
            root.packageReportError = value.reason ? String(value.reason) : ""
          } else {
            root.packageReportStatus = "unavailable"
            root.packageReportLines = []
          }
        } catch (error) {
          root.packageReportStatus = "unavailable"
          root.packageReportLines = []
        }
      }
    }
    onExited: function(exitCode) {
      if (exitCode !== 0) {
        root.packageReportStatus = "unavailable"
        root.packageReportLines = []
      }
    }
  }

  Process {
    id: dashboardStatusProcess
    command: root.nanoswarmCommand(["dashboard-status", root.reportDirectory()])
    stdout: StdioCollector {
      id: dashboardStatusOutput
      waitForEnd: true
      onStreamFinished: {
        try {
          var value = JSON.parse(text)
          var sections = Array.isArray(value.sections) ? value.sections : []
          var sectionId = root.sections[root.selectedIndex]
          var section = sections.find(function(candidate) { return candidate.id === sectionId })
          if (!section) throw new Error("dashboard section missing")
          root.dashboardEntries = Array.isArray(section.entries) ? section.entries : []
          root.dashboardSummary = String(section.summary || "")
          root.dashboardError = section.reason ? String(section.reason) : ""
          if (root.isPackageView(sectionId)) {
            root.packageReportStatus = String(section.status)
            root.packageReportError = root.dashboardError
            root.packageReportLines = Array.isArray(section.lines) ? section.lines : []
          }
        } catch (error) {
          root.dashboardEntries = []
          root.dashboardSummary = strings.t("status.unavailable")
          root.dashboardError = "Dashboard report is unavailable."
          root.packageReportStatus = "unavailable"
          root.packageReportError = root.dashboardError
          root.packageReportLines = []
        }
      }
    }
    onExited: function(exitCode) {
      if (exitCode !== 0) {
        root.dashboardEntries = []
        root.dashboardSummary = strings.t("status.unavailable")
        root.dashboardError = "Dashboard command failed."
        root.packageReportStatus = "unavailable"
        root.packageReportError = root.dashboardError
        root.packageReportLines = []
      }
    }
  }

  Process {
    id: guardStatusProcess
    command: root.nanoswarmCommand(["guard-status", root.reportDirectory()])
    stdout: StdioCollector {
      id: guardStatusOutput
      waitForEnd: true
      onStreamFinished: {
        try {
          var value = JSON.parse(text)
          var status = String(value.status)
          root.guardStale = value.stale === true
          root.guardAgeSeconds = typeof value.age_seconds === "number" ? value.age_seconds : -1
          if (status === "critical" || status === "high" || status === "green" || status === "unavailable") {
            root.guardStatus = status
          } else {
            root.guardStatus = "unavailable"
          }
        } catch (error) {
          root.guardStatus = "unavailable"
        }
      }
    }
    onExited: function(exitCode) {
      if (exitCode !== 0) root.guardStatus = "unavailable"
    }
  }
}
