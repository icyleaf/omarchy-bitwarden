import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import "./IconPolicy.js" as IconPolicy
import "./CardFormatter.js" as CardFormatter
import "./CipherMutation.js" as CipherMutation
import qs.Commons
import qs.Commons as Commons

ScrollView {
  id: inspectorRoot

  property string serverUrl: ""

  property var item: null
  property var currentTotp: ({ code: "", ttl: 30, period: 30 })
  property bool showPasswordRevealed: false
  property bool showPrivateKeyRevealed: false
  property bool showCardNumberRevealed: false
  property bool showCardCodeRevealed: false
  property bool showCustomHiddenRevealed: false
  property var activeAttachmentPreview: null
  property string loadingAttachmentId: ""
  property color foreground: Commons.Color.foreground
  property color accent: Commons.Color.accent
  property color muted: Commons.Color.muted
  property color borderColor: Commons.Color.menu.border
  property string fontFamily: ""
  property bool showWebsiteIcons: false
  property bool isFavoriteMutating: false
  property bool isAttachmentMutating: false
  property string attachmentErrorMessage: ""
  readonly property int keyPixelSize: Style.font.caption
  readonly property int valuePixelSize: Style.font.body

  signal copyRequested(string text, bool isSensitive, string label)
  signal viewAttachmentRequested(var item, var att)
  signal downloadAttachmentRequested(var item, var att)
  signal uploadAttachmentRequested(var item)
  signal deleteAttachmentRequested(var item, var att)
  signal exportSshKeyRequested(var item)
  signal editRequested(var item)
  signal favoriteToggled(var item)
  signal shareRequested(var item)
  signal collectionsRequested(var item)
  signal deleteRequested(var item)
  signal closePreviewRequested()
  signal togglePasswordRevealed()
  signal togglePrivateKeyRevealed()
  signal toggleCardNumberRevealed()
  signal toggleCardCodeRevealed()
  signal toggleCustomHiddenRevealed()
  signal passwordHistoryRequested(var item)

  clip: true
  ScrollBar.horizontal.policy: ScrollBar.AlwaysOff
  ScrollBar.vertical: ScrollBar {
    id: inspVScrollBar
    policy: ScrollBar.AsNeeded
    contentItem: Rectangle {
      implicitWidth: 4
      radius: 2
      color: inspVScrollBar.pressed ? Qt.rgba(inspectorRoot.foreground.r, inspectorRoot.foreground.g, inspectorRoot.foreground.b, 0.4) : (inspVScrollBar.hovered ? Qt.rgba(inspectorRoot.foreground.r, inspectorRoot.foreground.g, inspectorRoot.foreground.b, 0.25) : Qt.rgba(inspectorRoot.foreground.r, inspectorRoot.foreground.g, inspectorRoot.foreground.b, 0.15))
    }
  }

  function isAppScheme(uri) {
    if (!uri) return false
    var str = String(uri).trim()
    var match = str.match(/^([a-zA-Z][a-zA-Z0-9+.-]*):/i)
    if (match) {
      var scheme = match[1].toLowerCase()
      return scheme !== "http" && scheme !== "https"
    }
    return false
  }

  function formatSchemeHost(uri) {
    if (!uri) return ""
    var str = String(uri).trim()
    var schemeMatch = str.match(/^([a-zA-Z][a-zA-Z0-9+.-]*):\/\/(.*)$/i)
    if (schemeMatch) {
      var scheme = schemeMatch[1].toLowerCase()
      var rest = schemeMatch[2]
      var atIdx = rest.indexOf("@")
      if (atIdx !== -1) {
        rest = rest.substring(atIdx + 1)
      }
      var endMatch = rest.match(/^([^/?#]+)/)
      var host = endMatch ? endMatch[1] : rest
      return scheme + "://" + host
    }
    var singleColonMatch = str.match(/^([a-zA-Z][a-zA-Z0-9+.-]*):(.*)$/i)
    if (singleColonMatch) {
      var s = singleColonMatch[1].toLowerCase()
      if (s !== "http" && s !== "https") {
        var r = singleColonMatch[2]
        var em = r.match(/^([^/?#]+)/)
        return s + ":" + (em ? em[1] : r)
      }
    }
    var clean = str.replace(/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//i, "")
    var at = clean.indexOf("@")
    if (at !== -1) {
      clean = clean.substring(at + 1)
    }
    var m = clean.match(/^([^/?#]+)/)
    var hostOnly = m ? m[1] : clean
    return "https://" + hostOnly
  }

  function getHostname(uri) {
    if (!uri || isAppScheme(uri)) return ""
    var str = String(uri).trim()
    var match = str.match(/^(?:https?:\/\/)?(?:[^@\n]+@)?(?:www\.)?([^:\/\n?#]+)/i)
    return match ? match[1] : ""
  }

  // Organization ciphers may carry viewPassword=false (collection hidePasswords,
  // ADR-0038). The engine withholds the secret itself; the UI must not offer
  // reveal/copy affordances for it either.
  function canViewPasswords(target) {
    if (!target) return false
    if (!target.organization_id) return true
    return target.view_password !== false
  }

  function getFaviconUrl(item) {
    if (!showWebsiteIcons) return ""
    if (!item) return ""
    if (item.type_name !== "login" && item.category !== "login") return ""
    if (!item.login || !item.login.uris || item.login.uris.length === 0) return ""
    for (var i = 0; i < item.login.uris.length; i++) {
      var u = item.login.uris[i]
      var uriStr = (typeof u === "string") ? u : (u && u.uri ? u.uri : "")
      if (!uriStr || isAppScheme(uriStr)) continue
      var domain = getHostname(uriStr)
      if (domain && domain.indexOf(".") !== -1) {
        return IconPolicy.resolveIconUrl(inspectorRoot.serverUrl, domain)
      }
    }
    return ""
  }

  function getProcessedUris(item) {
    if (!item || !item.login || !item.login.uris || item.login.uris.length === 0) return []

    var webList = []
    var appList = []

    for (var i = 0; i < item.login.uris.length; i++) {
      var uObj = item.login.uris[i]
      var raw = (typeof uObj === "string") ? uObj : (uObj && uObj.uri ? uObj.uri : "")
      if (!raw) continue
      var rawTrimmed = String(raw).trim()
      if (!rawTrimmed) continue

      var isApp = isAppScheme(rawTrimmed)
      var formatted = formatSchemeHost(rawTrimmed)

      var entry = {
        isApp: isApp,
        label: isApp ? "App Scheme" : "Website",
        displayUri: formatted,
        rawUri: rawTrimmed,
        targetUri: rawTrimmed
      }

      if (isApp) {
        appList.push(entry)
      } else {
        webList.push(entry)
      }
    }

    var resultWeb = []
    var seenWeb = {}
    for (var w = 0; w < webList.length; w++) {
      var keyW = webList[w].displayUri
      if (!seenWeb[keyW]) {
        seenWeb[keyW] = true
        resultWeb.push(webList[w])
      }
    }

    var resultApp = []
    var seenApp = {}
    for (var a = 0; a < appList.length; a++) {
      var keyA = appList[a].displayUri
      if (!seenApp[keyA]) {
        seenApp[keyA] = true
        resultApp.push(appList[a])
      }
    }

    return resultWeb.concat(resultApp)
  }

  function getItemIcon(item) {
    if (!item) return "\uf084"
    if (item.type_name === "card") return "\uf09d"
    if (item.type_name === "identity") return "\uf2c2"
    if (item.type_name === "note") return "\uf0f6"
    if (item.type_name === "ssh_key" || item.category === "ssh_key") return "\uf084"
    return "\uf084"
  }

  function getItemCategoryLabel(item) {
    if (!item) return ""
    var type = item.type_name || item.category || ""
    switch (type) {
      case "login": return "Login"
      case "card": return "Card"
      case "identity": return "Identity"
      case "note":
      case "secure_note":
        return "Secure Note"
      case "ssh_key": return "SSH Key"
      default: return item.sub_title || item.type_name || "Item"
    }
  }

  function formatMaskedCardNumber(num) {
    var brand = (inspectorRoot.item && inspectorRoot.item.card) ? inspectorRoot.item.card.brand : ""
    return CardFormatter.formatMaskedCardNumber(num, brand)
  }

  function formatRevealedCardNumber(num) {
    var brand = (inspectorRoot.item && inspectorRoot.item.card) ? inspectorRoot.item.card.brand : ""
    return CardFormatter.formatRevealedCardNumber(num, brand)
  }

  function isAttachmentPreviewable(filename) {
    if (!filename) return false
    var dotIdx = filename.lastIndexOf(".")
    if (dotIdx === -1) return false
    var ext = filename.slice(dotIdx + 1).toLowerCase()
    var previewableExts = [
      "png", "jpg", "jpeg", "gif", "svg", "webp", "bmp", "ico",
      "txt", "md", "markdown", "json", "yaml", "yml", "toml", "csv", "tsv", "log",
      "sh", "bash", "zsh", "py", "js", "ts", "jsx", "tsx", "html", "htm", "css", "scss", "sass", "less",
      "xml", "conf", "config", "ini", "env", "pem", "key", "pub", "crt", "cer",
      "diff", "patch", "sql", "lua", "c", "cpp", "cc", "cxx", "h", "hpp", "rs", "go", "java", "kt", "kts", "rb", "php"
    ]
    return previewableExts.indexOf(ext) !== -1
  }

  function getAttachmentIcon(filename) {
    if (!filename) return "\uf15b"
    var ext = filename.split(".").pop().toLowerCase()
    if (["png", "jpg", "jpeg", "gif", "svg", "webp", "bmp", "ico"].indexOf(ext) !== -1) return "\uf03e"
    if (["txt", "md", "json", "yaml", "yml", "toml", "csv", "log", "sh", "py", "js", "ts", "html", "css", "xml", "conf", "ini", "env", "sql", "rs", "go", "c", "cpp"].indexOf(ext) !== -1) return "\uf0f6"
    if (["pdf"].indexOf(ext) !== -1) return "\uf1c1"
    if (["zip", "tar", "gz", "7z", "rar"].indexOf(ext) !== -1) return "\uf1c6"
    return "\uf15b"
  }

  function formatFileSize(bytes) {
    if (!bytes || bytes === 0) return "0 B"
    var k = 1024
    var sizes = ["B", "KB", "MB", "GB"]
    var i = Math.floor(Math.log(bytes) / Math.log(k))
    return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + " " + sizes[i]
  }

  function formatDateTime(dateStr) {
    if (!dateStr) return ""
    try {
      var d = new Date(dateStr)
      if (!isNaN(d.getTime())) {
        var year = d.getFullYear()
        var month = String(d.getMonth() + 1).padStart(2, '0')
        var day = String(d.getDate()).padStart(2, '0')
        var hours = String(d.getHours()).padStart(2, '0')
        var minutes = String(d.getMinutes()).padStart(2, '0')
        return year + "-" + month + "-" + day + " " + hours + ":" + minutes
      }
    } catch (e) {}
    return String(dateStr).substring(0, 16).replace("T", " ")
  }

  ColumnLayout {
    width: Math.max(0, inspectorRoot.availableWidth - 12)
    spacing: 12

    // ----------------------------------------------------
    // 1. ATTACHMENT FULL PREVIEW OVERLAY (If active)
    // ----------------------------------------------------
    ColumnLayout {
      visible: inspectorRoot.activeAttachmentPreview !== null
      Layout.fillWidth: true
      spacing: 10

      // Preview Toolbar
      RowLayout {
        Layout.fillWidth: true
        spacing: 8

        Rectangle {
          implicitHeight: 24
          implicitWidth: backBtnRow.implicitWidth + 10
          radius: 4
          color: backMouse.containsMouse ? Qt.rgba(inspectorRoot.foreground.r, inspectorRoot.foreground.g, inspectorRoot.foreground.b, 0.1) : Qt.rgba(inspectorRoot.foreground.r, inspectorRoot.foreground.g, inspectorRoot.foreground.b, 0.05)
          border.color: inspectorRoot.borderColor
          border.width: 1

          RowLayout {
            id: backBtnRow
            anchors.centerIn: parent
            spacing: 4
            Text {
              text: "\uf060"
              font.family: inspectorRoot.fontFamily
              color: inspectorRoot.foreground
              font.pixelSize: Style.font.caption
            }
            Text { text: "Back to Item"; color: inspectorRoot.foreground; font.pixelSize: Style.font.bodySmall; font.weight: Font.Medium }
          }
          MouseArea {
            id: backMouse
            anchors.fill: parent
            hoverEnabled: true
            cursorShape: Qt.PointingHandCursor
            onClicked: inspectorRoot.closePreviewRequested()
          }
        }

        Text {
          text: inspectorRoot.getAttachmentIcon(inspectorRoot.activeAttachmentPreview ? inspectorRoot.activeAttachmentPreview.filename : "")
          font.family: inspectorRoot.fontFamily
          font.pixelSize: Style.font.title
          color: inspectorRoot.accent
        }

        Text {
          text: inspectorRoot.activeAttachmentPreview ? (inspectorRoot.activeAttachmentPreview.filename || "Attachment") : ""
          color: inspectorRoot.foreground
          font.pixelSize: Style.font.body
          font.weight: Font.Medium
          elide: Text.ElideRight
          Layout.fillWidth: true
          Layout.preferredWidth: 0
        }

        // Open Externally
        GhostIconButton {
          iconText: "\uf08e"
          tooltip: "Open file externally"
          onClicked: {
            if (inspectorRoot.activeAttachmentPreview && inspectorRoot.activeAttachmentPreview.path) {
              Qt.openUrlExternally("file://" + inspectorRoot.activeAttachmentPreview.path)
            }
          }
        }
      }

      Rectangle { Layout.fillWidth: true; height: 1; color: inspectorRoot.borderColor }

      // Preview Content: Image
      Item {
        visible: Boolean(inspectorRoot.activeAttachmentPreview && inspectorRoot.activeAttachmentPreview.is_image)
        Layout.fillWidth: true
        Layout.preferredHeight: 320

        Image {
          anchors.fill: parent
          anchors.margins: 4
          fillMode: Image.PreserveAspectFit
          source: (inspectorRoot.activeAttachmentPreview && inspectorRoot.activeAttachmentPreview.is_image) ? ("file://" + inspectorRoot.activeAttachmentPreview.path) : ""
          cache: false
          smooth: true
          asynchronous: true
        }
      }

      // Preview Content: Text / Code
      ColumnLayout {
        visible: Boolean(inspectorRoot.activeAttachmentPreview && !inspectorRoot.activeAttachmentPreview.is_image && inspectorRoot.activeAttachmentPreview.is_text)
        Layout.fillWidth: true
        spacing: 6

        RowLayout {
          Layout.fillWidth: true
          Text {
            text: "Text Content Preview"
            color: inspectorRoot.muted
            font.pixelSize: Style.font.bodySmall
          }
          Item { Layout.fillWidth: true }
          GhostIconButton {
            iconText: "\uf0c5"
            tooltip: "Copy text"
            onClicked: {
              if (inspectorRoot.activeAttachmentPreview && inspectorRoot.activeAttachmentPreview.text_content) {
                inspectorRoot.copyRequested(inspectorRoot.activeAttachmentPreview.text_content, false, "attachment text")
              }
            }
          }
        }

        Rectangle {
          Layout.fillWidth: true
          Layout.preferredHeight: 240
          radius: 4
          color: Commons.Color.popups.background
          border.color: inspectorRoot.borderColor
          border.width: 1

          ScrollView {
            anchors.fill: parent
            anchors.margins: 8
            clip: true
            ScrollBar.horizontal.policy: ScrollBar.AlwaysOff

            TextArea {
              readOnly: true
              wrapMode: Text.WrapAnywhere
              color: inspectorRoot.foreground
              font.pixelSize: Style.font.bodySmall
              font.family: "monospace"
              text: (inspectorRoot.activeAttachmentPreview && inspectorRoot.activeAttachmentPreview.text_content) ? inspectorRoot.activeAttachmentPreview.text_content : ""
              background: null
            }
          }
        }
      }

      // Preview Content: Binary / Non-previewable fallback
      ColumnLayout {
        visible: Boolean(inspectorRoot.activeAttachmentPreview && !inspectorRoot.activeAttachmentPreview.is_image && !inspectorRoot.activeAttachmentPreview.is_text)
        Layout.fillWidth: true
        spacing: 12
        Layout.topMargin: 20
        Layout.bottomMargin: 20

        Text {
          Layout.alignment: Qt.AlignHCenter
          text: "\uf15b"
          font.family: inspectorRoot.fontFamily
          font.pixelSize: Style.fontPx(3.0)
          color: inspectorRoot.muted
        }

        Text {
          Layout.alignment: Qt.AlignHCenter
          text: "Preview not available for this file format"
          color: inspectorRoot.muted
          font.pixelSize: Style.font.body
          font.weight: Font.Medium
        }

        Rectangle {
          Layout.alignment: Qt.AlignHCenter
          implicitHeight: 28
          implicitWidth: dlRow.implicitWidth + 20
          radius: 4
          color: dlMouse.containsMouse ? Qt.rgba(inspectorRoot.accent.r, inspectorRoot.accent.g, inspectorRoot.accent.b, 0.3) : Qt.rgba(inspectorRoot.accent.r, inspectorRoot.accent.g, inspectorRoot.accent.b, 0.15)
          border.color: inspectorRoot.accent
          border.width: 1

          RowLayout {
            id: dlRow
            anchors.centerIn: parent
            spacing: 6
            Text {
              text: "\uf019"
              font.family: inspectorRoot.fontFamily
              color: inspectorRoot.accent
              font.pixelSize: Style.font.body
            }
            Text {
              text: "Open or Save File"
              color: inspectorRoot.foreground
              font.pixelSize: Style.font.bodySmall
              font.weight: Font.Medium
            }
          }

          MouseArea {
            id: dlMouse
            anchors.fill: parent
            hoverEnabled: true
            cursorShape: Qt.PointingHandCursor
            onClicked: {
              if (inspectorRoot.activeAttachmentPreview && inspectorRoot.activeAttachmentPreview.path) {
                Qt.openUrlExternally("file://" + inspectorRoot.activeAttachmentPreview.path)
              }
            }
          }
        }
      }
    }

    // ----------------------------------------------------
    // 2. NORMAL ITEM INSPECTOR VIEW
    // ----------------------------------------------------
    ColumnLayout {
      visible: inspectorRoot.activeAttachmentPreview === null && inspectorRoot.item !== null
      Layout.fillWidth: true
      spacing: 8

      // Header: Icon + Name + Badges
      RowLayout {
        Layout.fillWidth: true
        spacing: 10

        Item {
          id: inspIconContainer
          Layout.preferredWidth: 24
          Layout.preferredHeight: 24

          property string favUrl: inspectorRoot.getFaviconUrl(inspectorRoot.item)

          Image {
            id: inspFaviconImg
            anchors.fill: parent
            asynchronous: true
            cache: true
            fillMode: Image.PreserveAspectFit
            source: inspIconContainer.favUrl
            visible: inspIconContainer.favUrl !== "" && status === Image.Ready
          }

          Text {
            anchors.centerIn: parent
            visible: !inspFaviconImg.visible
            text: inspectorRoot.getItemIcon(inspectorRoot.item)
            font.family: inspectorRoot.fontFamily
            font.pixelSize: Style.font.title
            color: inspectorRoot.muted
          }
        }

        ColumnLayout {
          Layout.fillWidth: true
          Layout.preferredWidth: 0
          spacing: 3

          RowLayout {
            Layout.fillWidth: true
            Layout.preferredWidth: 0
            spacing: 6

            Text {
              id: titleText
              objectName: "titleText"
              text: inspectorRoot.item ? (inspectorRoot.item.name || "Untitled") : ""
              color: inspectorRoot.foreground
              font.pixelSize: Style.font.body
              font.weight: Font.DemiBold
              elide: Text.ElideRight
              Layout.fillWidth: true
              Layout.maximumWidth: Math.ceil(implicitWidth) + 2
              Layout.alignment: Qt.AlignVCenter
            }

            GhostIconButton {
              objectName: "favoriteButton"
              visible: Boolean(inspectorRoot.item && CipherMutation.canFavorite(inspectorRoot.item))
              isBusy: inspectorRoot.isFavoriteMutating
              enabled: !inspectorRoot.isFavoriteMutating
              Layout.alignment: Qt.AlignVCenter
              iconText: (inspectorRoot.item && inspectorRoot.item.favorite) ? "\uf005" : "\uf006"
              iconColor: (inspectorRoot.item && inspectorRoot.item.favorite) ? StatusPalette.favorite : inspectorRoot.muted
              tooltip: inspectorRoot.isFavoriteMutating ? "Updating favorite..." : ((inspectorRoot.item && inspectorRoot.item.favorite) ? "Remove from favorites (Ctrl+B)" : "Add to favorites (Ctrl+B)")
              fontFamily: inspectorRoot.fontFamily
              onClicked: inspectorRoot.favoriteToggled(inspectorRoot.item)
            }

            Item {
              Layout.fillWidth: true
            }
          }

          RowLayout {
            Layout.fillWidth: true
            Layout.preferredWidth: 0
            spacing: 6

            Text {
              objectName: "categoryLabel"
              text: inspectorRoot.item ? inspectorRoot.getItemCategoryLabel(inspectorRoot.item) : ""
              color: inspectorRoot.muted
              font.pixelSize: Style.font.bodySmall
              Layout.alignment: Qt.AlignVCenter
            }

            // Folder Badge
            Rectangle {
              objectName: "folderBadge"
              visible: Boolean(inspectorRoot.item && inspectorRoot.item.folder_name)
              implicitHeight: 18
              implicitWidth: Math.min(140, folderText.implicitWidth + 8)
              radius: 3
              color: StatusPalette.tint(StatusPalette.folder, 0.2)
              border.color: StatusPalette.tint(StatusPalette.folder, 0.5)
              border.width: 1
              Layout.alignment: Qt.AlignVCenter

              Text {
                id: folderText
                anchors.centerIn: parent
                width: Math.min(132, implicitWidth)
                text: "\uf07b " + (inspectorRoot.item ? (inspectorRoot.item.folder_name || "") : "")
                font.family: inspectorRoot.fontFamily
                color: StatusPalette.folder
                font.pixelSize: Style.font.caption
                font.weight: Font.Medium
                elide: Text.ElideRight
              }
            }

            // Organization Badge
            Rectangle {
              objectName: "orgBadge"
              visible: Boolean(inspectorRoot.item && inspectorRoot.item.organization_name)
              implicitHeight: 18
              implicitWidth: Math.min(160, orgText.implicitWidth + 8)
              radius: 3
              color: StatusPalette.tint(StatusPalette.organization, 0.2)
              border.color: StatusPalette.tint(StatusPalette.organization, 0.5)
              border.width: 1
              Layout.alignment: Qt.AlignVCenter

              Text {
                id: orgText
                anchors.centerIn: parent
                width: Math.min(152, implicitWidth)
                text: "\uf1ad " + (inspectorRoot.item ? (inspectorRoot.item.organization_name || "") : "")
                font.family: inspectorRoot.fontFamily
                color: StatusPalette.organization
                font.pixelSize: Style.font.caption
                font.weight: Font.Medium
                elide: Text.ElideRight
              }
            }

            Item {
              Layout.fillWidth: true
            }
          }
        }

        // Edit and delete controls for mutable ciphers (visible for layout stability;
        // visually disabled when unauthorized on Organization Ciphers)
        GhostIconButton {
          objectName: "editButton"
          visible: Boolean(inspectorRoot.item && CipherMutation.isEditableType(inspectorRoot.item))
          enabled: CipherMutation.canEdit(inspectorRoot.item)
          Layout.alignment: Qt.AlignTop
          iconText: "\uf044"
          iconColor: enabled ? inspectorRoot.accent : inspectorRoot.muted
          tooltip: enabled ? "Edit item (Ctrl+E)" : (CipherMutation.editGuardError(inspectorRoot.item) || "Edit unavailable")
          fontFamily: inspectorRoot.fontFamily
          onClicked: inspectorRoot.editRequested(inspectorRoot.item)
        }

        GhostIconButton {
          objectName: "shareButton"
          visible: Boolean(inspectorRoot.item && CipherMutation.canShare(inspectorRoot.item))
          Layout.alignment: Qt.AlignTop
          iconText: "\uf1e0"
          iconColor: inspectorRoot.accent
          tooltip: "Share to Organization"
          fontFamily: inspectorRoot.fontFamily
          onClicked: inspectorRoot.shareRequested(inspectorRoot.item)
        }

        GhostIconButton {
          objectName: "collectionsButton"
          visible: Boolean(inspectorRoot.item && CipherMutation.isOrganizationOwned(inspectorRoot.item) && !inspectorRoot.item.deleted_at)
          enabled: CipherMutation.canAssignCollections(inspectorRoot.item)
          Layout.alignment: Qt.AlignTop
          iconText: "\uf02c"
          iconColor: enabled ? inspectorRoot.accent : inspectorRoot.muted
          tooltip: enabled ? "Manage Collections" : (CipherMutation.assignCollectionsGuardError(inspectorRoot.item) || "Manage Collections unavailable")
          fontFamily: inspectorRoot.fontFamily
          onClicked: inspectorRoot.collectionsRequested(inspectorRoot.item)
        }

        GhostIconButton {
          objectName: "deleteButton"
          visible: Boolean(inspectorRoot.item && CipherMutation.isMutableType(inspectorRoot.item))
          enabled: CipherMutation.canDelete(inspectorRoot.item)
          Layout.alignment: Qt.AlignTop
          iconText: "\uf1f8"
          tooltip: enabled ? "Delete item (Ctrl+D)" : (CipherMutation.deleteGuardError(inspectorRoot.item) || "Delete unavailable")
          fontFamily: inspectorRoot.fontFamily
          onClicked: inspectorRoot.deleteRequested(inspectorRoot.item)
        }
      }

      // --------------------------------------------------
      // LOGIN CREDENTIALS SECTION
      // --------------------------------------------------
      Rectangle {
        visible: Boolean(inspectorRoot.item && inspectorRoot.item.login)
        Layout.fillWidth: true
        implicitHeight: loginColumnLayout.implicitHeight + 20
        radius: 6
        color: Commons.Color.popups.background
        border.color: inspectorRoot.borderColor
        border.width: 1

        ColumnLayout {
          id: loginColumnLayout
          anchors.fill: parent
          anchors.margins: 10
          spacing: 8

          // Username
          RowLayout {
            visible: Boolean(inspectorRoot.item && inspectorRoot.item.login && inspectorRoot.item.login.username)
            Layout.fillWidth: true
            spacing: 8

            ColumnLayout {
              Layout.fillWidth: true
              Layout.preferredWidth: 0
              spacing: 2
              Text { text: "Username"; color: inspectorRoot.muted; font.pixelSize: inspectorRoot.keyPixelSize }
              Text {
                text: (inspectorRoot.item && inspectorRoot.item.login) ? (inspectorRoot.item.login.username || "") : ""
                color: inspectorRoot.foreground
                font.pixelSize: inspectorRoot.valuePixelSize
                font.weight: Font.Medium
                elide: Text.ElideRight
                Layout.fillWidth: true
                Layout.preferredWidth: 0
              }
            }

            GhostIconButton {
              iconText: "\uf0c5"
              tooltip: "Copy username"
              onClicked: inspectorRoot.copyRequested(inspectorRoot.item.login.username, false, "username")
            }
          }

          // Divider (if username and password)
          Rectangle {
            visible: inspectorRoot.canViewPasswords(inspectorRoot.item) && Boolean(inspectorRoot.item && inspectorRoot.item.login && inspectorRoot.item.login.username && inspectorRoot.item.login.password)
            Layout.fillWidth: true
            height: 1
            color: inspectorRoot.borderColor
          }

          // Password
          RowLayout {
            visible: inspectorRoot.canViewPasswords(inspectorRoot.item) && Boolean(inspectorRoot.item && inspectorRoot.item.login && inspectorRoot.item.login.password)
            Layout.fillWidth: true
            spacing: 8

            ColumnLayout {
              Layout.fillWidth: true
              Layout.preferredWidth: 0
              spacing: 2
              Text { text: "Password"; color: inspectorRoot.muted; font.pixelSize: inspectorRoot.keyPixelSize }
              Text {
                text: inspectorRoot.showPasswordRevealed ? (inspectorRoot.item.login.password || "") : "••••••••••••••••"
                color: inspectorRoot.foreground
                font.pixelSize: inspectorRoot.valuePixelSize
                font.family: inspectorRoot.showPasswordRevealed ? "monospace" : "sans-serif"
                font.weight: Font.Medium
                elide: Text.ElideRight
                Layout.fillWidth: true
                Layout.preferredWidth: 0
              }
            }

            GhostIconButton {
              iconText: inspectorRoot.showPasswordRevealed ? "\uf070" : "\uf06e"
              tooltip: inspectorRoot.showPasswordRevealed ? "Hide password" : "Show password"
              onClicked: inspectorRoot.togglePasswordRevealed()
            }
            GhostIconButton {
              iconText: "\uf0c5"
              tooltip: "Copy password"
              onClicked: inspectorRoot.copyRequested(inspectorRoot.item.login.password, true, "password")
            }
          }

          // Divider (if password/username and uris)
          Rectangle {
            visible: Boolean(inspectorRoot.item && inspectorRoot.item.login && (inspectorRoot.item.login.password || inspectorRoot.item.login.username) && inspectorRoot.getProcessedUris(inspectorRoot.item).length > 0)
            Layout.fillWidth: true
            height: 1
            color: inspectorRoot.borderColor
          }

          // Websites / App Schemes list
          Repeater {
            model: inspectorRoot.getProcessedUris(inspectorRoot.item)

            ColumnLayout {
              id: uriWrapper
              Layout.fillWidth: true
              spacing: 8

              property var entryData: modelData
              property string labelText: (modelData && modelData.label) ? modelData.label : "Website"
              property string displayUri: (modelData && modelData.displayUri) ? modelData.displayUri : ""
              property string rawUri: (modelData && modelData.rawUri) ? modelData.rawUri : ""
              property string targetUri: (modelData && modelData.targetUri) ? modelData.targetUri : ""
              property bool isApp: Boolean(modelData && modelData.isApp)

              Rectangle {
                visible: index > 0
                Layout.fillWidth: true
                height: 1
                color: inspectorRoot.borderColor
              }

              RowLayout {
                Layout.fillWidth: true
                spacing: 8

                ColumnLayout {
                  Layout.fillWidth: true
                  Layout.preferredWidth: 0
                  spacing: 2
                  Text { text: uriWrapper.labelText; color: inspectorRoot.muted; font.pixelSize: inspectorRoot.keyPixelSize }
                  Text {
                    text: uriWrapper.displayUri
                    color: inspectorRoot.foreground
                    font.pixelSize: inspectorRoot.valuePixelSize
                    font.weight: Font.Medium
                    elide: Text.ElideRight
                    Layout.fillWidth: true
                    Layout.preferredWidth: 0
                  }
                }

                GhostIconButton {
                  iconText: "\uf08e"
                  tooltip: uriWrapper.isApp ? "Open app scheme" : "Open website"
                  onClicked: {
                    var u = uriWrapper.targetUri
                    if (!uriWrapper.isApp && !u.match(/^https?:\/\//i)) u = "https://" + u
                    Qt.openUrlExternally(u)
                  }
                }

                GhostIconButton {
                  iconText: "\uf0c5"
                  tooltip: uriWrapper.isApp ? "Copy app scheme" : "Copy website URL"
                  onClicked: inspectorRoot.copyRequested(uriWrapper.displayUri, false, uriWrapper.isApp ? "app scheme" : "website URL")
                }
              }
            }
          }

          // Divider (if totp)
          Rectangle {
            visible: Boolean(inspectorRoot.item && inspectorRoot.item.login && (inspectorRoot.item.login.totp || inspectorRoot.item.login.has_totp))
            Layout.fillWidth: true
            height: 1
            color: inspectorRoot.borderColor
          }

          // TOTP Countdown & Verification Code
          ColumnLayout {
            visible: Boolean(inspectorRoot.item && inspectorRoot.item.login && (inspectorRoot.item.login.totp || inspectorRoot.item.login.has_totp))
            Layout.fillWidth: true
            spacing: 4

            RowLayout {
              Layout.fillWidth: true
              spacing: 8

              ColumnLayout {
                Layout.fillWidth: true
                Layout.preferredWidth: 0
                spacing: 2

                RowLayout {
                  spacing: 6
                  Text { text: "TOTP Code"; color: inspectorRoot.muted; font.pixelSize: inspectorRoot.keyPixelSize }
                  Text {
                    text: (inspectorRoot.currentTotp.ttl || 30) + "s"
                    color: (inspectorRoot.currentTotp.ttl > 5) ? inspectorRoot.muted : StatusPalette.danger
                    font.pixelSize: inspectorRoot.keyPixelSize
                  }
                }

                Text {
                  text: inspectorRoot.currentTotp.code || "Generating..."
                  color: inspectorRoot.accent
                  font.pixelSize: Style.font.title
                  font.family: "monospace"
                  font.weight: Font.Bold
                  elide: Text.ElideRight
                  Layout.fillWidth: true
                  Layout.preferredWidth: 0
                }
              }

              GhostIconButton {
                iconText: "\uf0c5"
                tooltip: "Copy TOTP code"
                onClicked: inspectorRoot.copyRequested(inspectorRoot.currentTotp.code, true, "TOTP code")
              }
            }

            // Progress Bar
            Rectangle {
              Layout.fillWidth: true
              height: 3
              radius: 2
              color: Qt.rgba(inspectorRoot.foreground.r, inspectorRoot.foreground.g, inspectorRoot.foreground.b, 0.1)

              Rectangle {
                height: parent.height
                radius: 2
                width: parent.width * ((inspectorRoot.currentTotp.ttl || 30) / (inspectorRoot.currentTotp.period || 30))
                color: (inspectorRoot.currentTotp.ttl > 5) ? inspectorRoot.accent : StatusPalette.danger
              }
            }
          }

          // Divider (if passkey)
          Rectangle {
            visible: Boolean(inspectorRoot.item && inspectorRoot.item.login && inspectorRoot.item.login.has_passkey)
            Layout.fillWidth: true
            height: 1
            color: inspectorRoot.borderColor
          }

          // Passkey Status & Creation Date
          RowLayout {
            visible: Boolean(inspectorRoot.item && inspectorRoot.item.login && inspectorRoot.item.login.has_passkey)
            Layout.fillWidth: true
            spacing: 8

            ColumnLayout {
              Layout.fillWidth: true
              Layout.preferredWidth: 0
              spacing: 2

              Text { text: "Passkey"; color: inspectorRoot.muted; font.pixelSize: inspectorRoot.keyPixelSize }
              Text {
                text: (inspectorRoot.item && inspectorRoot.item.login && inspectorRoot.item.login.passkey_created_at) ? ("Created " + inspectorRoot.formatDateTime(inspectorRoot.item.login.passkey_created_at)) : "Stored in vault"
                color: inspectorRoot.foreground
                font.pixelSize: inspectorRoot.valuePixelSize
                elide: Text.ElideRight
                Layout.fillWidth: true
                Layout.preferredWidth: 0
              }
            }
          }
        }
      }

      // --------------------------------------------------
      // CARD DETAILS SECTION
      // --------------------------------------------------
      Rectangle {
        visible: Boolean(inspectorRoot.item && inspectorRoot.item.card)
        Layout.fillWidth: true
        implicitHeight: cardColumnLayout.implicitHeight + 20
        radius: 6
        color: Commons.Color.popups.background
        border.color: inspectorRoot.borderColor
        border.width: 1

        ColumnLayout {
          id: cardColumnLayout
          anchors.fill: parent
          anchors.margins: 10
          spacing: 8

          // Cardholder
          RowLayout {
            visible: Boolean(inspectorRoot.item && inspectorRoot.item.card && inspectorRoot.item.card.cardholderName)
            Layout.fillWidth: true
            spacing: 8

            ColumnLayout {
              Layout.fillWidth: true
              Layout.preferredWidth: 0
              spacing: 2
              Text { text: "Cardholder"; color: inspectorRoot.muted; font.pixelSize: inspectorRoot.keyPixelSize }
              Text {
                text: (inspectorRoot.item && inspectorRoot.item.card) ? (inspectorRoot.item.card.cardholderName || "") : ""
                color: inspectorRoot.foreground
                font.pixelSize: inspectorRoot.valuePixelSize
                font.weight: Font.Medium
                elide: Text.ElideRight
                Layout.fillWidth: true
                Layout.preferredWidth: 0
              }
            }

            GhostIconButton {
              iconText: "\uf0c5"
              tooltip: "Copy cardholder"
              onClicked: inspectorRoot.copyRequested(inspectorRoot.item.card.cardholderName, false, "cardholder name")
            }
          }

          // Divider
          Rectangle {
            visible: Boolean(inspectorRoot.item && inspectorRoot.item.card && inspectorRoot.item.card.cardholderName && inspectorRoot.item.card.brand)
            Layout.fillWidth: true
            height: 1
            color: inspectorRoot.borderColor
          }

          // Card Brand
          RowLayout {
            visible: Boolean(inspectorRoot.item && inspectorRoot.item.card && inspectorRoot.item.card.brand)
            Layout.fillWidth: true
            spacing: 8

            ColumnLayout {
              Layout.fillWidth: true
              Layout.preferredWidth: 0
              spacing: 2
              Text { text: "Brand"; color: inspectorRoot.muted; font.pixelSize: inspectorRoot.keyPixelSize }
              Text {
                text: (inspectorRoot.item && inspectorRoot.item.card) ? (inspectorRoot.item.card.brand || "") : ""
                color: inspectorRoot.foreground
                font.pixelSize: inspectorRoot.valuePixelSize
                font.weight: Font.Medium
                elide: Text.ElideRight
                Layout.fillWidth: true
                Layout.preferredWidth: 0
              }
            }
          }

          // Divider
          Rectangle {
            visible: Boolean(inspectorRoot.item && inspectorRoot.item.card && inspectorRoot.item.card.number)
            Layout.fillWidth: true
            height: 1
            color: inspectorRoot.borderColor
          }

          // Card Number (Protected)
          RowLayout {
            visible: Boolean(inspectorRoot.item && inspectorRoot.item.card && inspectorRoot.item.card.number)
            Layout.fillWidth: true
            spacing: 8

            ColumnLayout {
              Layout.fillWidth: true
              Layout.preferredWidth: 0
              spacing: 2
              Text { text: "Card Number"; color: inspectorRoot.muted; font.pixelSize: inspectorRoot.keyPixelSize }
              Text {
                text: (inspectorRoot.item && inspectorRoot.item.card) ? (inspectorRoot.showCardNumberRevealed ? inspectorRoot.formatRevealedCardNumber(inspectorRoot.item.card.number) : inspectorRoot.formatMaskedCardNumber(inspectorRoot.item.card.number)) : ""
                color: inspectorRoot.foreground
                font.pixelSize: inspectorRoot.valuePixelSize
                font.family: "monospace"
                font.weight: Font.Medium
                elide: Text.ElideRight
                Layout.fillWidth: true
                Layout.preferredWidth: 0
              }
            }

            GhostIconButton {
              iconText: inspectorRoot.showCardNumberRevealed ? "\uf070" : "\uf06e"
              tooltip: inspectorRoot.showCardNumberRevealed ? "Hide card number" : "Show card number"
              onClicked: inspectorRoot.toggleCardNumberRevealed()
            }
            GhostIconButton {
              iconText: "\uf0c5"
              tooltip: "Copy card number"
              onClicked: inspectorRoot.copyRequested(CardFormatter.sanitizeCardNumberForCopy(inspectorRoot.item.card.number), true, "card number")
            }
          }

          // Divider
          Rectangle {
            visible: Boolean(inspectorRoot.item && inspectorRoot.item.card && (inspectorRoot.item.card.expMonth || inspectorRoot.item.card.expYear))
            Layout.fillWidth: true
            height: 1
            color: inspectorRoot.borderColor
          }

          // Expires
          RowLayout {
            visible: Boolean(inspectorRoot.item && inspectorRoot.item.card && (inspectorRoot.item.card.expMonth || inspectorRoot.item.card.expYear))
            Layout.fillWidth: true
            spacing: 8

            ColumnLayout {
              Layout.fillWidth: true
              Layout.preferredWidth: 0
              spacing: 2
              Text { text: "Expires"; color: inspectorRoot.muted; font.pixelSize: inspectorRoot.keyPixelSize }
              Text {
                text: (inspectorRoot.item && inspectorRoot.item.card) ? ((inspectorRoot.item.card.expMonth || "") + " / " + (inspectorRoot.item.card.expYear || "")) : ""
                color: inspectorRoot.foreground
                font.pixelSize: inspectorRoot.valuePixelSize
                font.family: "monospace"
                font.weight: Font.Medium
                elide: Text.ElideRight
                Layout.fillWidth: true
                Layout.preferredWidth: 0
              }
            }

            GhostIconButton {
              iconText: "\uf0c5"
              tooltip: "Copy expiration date"
              onClicked: inspectorRoot.copyRequested((inspectorRoot.item.card.expMonth || "") + "/" + (inspectorRoot.item.card.expYear || ""), false, "expiration date")
            }
          }

          // Divider
          Rectangle {
            visible: Boolean(inspectorRoot.item && inspectorRoot.item.card && inspectorRoot.item.card.code)
            Layout.fillWidth: true
            height: 1
            color: inspectorRoot.borderColor
          }

          // Security Code / CVV (Protected)
          RowLayout {
            visible: Boolean(inspectorRoot.item && inspectorRoot.item.card && inspectorRoot.item.card.code)
            Layout.fillWidth: true
            spacing: 8

            ColumnLayout {
              Layout.fillWidth: true
              Layout.preferredWidth: 0
              spacing: 2
              Text { text: "Security Code"; color: inspectorRoot.muted; font.pixelSize: inspectorRoot.keyPixelSize }
              Text {
                text: (inspectorRoot.item && inspectorRoot.item.card) ? (inspectorRoot.showCardCodeRevealed ? (inspectorRoot.item.card.code || "") : "•••") : ""
                color: inspectorRoot.foreground
                font.pixelSize: inspectorRoot.valuePixelSize
                font.family: "monospace"
                font.weight: Font.Medium
                elide: Text.ElideRight
                Layout.fillWidth: true
                Layout.preferredWidth: 0
              }
            }

            GhostIconButton {
              iconText: inspectorRoot.showCardCodeRevealed ? "\uf070" : "\uf06e"
              tooltip: inspectorRoot.showCardCodeRevealed ? "Hide CVV" : "Show CVV"
              onClicked: inspectorRoot.toggleCardCodeRevealed()
            }
            GhostIconButton {
              iconText: "\uf0c5"
              tooltip: "Copy CVV"
              onClicked: inspectorRoot.copyRequested(inspectorRoot.item.card.code, true, "CVV")
            }
          }
        }
      }

      // --------------------------------------------------
      // IDENTITY DETAILS SECTION
      // --------------------------------------------------
      Rectangle {
        visible: Boolean(inspectorRoot.item && inspectorRoot.item.identity)
        Layout.fillWidth: true
        implicitHeight: identityColumnLayout.implicitHeight + 20
        radius: 6
        color: Commons.Color.popups.background
        border.color: inspectorRoot.borderColor
        border.width: 1

        ColumnLayout {
          id: identityColumnLayout
          anchors.fill: parent
          anchors.margins: 10
          spacing: 8

          RowLayout {
            visible: Boolean(inspectorRoot.item && inspectorRoot.item.identity && (inspectorRoot.item.identity.firstName || inspectorRoot.item.identity.lastName))
            Layout.fillWidth: true
            spacing: 8

            ColumnLayout {
              Layout.fillWidth: true
              Layout.preferredWidth: 0
              spacing: 2
              Text { text: "Full Name"; color: inspectorRoot.muted; font.pixelSize: inspectorRoot.keyPixelSize }
              Text {
                text: (inspectorRoot.item && inspectorRoot.item.identity) ? [inspectorRoot.item.identity.title, inspectorRoot.item.identity.firstName, inspectorRoot.item.identity.middleName, inspectorRoot.item.identity.lastName].filter(Boolean).join(" ") : ""
                color: inspectorRoot.foreground
                font.pixelSize: inspectorRoot.valuePixelSize
                font.weight: Font.Medium
                elide: Text.ElideRight
                Layout.fillWidth: true
                Layout.preferredWidth: 0
              }
            }

            GhostIconButton {
              iconText: "\uf0c5"
              tooltip: "Copy full name"
              onClicked: {
                var n = [inspectorRoot.item.identity.title, inspectorRoot.item.identity.firstName, inspectorRoot.item.identity.middleName, inspectorRoot.item.identity.lastName].filter(Boolean).join(" ")
                inspectorRoot.copyRequested(n, false, "full name")
              }
            }
          }

          Rectangle {
            visible: Boolean(inspectorRoot.item && inspectorRoot.item.identity && inspectorRoot.item.identity.email)
            Layout.fillWidth: true
            height: 1
            color: inspectorRoot.borderColor
          }

          RowLayout {
            visible: Boolean(inspectorRoot.item && inspectorRoot.item.identity && inspectorRoot.item.identity.email)
            Layout.fillWidth: true
            spacing: 8

            ColumnLayout {
              Layout.fillWidth: true
              Layout.preferredWidth: 0
              spacing: 2
              Text { text: "Email"; color: inspectorRoot.muted; font.pixelSize: inspectorRoot.keyPixelSize }
              Text {
                text: (inspectorRoot.item && inspectorRoot.item.identity) ? (inspectorRoot.item.identity.email || "") : ""
                color: inspectorRoot.foreground
                font.pixelSize: inspectorRoot.valuePixelSize
                font.weight: Font.Medium
                elide: Text.ElideRight
                Layout.fillWidth: true
                Layout.preferredWidth: 0
              }
            }

            GhostIconButton {
              iconText: "\uf0c5"
              tooltip: "Copy email"
              onClicked: { if (inspectorRoot.item && inspectorRoot.item.identity) inspectorRoot.copyRequested(inspectorRoot.item.identity.email, false, "email") }
            }
          }

          Rectangle {
            visible: Boolean(inspectorRoot.item && inspectorRoot.item.identity && inspectorRoot.item.identity.phone)
            Layout.fillWidth: true
            height: 1
            color: inspectorRoot.borderColor
          }

          RowLayout {
            visible: Boolean(inspectorRoot.item && inspectorRoot.item.identity && inspectorRoot.item.identity.phone)
            Layout.fillWidth: true
            spacing: 8

            ColumnLayout {
              Layout.fillWidth: true
              Layout.preferredWidth: 0
              spacing: 2
              Text { text: "Phone"; color: inspectorRoot.muted; font.pixelSize: inspectorRoot.keyPixelSize }
              Text {
                text: (inspectorRoot.item && inspectorRoot.item.identity) ? (inspectorRoot.item.identity.phone || "") : ""
                color: inspectorRoot.foreground
                font.pixelSize: inspectorRoot.valuePixelSize
                font.weight: Font.Medium
                elide: Text.ElideRight
                Layout.fillWidth: true
                Layout.preferredWidth: 0
              }
            }

            GhostIconButton {
              iconText: "\uf0c5"
              tooltip: "Copy phone"
              onClicked: { if (inspectorRoot.item && inspectorRoot.item.identity) inspectorRoot.copyRequested(inspectorRoot.item.identity.phone, false, "phone number") }
            }
          }

          Rectangle {
            visible: Boolean(inspectorRoot.item && inspectorRoot.item.identity && (inspectorRoot.item.identity.address1 || inspectorRoot.item.identity.address2 || inspectorRoot.item.identity.address3 || inspectorRoot.item.identity.city || inspectorRoot.item.identity.state || inspectorRoot.item.identity.postalCode || inspectorRoot.item.identity.country))
            Layout.fillWidth: true
            height: 1
            color: inspectorRoot.borderColor
          }

          RowLayout {
            visible: Boolean(inspectorRoot.item && inspectorRoot.item.identity && (inspectorRoot.item.identity.address1 || inspectorRoot.item.identity.address2 || inspectorRoot.item.identity.address3 || inspectorRoot.item.identity.city || inspectorRoot.item.identity.state || inspectorRoot.item.identity.postalCode || inspectorRoot.item.identity.country))
            Layout.fillWidth: true
            spacing: 8

            ColumnLayout {
              Layout.fillWidth: true
              Layout.preferredWidth: 0
              spacing: 2
              Text { text: "Address"; color: inspectorRoot.muted; font.pixelSize: inspectorRoot.keyPixelSize }
              Text {
                objectName: "identityAddressText"
                text: (inspectorRoot.item && inspectorRoot.item.identity) ? [inspectorRoot.item.identity.address1, inspectorRoot.item.identity.address2, inspectorRoot.item.identity.address3, inspectorRoot.item.identity.city, inspectorRoot.item.identity.state, inspectorRoot.item.identity.postalCode, inspectorRoot.item.identity.country].filter(Boolean).join(", ") : ""
                color: inspectorRoot.foreground
                font.pixelSize: inspectorRoot.valuePixelSize
                font.weight: Font.Medium
                elide: Text.ElideRight
                Layout.fillWidth: true
                Layout.preferredWidth: 0
              }
            }

            GhostIconButton {
              iconText: "\uf0c5"
              tooltip: "Copy address"
              onClicked: {
                var a = [inspectorRoot.item.identity.address1, inspectorRoot.item.identity.address2, inspectorRoot.item.identity.address3, inspectorRoot.item.identity.city, inspectorRoot.item.identity.state, inspectorRoot.item.identity.postalCode, inspectorRoot.item.identity.country].filter(Boolean).join(", ")
                inspectorRoot.copyRequested(a, false, "address")
              }
            }
          }
        }
      }

      // --------------------------------------------------
      // SSH KEY SECTION
      // --------------------------------------------------
      Rectangle {
        visible: Boolean(inspectorRoot.item && inspectorRoot.item.ssh_key)
        Layout.fillWidth: true
        implicitHeight: sshKeyColumnLayout.implicitHeight + 20
        radius: 6
        color: Commons.Color.popups.background
        border.color: inspectorRoot.borderColor
        border.width: 1

        ColumnLayout {
          id: sshKeyColumnLayout
          anchors.fill: parent
          anchors.margins: 10
          spacing: 8

          RowLayout {
            visible: Boolean(inspectorRoot.item && inspectorRoot.item.ssh_key && inspectorRoot.item.ssh_key.private_key)
            Layout.fillWidth: true
            spacing: 8

            ColumnLayout {
              Layout.fillWidth: true
              Layout.preferredWidth: 0
              spacing: 2
              Text { text: "Private Key"; color: inspectorRoot.muted; font.pixelSize: inspectorRoot.keyPixelSize }
              Text {
                text: (inspectorRoot.item && inspectorRoot.item.ssh_key) ? (inspectorRoot.showPrivateKeyRevealed ? (inspectorRoot.item.ssh_key.private_key || "") : "••••••••••••••••") : ""
                color: inspectorRoot.foreground
                font.pixelSize: inspectorRoot.valuePixelSize
                font.family: "monospace"
                font.weight: Font.Medium
                wrapMode: Text.WrapAnywhere
                Layout.fillWidth: true
                Layout.preferredWidth: 0
              }
            }

            GhostIconButton {
              iconText: inspectorRoot.showPrivateKeyRevealed ? "\uf070" : "\uf06e"
              tooltip: inspectorRoot.showPrivateKeyRevealed ? "Hide private key" : "Show private key"
              onClicked: inspectorRoot.togglePrivateKeyRevealed()
            }
            GhostIconButton {
              iconText: "\uf0c5"
              tooltip: "Copy private key"
              onClicked: { if (inspectorRoot.item && inspectorRoot.item.ssh_key) inspectorRoot.copyRequested(inspectorRoot.item.ssh_key.private_key, true, "SSH private key") }
            }
            GhostIconButton {
              iconText: "\uf093"
              tooltip: "Export SSH key to ~/.ssh"
              onClicked: { if (inspectorRoot.item) inspectorRoot.exportSshKeyRequested(inspectorRoot.item) }
            }
          }

          Rectangle {
            visible: Boolean(inspectorRoot.item && inspectorRoot.item.ssh_key && inspectorRoot.item.ssh_key.private_key && (inspectorRoot.item.ssh_key.public_key || inspectorRoot.item.ssh_key.fingerprint))
            Layout.fillWidth: true
            height: 1
            color: inspectorRoot.borderColor
          }

          RowLayout {
            visible: Boolean(inspectorRoot.item && inspectorRoot.item.ssh_key && inspectorRoot.item.ssh_key.public_key)
            Layout.fillWidth: true
            spacing: 8

            ColumnLayout {
              Layout.fillWidth: true
              Layout.preferredWidth: 0
              spacing: 2
              Text { text: "Public Key"; color: inspectorRoot.muted; font.pixelSize: inspectorRoot.keyPixelSize }
              Text {
                text: (inspectorRoot.item && inspectorRoot.item.ssh_key) ? (inspectorRoot.item.ssh_key.public_key || "") : ""
                color: inspectorRoot.foreground
                font.pixelSize: inspectorRoot.valuePixelSize
                font.family: "monospace"
                font.weight: Font.Medium
                wrapMode: Text.WrapAnywhere
                Layout.fillWidth: true
                Layout.preferredWidth: 0
              }
            }

            GhostIconButton {
              iconText: "\uf0c5"
              tooltip: "Copy public key"
              onClicked: { if (inspectorRoot.item && inspectorRoot.item.ssh_key) inspectorRoot.copyRequested(inspectorRoot.item.ssh_key.public_key, false, "SSH public key") }
            }
          }

          Rectangle {
            visible: Boolean(inspectorRoot.item && inspectorRoot.item.ssh_key && inspectorRoot.item.ssh_key.public_key && inspectorRoot.item.ssh_key.fingerprint)
            Layout.fillWidth: true
            height: 1
            color: inspectorRoot.borderColor
          }

          RowLayout {
            visible: Boolean(inspectorRoot.item && inspectorRoot.item.ssh_key && inspectorRoot.item.ssh_key.fingerprint)
            Layout.fillWidth: true
            spacing: 8

            ColumnLayout {
              Layout.fillWidth: true
              Layout.preferredWidth: 0
              spacing: 2
              Text { text: "Fingerprint"; color: inspectorRoot.muted; font.pixelSize: inspectorRoot.keyPixelSize }
              Text {
                text: (inspectorRoot.item && inspectorRoot.item.ssh_key) ? (inspectorRoot.item.ssh_key.fingerprint || "") : ""
                color: inspectorRoot.foreground
                font.pixelSize: inspectorRoot.valuePixelSize
                font.family: "monospace"
                font.weight: Font.Medium
                wrapMode: Text.WrapAnywhere
                Layout.fillWidth: true
                Layout.preferredWidth: 0
              }
            }

            GhostIconButton {
              iconText: "\uf0c5"
              tooltip: "Copy fingerprint"
              onClicked: { if (inspectorRoot.item && inspectorRoot.item.ssh_key) inspectorRoot.copyRequested(inspectorRoot.item.ssh_key.fingerprint, false, "fingerprint") }
            }
          }
        }
      }

      // --------------------------------------------------
      // SECURE NOTE SECTION
      // --------------------------------------------------
      Rectangle {
        visible: Boolean(inspectorRoot.item && inspectorRoot.item.notes)
        Layout.fillWidth: true
        implicitHeight: notesColumnLayout.implicitHeight + 20
        radius: 6
        color: Commons.Color.popups.background
        border.color: inspectorRoot.borderColor
        border.width: 1

        ColumnLayout {
          id: notesColumnLayout
          anchors.fill: parent
          anchors.margins: 10
          spacing: 8

          RowLayout {
            Layout.fillWidth: true
            Text { text: "Notes"; color: inspectorRoot.muted; font.pixelSize: inspectorRoot.keyPixelSize }
            Item { Layout.fillWidth: true }
            GhostIconButton {
              iconText: "\uf0c5"
              tooltip: "Copy notes"
              onClicked: { if (inspectorRoot.item) inspectorRoot.copyRequested(inspectorRoot.item.notes, false, "notes") }
            }
          }

          Rectangle { Layout.fillWidth: true; height: 1; color: inspectorRoot.borderColor }

          Text {
            Layout.fillWidth: true
            Layout.preferredWidth: 0
            text: inspectorRoot.item ? (inspectorRoot.item.notes || "") : ""
            color: inspectorRoot.foreground
            font.pixelSize: inspectorRoot.valuePixelSize
            lineHeight: 1.35
            wrapMode: Text.WrapAnywhere
            textFormat: Text.PlainText
          }
        }
      }

      // Empty Secure Note Placeholder
      Rectangle {
        visible: Boolean(inspectorRoot.item && inspectorRoot.item.type_name === "note" && !inspectorRoot.item.notes && (!inspectorRoot.item.fields || inspectorRoot.item.fields.length === 0) && (!inspectorRoot.item.attachments || inspectorRoot.item.attachments.length === 0))
        Layout.fillWidth: true
        height: 60
        radius: 6
        color: Commons.Color.popups.background
        border.color: inspectorRoot.borderColor
        border.width: 1

        RowLayout {
          anchors.centerIn: parent
          spacing: 6
          Text {
            text: "\uf0f6"
            font.family: inspectorRoot.fontFamily
            color: inspectorRoot.muted
            font.pixelSize: Style.font.body
          }
          Text {
            text: "This secure note has no text or custom fields."
            color: inspectorRoot.muted
            font.pixelSize: Style.font.bodySmall
          }
        }
      }

      // --------------------------------------------------
      // CUSTOM FIELDS SECTION
      // --------------------------------------------------
      Rectangle {
        visible: Boolean(inspectorRoot.item && inspectorRoot.item.fields && inspectorRoot.item.fields.length > 0)
        Layout.fillWidth: true
        implicitHeight: customFieldsColumnLayout.implicitHeight + 20
        radius: 6
        color: Commons.Color.popups.background
        border.color: inspectorRoot.borderColor
        border.width: 1

        ColumnLayout {
          id: customFieldsColumnLayout
          anchors.fill: parent
          anchors.margins: 10
          spacing: 8

          Text {
            text: "Custom Fields"
            color: inspectorRoot.muted
            font.pixelSize: inspectorRoot.keyPixelSize
          }

          Repeater {
            model: (inspectorRoot.item && inspectorRoot.item.fields) ? inspectorRoot.item.fields : []

            ColumnLayout {
              id: customFieldRow
              Layout.fillWidth: true
              spacing: 8

              property bool isHiddenField: Boolean(modelData && modelData.type === 1)
              property bool itemRevealed: false
              property bool isRevealed: itemRevealed || inspectorRoot.showCustomHiddenRevealed

              Rectangle {
                Layout.fillWidth: true
                height: 1
                color: inspectorRoot.borderColor
              }

              RowLayout {
                Layout.fillWidth: true
                spacing: 8

                ColumnLayout {
                  Layout.fillWidth: true
                  Layout.preferredWidth: 0
                  spacing: 2

                  Text {
                    text: modelData.name || "Field"
                    color: inspectorRoot.muted
                    font.pixelSize: inspectorRoot.keyPixelSize
                    elide: Text.ElideRight
                    Layout.fillWidth: true
                    Layout.preferredWidth: 0
                  }

                  Text {
                    text: (modelData.type === 1 && !customFieldRow.isRevealed) ? "••••••••••••••••" : (modelData.value || "")
                    color: inspectorRoot.foreground
                    font.pixelSize: inspectorRoot.valuePixelSize
                    font.family: (modelData.type === 1 && !customFieldRow.isRevealed) ? "monospace" : "sans-serif"
                    font.weight: Font.Medium
                    elide: Text.ElideRight
                    Layout.fillWidth: true
                    Layout.preferredWidth: 0
                  }
                }

                // Ghost Reveal Button (for hidden custom fields)
                GhostIconButton {
                  visible: modelData.type === 1
                  iconText: customFieldRow.isRevealed ? "\uf070" : "\uf06e"
                  tooltip: customFieldRow.isRevealed ? "Hide field" : "Show field"
                  onClicked: {
                    if (inspectorRoot.showCustomHiddenRevealed) {
                      customFieldRow.itemRevealed = false
                    } else {
                      customFieldRow.itemRevealed = !customFieldRow.itemRevealed
                    }
                  }
                }

                // Ghost Copy Button
                GhostIconButton {
                  iconText: "\uf0c5"
                  tooltip: "Copy field value"
                  onClicked: inspectorRoot.copyRequested(modelData.value || "", modelData.type === 1, modelData.name || "field")
                }
              }
            }
          }
        }
      }

      // --------------------------------------------------
      // ATTACHMENTS LIST SECTION
      // --------------------------------------------------
      Rectangle {
        objectName: "attachmentsSection"
        visible: Boolean(
          inspectorRoot.item && (
            (inspectorRoot.item.attachments && inspectorRoot.item.attachments.length > 0)
            || CipherMutation.canShowAttachmentMutationControls(inspectorRoot.item)
          )
        )
        Layout.fillWidth: true
        implicitHeight: attachmentsColumnLayout.implicitHeight + 20
        radius: 6
        color: Commons.Color.popups.background
        border.color: inspectorRoot.borderColor
        border.width: 1

        ColumnLayout {
          id: attachmentsColumnLayout
          anchors.fill: parent
          anchors.margins: 10
          spacing: 8

          RowLayout {
            Layout.fillWidth: true
            spacing: 8

            Text {
              objectName: "attachmentsHeaderTitle"
              text: "Attachments (" + (inspectorRoot.item ? (inspectorRoot.item.attachments ? inspectorRoot.item.attachments.length : 0) : 0) + ")"
              color: inspectorRoot.muted
              font.pixelSize: inspectorRoot.keyPixelSize
            }

            Item { Layout.fillWidth: true }

            Text {
              objectName: "attachmentBusyLabel"
              visible: inspectorRoot.isAttachmentMutating
              text: "Updating..."
              color: inspectorRoot.muted
              font.pixelSize: Style.font.caption
            }

            Rectangle {
              id: attachFileButton
              objectName: "attachFileButton"
              property string tooltip: CipherMutation.canMutateAttachments(inspectorRoot.item)
                ? "Attach file"
                : (CipherMutation.attachmentMutationGuardError(inspectorRoot.item) || "Attach unavailable")
              visible: CipherMutation.canShowAttachmentMutationControls(inspectorRoot.item)
              enabled: !inspectorRoot.isAttachmentMutating && CipherMutation.canMutateAttachments(inspectorRoot.item)
              implicitWidth: attachBtnRow.implicitWidth + 14
              implicitHeight: 24
              radius: 4
              opacity: enabled ? 1.0 : 0.45
              color: attachMouse.containsMouse && enabled
                ? Qt.rgba(inspectorRoot.accent.r, inspectorRoot.accent.g, inspectorRoot.accent.b, 0.16)
                : Qt.rgba(inspectorRoot.foreground.r, inspectorRoot.foreground.g, inspectorRoot.foreground.b, 0.06)
              border.color: attachMouse.containsMouse && enabled ? inspectorRoot.accent : inspectorRoot.borderColor
              border.width: 1
              ToolTip.visible: Boolean(tooltip && attachMouse.containsMouse)
              ToolTip.delay: 400
              ToolTip.text: tooltip

              RowLayout {
                id: attachBtnRow
                anchors.centerIn: parent
                spacing: 4

                Text {
                  text: "+ Attach"
                  color: attachMouse.containsMouse && attachFileButton.enabled ? inspectorRoot.accent : inspectorRoot.foreground
                  font.pixelSize: Style.font.caption
                  font.weight: Font.Medium
                }
              }

              MouseArea {
                id: attachMouse
                anchors.fill: parent
                hoverEnabled: true
                enabled: attachFileButton.enabled
                cursorShape: enabled ? Qt.PointingHandCursor : Qt.ArrowCursor
                onClicked: inspectorRoot.uploadAttachmentRequested(inspectorRoot.item)
              }
            }
          }

          // Attachment Error Alert Banner
          Rectangle {
            objectName: "attachmentErrorBanner"
            visible: Boolean(inspectorRoot.attachmentErrorMessage)
            Layout.fillWidth: true
            implicitHeight: attachmentErrText.implicitHeight + 12
            radius: 4
            color: StatusPalette.tint(StatusPalette.error, 0.15)
            border.color: StatusPalette.error
            border.width: 1

            RowLayout {
              anchors.fill: parent
              anchors.margins: 6
              spacing: 6

              Text {
                text: "\uf06a"
                font.family: inspectorRoot.fontFamily
                font.pixelSize: Style.font.bodySmall
                color: StatusPalette.danger
              }

              Text {
                id: attachmentErrText
                text: inspectorRoot.attachmentErrorMessage
                color: StatusPalette.labelOnTint(StatusPalette.error, 0.15, Commons.Color.popups.background)
                font.pixelSize: Style.font.bodySmall
                Layout.fillWidth: true
                wrapMode: Text.Wrap
              }
            }
          }

          // Empty state helper when N == 0
          Text {
            objectName: "attachmentsEmptyLabel"
            visible: Boolean(
              inspectorRoot.item
              && (!inspectorRoot.item.attachments || inspectorRoot.item.attachments.length === 0)
            )
            Layout.fillWidth: true
            text: "No attachments yet."
            color: inspectorRoot.muted
            font.pixelSize: Style.font.caption
          }

          Repeater {
            model: (inspectorRoot.item && inspectorRoot.item.attachments) ? inspectorRoot.item.attachments : []

            ColumnLayout {
              Layout.fillWidth: true
              spacing: 8

              Rectangle {
                Layout.fillWidth: true
                height: 1
                color: inspectorRoot.borderColor
              }

              RowLayout {
                Layout.fillWidth: true
                spacing: 8

                Text {
                  text: inspectorRoot.getAttachmentIcon(modelData.fileName)
                  font.family: inspectorRoot.fontFamily
                  font.pixelSize: Style.font.title
                  color: inspectorRoot.muted
                }

                ColumnLayout {
                  Layout.fillWidth: true
                  Layout.preferredWidth: 0
                  spacing: 1

                  Text {
                    text: modelData.fileName || "attachment"
                    color: inspectorRoot.foreground
                    font.pixelSize: Style.font.bodySmall
                    font.weight: Font.Medium
                    elide: Text.ElideRight
                    Layout.fillWidth: true
                    Layout.preferredWidth: 0
                  }
                  Text {
                    text: modelData.sizeName || inspectorRoot.formatFileSize(modelData.size)
                    color: inspectorRoot.muted
                    font.pixelSize: Style.font.caption
                  }
                }

                // View / Preview Ghost Button (Only for previewable attachments)
                GhostIconButton {
                  visible: inspectorRoot.isAttachmentPreviewable(modelData.fileName)
                  enabled: !inspectorRoot.isAttachmentMutating
                  iconText: (inspectorRoot.loadingAttachmentId === (modelData.id || modelData.fileName)) ? "\uf021" : "\uf06e"
                  tooltip: "Preview attachment"
                  onClicked: inspectorRoot.viewAttachmentRequested(inspectorRoot.item, modelData)
                }

                // Download Ghost Button
                GhostIconButton {
                  enabled: !inspectorRoot.isAttachmentMutating
                  iconText: "\uf019"
                  tooltip: "Download attachment"
                  onClicked: inspectorRoot.downloadAttachmentRequested(inspectorRoot.item, modelData)
                }

                // Delete Attachment Ghost Button
                GhostIconButton {
                  objectName: "deleteAttachmentButton_" + index
                  visible: CipherMutation.canShowAttachmentMutationControls(inspectorRoot.item)
                  enabled: !inspectorRoot.isAttachmentMutating && CipherMutation.canMutateAttachments(inspectorRoot.item)
                  iconText: "\uf1f8"
                  tooltip: CipherMutation.canMutateAttachments(inspectorRoot.item)
                    ? "Delete attachment"
                    : (CipherMutation.attachmentMutationGuardError(inspectorRoot.item) || "Delete attachment unavailable")
                  onClicked: inspectorRoot.deleteAttachmentRequested(inspectorRoot.item, modelData)
                }
              }
            }
          }
        }
      }

      // --------------------------------------------------
      // ITEM HISTORY SECTION
      // --------------------------------------------------
      Rectangle {
        visible: Boolean(inspectorRoot.item && (inspectorRoot.item.created_at || inspectorRoot.item.updated_at))
        Layout.fillWidth: true
        implicitHeight: historyColumnLayout.implicitHeight + 20
        radius: 6
        color: Commons.Color.popups.background
        border.color: inspectorRoot.borderColor
        border.width: 1

        ColumnLayout {
          id: historyColumnLayout
          anchors.fill: parent
          anchors.margins: 10
          spacing: 8

          Text {
            text: "Item history"
            color: inspectorRoot.muted
            font.pixelSize: inspectorRoot.keyPixelSize
          }

          // Created At
          ColumnLayout {
            visible: Boolean(inspectorRoot.item && inspectorRoot.item.created_at)
            Layout.fillWidth: true
            spacing: 8

            Rectangle {
              Layout.fillWidth: true
              height: 1
              color: inspectorRoot.borderColor
            }

            RowLayout {
              Layout.fillWidth: true
              spacing: 8

              ColumnLayout {
                Layout.fillWidth: true
                Layout.preferredWidth: 0
                spacing: 2
                Text { text: "Created"; color: inspectorRoot.muted; font.pixelSize: inspectorRoot.keyPixelSize }
                Text {
                  text: (inspectorRoot.item && inspectorRoot.item.created_at) ? inspectorRoot.formatDateTime(inspectorRoot.item.created_at) : ""
                  color: inspectorRoot.foreground
                  font.pixelSize: inspectorRoot.valuePixelSize
                  font.weight: Font.Medium
                  elide: Text.ElideRight
                  Layout.fillWidth: true
                  Layout.preferredWidth: 0
                }
              }
            }
          }

          // Updated At
          ColumnLayout {
            visible: Boolean(inspectorRoot.item && inspectorRoot.item.updated_at)
            Layout.fillWidth: true
            spacing: 8

            Rectangle {
              visible: Boolean(inspectorRoot.item && inspectorRoot.item.created_at)
              Layout.fillWidth: true
              height: 1
              color: inspectorRoot.borderColor
            }

            RowLayout {
              Layout.fillWidth: true
              spacing: 8

              ColumnLayout {
                Layout.fillWidth: true
                Layout.preferredWidth: 0
                spacing: 2
                Text { text: "Updated"; color: inspectorRoot.muted; font.pixelSize: inspectorRoot.keyPixelSize }
                Text {
                  text: (inspectorRoot.item && inspectorRoot.item.updated_at) ? inspectorRoot.formatDateTime(inspectorRoot.item.updated_at) : ""
                  color: inspectorRoot.foreground
                  font.pixelSize: inspectorRoot.valuePixelSize
                  font.weight: Font.Medium
                  elide: Text.ElideRight
                  Layout.fillWidth: true
                  Layout.preferredWidth: 0
                }
              }
            }
          }

          // Password History Entry Button (Only for Login items with history)
          ColumnLayout {
            visible: Boolean(inspectorRoot.item && inspectorRoot.item.login && inspectorRoot.item.login.password_history && inspectorRoot.item.login.password_history.length > 0)
            Layout.fillWidth: true
            spacing: 8

            Rectangle {
              Layout.fillWidth: true
              height: 1
              color: inspectorRoot.borderColor
            }

            RowLayout {
              Layout.fillWidth: true
              spacing: 8

              ColumnLayout {
                Layout.fillWidth: true
                Layout.preferredWidth: 0
                spacing: 2
                Text { text: "Password History"; color: inspectorRoot.muted; font.pixelSize: inspectorRoot.keyPixelSize }
                Text {
                  text: (inspectorRoot.item && inspectorRoot.item.login && inspectorRoot.item.login.password_history) ? (inspectorRoot.item.login.password_history.length + " previous password(s)") : ""
                  color: inspectorRoot.foreground
                  font.pixelSize: inspectorRoot.valuePixelSize
                  font.weight: Font.Medium
                  elide: Text.ElideRight
                  Layout.fillWidth: true
                  Layout.preferredWidth: 0
                }
              }

              // View Password History Ghost Button
              GhostIconButton {
                iconText: "\uf1da"
                tooltip: "View password history (Ctrl+H)"
                onClicked: inspectorRoot.passwordHistoryRequested(inspectorRoot.item)
              }
            }
          }
        }
      }
    }
  }
}

