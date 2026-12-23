// SPDX-License-Identifier: LGPL-2.1-or-later
import QtQuick 2.0
import Sailfish.Silica 1.0
import Sailfish.Accounts 1.0
import com.jolla.settings.accounts 1.0
import org.netvfs.accounts 1.0

Page {
    id: page

    property QtObject agent
    property string provider

    property bool _loaded
    property bool _saving
    property var _pending
    property bool _retrySave
    property bool _testAfterSave
    property bool _updating
    property var _params: ({ "options": {} })
    property string _attention
    property string _storedBackupsPath
    property string _storedFilesRoot
    property bool _storedBackup
    property bool _storedFiles
    property string _storedName
    property string _testState
    property string _testText
    property string _testDetail
    property bool _testOffersUpdate

    readonly property string _backupService: NetVfsHelpers.backupServiceName(provider)
    readonly property string _filesService: NetVfsHelpers.filesServiceName(provider)
    readonly property bool _offersBackup: NetVfsProviders.offersService(provider, "backup")
                                          && NetVfsHelpers.isServiceInstalled(_backupService)
    readonly property bool _offersFiles: NetVfsProviders.offersService(provider, "files")
                                         && NetVfsHelpers.isServiceInstalled(_filesService)
    readonly property bool _backupAllowed: NetVfsHelpers.serviceAllowed(_params, "backup")
    readonly property bool _multipleAuthModes: (NetVfsProviders.descriptor(provider)["authModes"] || []).length > 1
    readonly property string _folderProblem: backupSwitch.checked
                                             ? NetVfsInput.backupsPathProblem(provider, folderField.text) : ""
    readonly property string _rootProblem: filesSwitch.checked && filesRootField.text.trim() !== ""
                                           ? NetVfsInput.backupsPathProblem(provider, filesRootField.text) : ""
    readonly property var _identity: NetVfsHelpers.identityFromPin(_option("host_key"))
    readonly property var _details: NetVfsProviders.details(provider, _params)

    readonly property string _rootPlaceholder: {
        var fields = NetVfsProviders.fields(provider, false)
        for (var i = 0; i < fields.length; ++i) {
            if (fields[i]["key"] === NetVfsHelpers.filesRootKey) {
                return NetVfsProviders.text(fields[i]["placeholder"] || "")
            }
        }
        return ""
    }

    function _option(key) {
        var options = _params["options"] || {}
        return options[key] !== undefined ? String(options[key]) : ""
    }

    function _readStored(values) {
        _params = NetVfsHelpers.paramsFromConfiguration(provider, values)
        _attention = NetVfsHelpers.attentionState(values)
    }

    function _load() {
        var backupValues = account.configurationValues(_backupService)
        var filesValues = account.configurationValues(_filesService)
        var storedPath = backupValues[NetVfsHelpers.backupsPathKey]
        var storedRoot = filesValues[NetVfsHelpers.filesRootKey]
        _readStored(account.configurationValues(""))
        _storedBackupsPath = storedPath ? String(storedPath) : NetVfsHelpers.defaultBackupsPath
        _storedFilesRoot = storedRoot ? String(storedRoot) : ""
        _storedBackup = _offersBackup && account.enabled && account.isEnabledWithService(_backupService)
        _storedFiles = _offersFiles && account.enabled && account.isEnabledWithService(_filesService)
        _storedName = account.displayName
        backupSwitch.checked = _storedBackup
        filesSwitch.checked = _storedFiles
        descriptionField.text = _storedName
        folderField.text = _storedBackupsPath
        filesRootField.text = _storedFilesRoot
        _loaded = true
    }

    function _saveService(name, on) {
        if (on) {
            account.enableWithService(name)
        } else {
            account.disableWithService(name)
        }
    }

    function _saveServices() {
        var backup = backupSwitch.checked && _backupAllowed
        var files = filesSwitch.checked
        if (!_retrySave && backup === _storedBackup && files === _storedFiles) {
            return false
        }
        account.enabled = backup || files
        if (_offersBackup && (_retrySave || backup !== _storedBackup)) {
            _saveService(_backupService, backup)
        }
        if (_offersFiles && (_retrySave || files !== _storedFiles)) {
            _saveService(_filesService, files)
        }
        _pending.backup = backup
        _pending.files = files
        return true
    }

    function _saveFolders() {
        var changed = false
        var path = NetVfsInput.cleanBackupsPath(provider, folderField.text)
        if (_offersBackup && _folderProblem === "" && folderField.text.trim() !== "" && (_retrySave || path !== _storedBackupsPath)) {
            account.setConfigurationValue(_backupService, NetVfsHelpers.backupsPathKey, path)
            _pending.path = path
            changed = true
        }
        var root = NetVfsInput.cleanBackupsPath(provider, filesRootField.text)
        if (_offersFiles && _rootProblem === "" && (_retrySave || root !== _storedFilesRoot)) {
            account.setConfigurationValue(_filesService, NetVfsHelpers.filesRootKey, root)
            _pending.root = root
            changed = true
        }
        return changed
    }

    function save(blocking) {
        if (!_loaded || _saving) {
            return false
        }
        _pending = { "backup": _storedBackup, "files": _storedFiles, "name": _storedName,
                     "path": _storedBackupsPath, "root": _storedFilesRoot }
        var changed = _saveServices()
        var name = descriptionField.text.trim()
        if (name.length > 0 && (_retrySave || name !== _storedName)) {
            account.displayName = name
            _pending.name = name
            changed = true
        }
        changed = _saveFolders() || changed
        if (!changed) {
            _pending = null
            return false
        }
        if (blocking) {
            account.blockingSync()
            _pending = null
            return false
        }
        _saving = true
        agent.delayDeletion = true
        account.sync()
        return true
    }

    function _accountStatusChanged() {
        if (account.status === Account.Initialized && !_loaded) {
            _load()
            return
        }
        var finished = account.status === Account.Synced || account.status === Account.Error
                || account.status === Account.Invalid
        if (_saving && finished) {
            _saving = false
            var test = _testAfterSave
            _testAfterSave = false
            _retrySave = account.status !== Account.Synced
            if (_retrySave) {
                //% "The account could not be saved."
                _finishTest("failed", qsTrId("settings-accounts-netvfs-la-setup_failed"), "", false)
            } else {
                _storedName = _pending.name
                _storedBackupsPath = _pending.path
                _storedFilesRoot = _pending.root
                _storedBackup = _pending.backup
                _storedFiles = _pending.files
                if (test) {
                    _runTest()
                }
            }
            _pending = null
            agent.delayDeletion = false
        }
    }

    function _updateCredentials() {
        save(false)
        probe.cancel()
        _testAfterSave = false
        _testState = ""
        _testText = ""
        _testDetail = ""
        _testOffersUpdate = false
        _updating = true
        credentialsUpdater.pushCredentialsUpdatePage(agent.accountId)
    }

    function _backFromUpdate() {
        if (!_updating || !_loaded) {
            return
        }
        _updating = false
        _readStored(NetVfsAccounts.configuration(agent.accountId))
    }

    function _testService() {
        return backupSwitch.checked && _offersBackup && _backupAllowed ? "backup" : "files"
    }

    function _startTest() {
        testReveal.cancel()
        _testState = "running"
        _testText = ""
        _testDetail = ""
        _testOffersUpdate = false
        _testAfterSave = true
        if (!_saving && !save(false)) {
            _testAfterSave = false
            _runTest()
        }
    }

    function _runTest() {
        probe.identify(_params)
    }

    function _identifiedForTest() {
        if (probe.identityStatus === NetVfsProbe.IdentityChanged) {
            //% "The server presented a different key than the one stored for this account. Use Update sign-in details to check it."
            _finishTest("failed", qsTrId("settings-accounts-netvfs-la-test_key_changed"), "", true)
            return
        }
        if (probe.identityStatus === NetVfsProbe.IdentityUnknown) {
            //% "The server's identity has not been confirmed for this account. Use Update sign-in details to check it."
            _finishTest("failed", qsTrId("settings-accounts-netvfs-la-test_identity_unknown"), "", true)
            return
        }
        probe.verifyAccount(agent.accountId, {}, _testService())
    }

    function _verifiedForTest() {
        var text = probe.freeBytes >= 0
                ? //% "The connection works. Free space on the server: %1"
                  qsTrId("settings-accounts-netvfs-la-test_ok_space").arg(Format.formatFileSize(probe.freeBytes))
                : //% "The connection works."
                  qsTrId("settings-accounts-netvfs-la-test_ok")
        _finishTest("ok", text, "", false)
    }

    function _testFailed() {
        var offerUpdate = probe.error === NetVfsProbe.AuthFailed || probe.error === NetVfsProbe.ServerIdentityChanged
        _finishTest("failed", probe.errorText, probe.errorDetail, offerUpdate)
    }

    function _finishTest(state, text, detail, offerUpdate) {
        _testState = state
        _testText = text
        _testDetail = detail
        _testOffersUpdate = offerUpdate
        testReveal.follow()
    }

    onStatusChanged: {
        if (status === PageStatus.Active) {
            _backFromUpdate()
        } else {
            testReveal.cancel()
        }
    }

    onPageContainerChanged: {
        if (pageContainer === null) {
            probe.cancel()
            save(false)
        }
    }

    Component.onDestruction: {
        if (status === PageStatus.Active) {
            save(true)
        }
    }

    Account {
        id: account

        identifier: page.agent ? page.agent.accountId : 0
        onStatusChanged: page._accountStatusChanged()
    }

    NetVfsProbe {
        id: probe

        onIdentified: page._identifiedForTest()
        onVerified: page._verifiedForTest()
        onFailed: page._testFailed()
    }

    AccountCredentialsUpdater {
        id: credentialsUpdater
    }

    ScrollToEnd {
        id: testReveal

        flickable: settingsFlickable
        target: testResult
        margin: Theme.paddingLarge
    }

    Component {
        id: consentComponent

        NetVfsConsentPage {}
    }

    SilicaFlickable {
        id: settingsFlickable

        anchors.fill: parent
        contentHeight: column.height + Theme.paddingLarge

        StandardAccountSettingsPullDownMenu {
            allowSync: false
            allowCredentialsUpdate: true
            allowDelete: true
            onCredentialsUpdateRequested: page._updateCredentials()
            onAccountDeletionRequested: {
                page.agent.accountDeletionRequested()
                pageStack.pop()
            }

            MenuItem {
                //% "Apps using network locations"
                text: qsTrId("settings-accounts-netvfs-me-consent_page")
                onClicked: pageStack.push(consentComponent)
            }
        }

        Column {
            id: column

            width: parent.width

            PageHeader {
                title: page.agent ? page.agent.accountsHeaderText : ""
            }

            AccountHeader {
                provider: page.provider
                title: page._storedName
                description: NetVfsProviders.descriptor(page.provider)["name"] || ""
            }

            Column {
                visible: page._attention !== ""
                width: parent.width
                spacing: Theme.paddingMedium

                Label {
                    x: Theme.horizontalPageMargin
                    width: parent.width - 2 * x
                    wrapMode: Text.Wrap
                    color: Theme.errorColor
                    text: NetVfsHelpers.attentionText(page._attention)
                }

                Button {
                    anchors.horizontalCenter: parent.horizontalCenter
                    //% "Update sign-in details"
                    text: qsTrId("settings-accounts-netvfs-bt-update_credentials")
                    onClicked: page._updateCredentials()
                }

                Item {
                    width: 1
                    height: Theme.paddingMedium
                }
            }

            TextField {
                id: descriptionField

                width: parent.width
                //% "Description"
                label: qsTrId("settings-accounts-netvfs-la-description")
                EnterKey.iconSource: "image://theme/icon-m-enter-close"
                EnterKey.onClicked: focus = false
            }

            SectionHeader {
                visible: backupSwitch.visible || filesSwitch.visible
                text: qsTrId("settings-accounts-netvfs-he-services")
            }

            ServiceSwitch {
                id: backupSwitch

                visible: page._offersBackup
                service: "backup"
                refusal: page._backupAllowed ? "" : NetVfsHelpers.serviceRefusalText(page._params, "backup")
            }

            TextField {
                id: folderField

                visible: page._offersBackup && backupSwitch.checked
                width: parent.width
                //% "Backups folder"
                label: qsTrId("settings-accounts-netvfs-la-backups_folder")
                inputMethodHints: Qt.ImhNoPredictiveText
                errorHighlight: page._folderProblem !== ""
                description: page._folderProblem
                EnterKey.iconSource: "image://theme/icon-m-enter-close"
                EnterKey.onClicked: focus = false
            }

            ServiceSwitch {
                id: filesSwitch

                visible: page._offersFiles
                service: "files"
            }

            TextField {
                id: filesRootField

                visible: page._offersFiles && filesSwitch.checked
                width: parent.width
                //% "Start folder"
                label: qsTrId("settings-accounts-netvfs-la-files_root")
                placeholderText: page._rootPlaceholder !== ""
                                 ? page._rootPlaceholder
                                 : //% "Default folder"
                                   qsTrId("settings-accounts-netvfs-ph-files_root")
                inputMethodHints: Qt.ImhNoPredictiveText
                errorHighlight: page._rootProblem !== ""
                description: page._rootProblem
                EnterKey.iconSource: "image://theme/icon-m-enter-close"
                EnterKey.onClicked: focus = false
            }

            Item {
                width: 1
                height: Theme.paddingMedium
            }

            Column {
                id: testResult

                width: parent.width
                spacing: Theme.paddingMedium

                Button {
                    anchors.horizontalCenter: parent.horizontalCenter
                    enabled: page._loaded && !page._saving && page._testState !== "running" && page._folderProblem === ""
                             && page._rootProblem === ""
                    //% "Test connection"
                    text: qsTrId("settings-accounts-netvfs-bt-test_connection")
                    onClicked: page._startTest()
                }

                Row {
                    visible: page._testState === "running"
                    x: Theme.horizontalPageMargin
                    spacing: Theme.paddingMedium

                    BusyIndicator {
                        size: BusyIndicatorSize.Small
                        running: parent.visible
                        anchors.verticalCenter: parent.verticalCenter
                    }

                    Label {
                        anchors.verticalCenter: parent.verticalCenter
                        color: Theme.highlightColor
                        //% "Testing the connection"
                        text: qsTrId("settings-accounts-netvfs-la-testing")
                    }
                }

                Label {
                    visible: page._testState === "ok" || page._testState === "failed"
                    x: Theme.horizontalPageMargin
                    width: parent.width - 2 * x
                    wrapMode: Text.Wrap
                    color: page._testState === "ok" ? Theme.highlightColor : Theme.errorColor
                    text: page._testText + (page._testDetail !== "" ? "\n" + page._testDetail : "")
                }

                Button {
                    visible: page._testOffersUpdate
                    anchors.horizontalCenter: parent.horizontalCenter
                    text: qsTrId("settings-accounts-netvfs-bt-update_credentials")
                    onClicked: page._updateCredentials()
                }
            }

            SectionHeader {
                //% "Server"
                text: qsTrId("settings-accounts-netvfs-he-server")
            }

            Repeater {
                model: page._details

                DetailItem {
                    label: modelData["label"]
                    value: modelData["value"]
                }
            }

            DetailItem {
                visible: page._multipleAuthModes
                //% "Sign-in method"
                label: qsTrId("settings-accounts-netvfs-la-sign_in_method")
                value: NetVfsHelpers.authModeText(page._option("auth_mode"))
            }

            SectionHeader {
                visible: page._identity["fingerprint"] !== undefined
                //% "Server key"
                text: qsTrId("settings-accounts-netvfs-he-server_key")
            }

            Label {
                visible: page._identity["fingerprint"] !== undefined
                x: Theme.horizontalPageMargin
                width: parent.width - 2 * x
                wrapMode: Text.WrapAnywhere
                font.family: "monospace"
                font.pixelSize: Theme.fontSizeExtraSmall
                color: Theme.highlightColor
                text: visible ? page._identity["algorithm"] + "\n" + page._identity["fingerprint"] : ""
            }

            SectionHeader {
                visible: page._option("public_key") !== ""
                //% "Public key"
                text: qsTrId("settings-accounts-netvfs-he-public_key")
            }

            Label {
                visible: page._option("public_key") !== ""
                x: Theme.horizontalPageMargin
                width: parent.width - 2 * x
                wrapMode: Text.WrapAnywhere
                font.family: "monospace"
                font.pixelSize: Theme.fontSizeExtraSmall
                color: Theme.highlightColor
                text: page._option("public_key")
            }

            Button {
                visible: page._option("public_key") !== ""
                anchors.horizontalCenter: parent.horizontalCenter
                //% "Copy to clipboard"
                text: qsTrId("settings-accounts-netvfs-bt-copy_public_key")
                onClicked: Clipboard.text = page._option("public_key")
            }
        }

        VerticalScrollDecorator {}
    }
}
