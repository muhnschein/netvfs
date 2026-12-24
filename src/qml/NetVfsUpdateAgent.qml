// SPDX-License-Identifier: LGPL-2.1-or-later
import QtQuick 2.0
import Sailfish.Silica 1.0
import Sailfish.Accounts 1.0
import com.jolla.settings.accounts 1.0
import org.netvfs.accounts 1.0

AccountCredentialsAgent {
    id: root

    property string provider

    property bool _started
    property bool _pageActive
    property var _storedParams: ({ "options": {} })
    property var _params: ({ "options": {} })
    property string _attention
    property string _storedPin
    property var _pinOptions: ({})
    property string _service: "backup"
    property string _folder
    property bool _secretless
    property string _authMode: "password"
    property string _secretKind: "password"
    property string _keySource: "generate"
    property string _password
    property bool _usingStoredSecret
    property bool _checkingSystemTrust
    property Item _busyPage
    property Item _credentialsPage
    property Item _keyPage

    property NetVfsProbe _probe: NetVfsProbe {
        onIdentified: root._identified()
        onVerified: root._verified()
        onFailed: root._probeFailed()
    }

    property SshKeyTool _keyTool: SshKeyTool {}

    property NetVfsAccountSetup _setup: NetVfsAccountSetup {
        onDone: root._updated()
        onFailed: root._setupFailed(text)
    }

    property Account _account: Account {
        identifier: root.accountId
        onStatusChanged: root._tryStart()
    }

    canCancelUpdate: true
    delayDeletion: _setup.busy

    function _option(params, key) {
        var options = params["options"] || {}
        return options[key] !== undefined ? String(options[key]) : ""
    }

    function _tryStart() {
        var ready = _account.status === Account.Initialized || _account.status === Account.Synced
        if (_started || !_pageActive || !ready) {
            return
        }
        _started = true
        var values = _account.configurationValues("")
        var backupService = NetVfsHelpers.backupServiceName(provider)
        _storedParams = NetVfsHelpers.paramsFromConfiguration(provider, values)
        _params = _storedParams
        _attention = NetVfsHelpers.attentionState(values)
        _storedPin = _option(_storedParams, "host_key")
        _secretless = NetVfsHelpers.secretOptional(_storedParams)
        var storedMode = _option(_storedParams, "auth_mode")
        _authMode = storedMode !== "" ? storedMode : "password"
        if (NetVfsProviders.offersService(provider, "backup") && _account.isEnabledWithService(backupService)
                && NetVfsHelpers.serviceAllowed(_storedParams, "backup")) {
            var path = _account.configurationValues(backupService)[NetVfsHelpers.backupsPathKey]
            _service = "backup"
            _folder = path ? String(path) : NetVfsHelpers.defaultBackupsPath
        } else {
            var root = _account.configurationValues(NetVfsHelpers.filesServiceName(provider))[NetVfsHelpers.filesRootKey]
            _service = "files"
            _folder = root ? String(root) : ""
        }
        _probe.identify(_storedParams)
    }

    function _onBusyPage() {
        return _busyPage !== null && pageStack.currentPage === _busyPage
    }

    function _identified() {
        if (!_onBusyPage()) {
            return
        }
        var status = _probe.identityStatus
        if (_checkingSystemTrust) {
            _checkingSystemTrust = false
            _afterIdentity(status === NetVfsProbe.NoIdentity ? { "host_key": "" } : _pinOptions, _busyPage)
            return
        }
        if (status === NetVfsProbe.IdentityChanged || status === NetVfsProbe.IdentityUnknown) {
            pageStack.replace(identityComponent, {
                                  "identity": _probe.serverIdentity,
                                  "storedIdentity": NetVfsHelpers.identityFromPin(_storedPin),
                                  "trustedBySystem": NetVfsHelpers.trustedBySystem(_storedPin, _probe.serverIdentity)
                              })
            return
        }
        _afterIdentity({}, _busyPage)
    }

    function _identityAccepted(page) {
        _busyPage = page
        if (_storedPin !== "" && NetVfsHelpers.identityFromPin(_storedPin)["kind"] === "tls") {
            _checkingSystemTrust = true
            _probe.identify(NetVfsHelpers.withOptions(_storedParams, { "host_key": "" }))
        } else {
            _afterIdentity(_pinOptions, page)
        }
    }

    function _afterIdentity(pinOptions, page) {
        _busyPage = page
        _pinOptions = pinOptions
        _params = NetVfsHelpers.withOptions(_storedParams, pinOptions)
        if (_attention === "server-identity-changed" || _attention === "auth-failed" || _secretless
                || Object.keys(pinOptions).length > 0) {
            _usingStoredSecret = true
            _busyPage.showBusy(_verifyText())
            _probe.verifyAccount(root.accountId, pinOptions, _service)
        } else {
            _askCredentials()
        }
    }

    function _askCredentials() {
        _usingStoredSecret = false
        pageStack.replace(credentialsComponent)
    }

    function _collectCredentials(dialog) {
        if (dialog.authMode !== _authMode || dialog.keySource !== _keySource) {
            _keyTool.clear()
        }
        _authMode = dialog.authMode
        _keySource = dialog.keySource
        _secretKind = dialog.secretKind
        _password = dialog.password
        var options = { "public_key": "" }
        for (var key in _pinOptions) {
            options[key] = _pinOptions[key]
        }
        if (dialog.authModes.length > 1) {
            options["auth_mode"] = _authMode
        }
        _params = NetVfsHelpers.withOptions(_storedParams, options)
    }

    function _secret() {
        if (_secretKind === "key") {
            return _keyTool.secret()
        }
        return _secretKind === "none" ? "" : _password
    }

    function _startVerify(page) {
        _busyPage = page
        _usingStoredSecret = false
        if (_authMode === "publickey") {
            _params = NetVfsHelpers.withOptions(_params, { "public_key": _keyTool.publicKey })
        }
        _probe.verify(_params, { "username": _params["username"], "secret": _secret() }, _folder, _service)
    }

    function _verified() {
        if (!_onBusyPage()) {
            return
        }
        _setup.update(root.accountId, _params, _usingStoredSecret ? "" : _secret())
    }

    function _updated() {
        _password = ""
        _keyTool.clear()
        root.credentialsUpdated(root.accountId)
        root.goToEndDestination()
    }

    function _setupFailed(text) {
        root.credentialsUpdateError(text)
        //% "Could not update account"
        _busyPage.showError(qsTrId("settings-accounts-netvfs-he-update_failed"), text)
    }

    function _probeFailed() {
        if (!_onBusyPage()) {
            return
        }
        if (_usingStoredSecret && !_secretless && _probe.error === NetVfsProbe.AuthFailed) {
            _askCredentials()
            return
        }
        //% "Could not update account"
        _busyPage.showError(qsTrId("settings-accounts-netvfs-he-check_failed"), _probe.errorText)
    }

    function _verifyText() {
        if (_service === "backup") {
            //% "Signing in..."
            return qsTrId("settings-accounts-netvfs-la-verifying")
        }
        //% "Signing in..."
        return qsTrId("settings-accounts-netvfs-la-verifying_files")
    }

    function _goBack() {
        _probe.cancel()
        if (_keyPage !== null && _authMode === "publickey" && _probe.error === NetVfsProbe.AuthFailed) {
            pageStack.pop(_keyPage)
        } else if (_credentialsPage !== null) {
            pageStack.pop(_credentialsPage)
        } else {
            pageStack.pop()
        }
    }

    initialPage: ProbeBusyPage {
        id: startPage

        //% "Connecting to server..."
        busyDescription: qsTrId("settings-accounts-netvfs-la-identifying")
        onPageActivated: {
            root._busyPage = startPage
            root._pageActive = true
            root._tryStart()
        }
        onEditRequested: root._goBack()
        onLeft: root._probe.cancel()
    }

    Component {
        id: identityComponent

        ServerIdentityDialog {
            accountName: root._account.displayName
            acceptDestination: checkComponent
            acceptDestinationAction: PageStackAction.Push
            onAccepted: root._pinOptions = identity.pinOptions
        }
    }

    Component {
        id: checkComponent

        ProbeBusyPage {
            id: checkPage

            busyDescription: root._verifyText()
            onPageActivated: root._identityAccepted(checkPage)
            onEditRequested: root._goBack()
            onLeft: root._probe.cancel()
        }
    }

    Component {
        id: credentialsComponent

        ConnectionDialog {
            id: credentialsDialog

            provider: root.provider
            credentialsOnly: true
            initialAuthMode: root._authMode
            accountName: root._account.displayName
            accountUserName: root._storedParams["username"] || ""
            acceptDestination: authMode === "publickey" ? keyComponent : verifyComponent
            acceptDestinationAction: PageStackAction.Push
            onAccepted: root._collectCredentials(credentialsDialog)
            onStatusChanged: {
                if (status === PageStatus.Active) {
                    root._credentialsPage = credentialsDialog
                }
            }
        }
    }

    Component {
        id: keyComponent

        SshKeyPage {
            id: keyPage

            keyTool: root._keyTool
            keySource: root._keySource
            params: root._params
            acceptDestination: verifyComponent
            acceptDestinationAction: PageStackAction.Push
            onStatusChanged: {
                if (status === PageStatus.Active) {
                    root._keyPage = keyPage
                }
            }
        }
    }

    Component {
        id: verifyComponent

        ProbeBusyPage {
            id: verifyPage

            //% "Verifying credentials..."
            busyDescription: qsTrId("settings-accounts-netvfs-la-verifying_credentials")
            onPageActivated: root._startVerify(verifyPage)
            onEditRequested: root._goBack()
            onLeft: root._probe.cancel()
        }
    }
}
