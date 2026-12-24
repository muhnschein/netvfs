// SPDX-License-Identifier: LGPL-2.1-or-later
import QtQuick 2.0
import Sailfish.Silica 1.0
import org.netvfs.accounts 1.0

Dialog {
    id: dialog

    property string provider
    property bool credentialsOnly
    property string initialAuthMode: "password"
    property string accountName
    property string accountUserName

    property var values: ({})

    readonly property var descriptor: NetVfsProviders.descriptor(provider)
    readonly property var fields: descriptor["fields"] || []
    readonly property var mainFields: NetVfsProviders.fields(provider, false)
    readonly property var advancedFields: NetVfsProviders.fields(provider, true)
    readonly property string providerName: descriptor["name"] || ""
    readonly property var authModes: descriptor["authModes"] || []
    readonly property bool offersBackup: NetVfsProviders.offersService(provider, "backup")
                                         && NetVfsHelpers.isServiceInstalled(NetVfsHelpers.backupServiceName(provider))
    readonly property bool offersFiles: NetVfsProviders.offersService(provider, "files")
    readonly property bool filesInstalled: NetVfsHelpers.isServiceInstalled(NetVfsHelpers.filesServiceName(provider))

    readonly property var draftParams: NetVfsProviders.makeParams(provider, values, {})
    readonly property bool backupAllowed: NetVfsHelpers.serviceAllowed(draftParams, "backup")
    readonly property bool backupSelected: offersBackup && backupSwitch.checked && backupAllowed
    readonly property bool filesSelected: offersFiles && filesInstalled && (filesSwitch.checked || !offersBackup)
    readonly property var services: _services(backupSelected, filesSelected)

    readonly property var authModeEntry: NetVfsProviders.authMode(provider, values)
    readonly property string authMode: authModeEntry["id"] || "password"
    readonly property string keySource: authModeEntry["source"] === "import" ? "import" : "generate"
    readonly property string secretKind: NetVfsProviders.secretKind(provider, values)
    readonly property string password: passwordField.text
    readonly property string backupsPath: NetVfsProviders.serviceValue(provider, values, "backups_path")
    readonly property string filesRoot: NetVfsProviders.serviceValue(provider, values, "files_root")

    readonly property bool passwordMissing: secretKind === "password" && passwordField.text.length === 0
    readonly property bool connectionValid: services.length > 0
                                            && NetVfsProviders.isValid(provider, values, services)

    function connectionParams(pinOptions) {
        return NetVfsProviders.makeParams(provider, values, pinOptions)
    }

    function clearPassword() {
        passwordField.text = ""
    }

    function setValue(key, value) {
        if (values[key] === value) {
            return
        }
        var copy = {}
        for (var k in values) {
            copy[k] = values[k]
        }
        copy[key] = value
        values = copy
    }

    function _services(backup, files) {
        var list = []
        if (backup) {
            list.push("backup")
        }
        if (files) {
            list.push("files")
        }
        return list
    }

    function _field(key) {
        for (var i = 0; i < fields.length; ++i) {
            if (fields[i]["key"] === key) {
                return fields[i]
            }
        }
        return {}
    }

    function _fieldsFor(list, service) {
        var result = []
        for (var i = 0; i < list.length; ++i) {
            if ((list[i]["service"] || "") === service) {
                result.push(list[i])
            }
        }
        return result
    }

    function _anyShown(list) {
        for (var i = 0; i < list.length; ++i) {
            if (NetVfsProviders.isVisible(list[i], values, services)) {
                return true
            }
        }
        return false
    }

    function _inputs(item, list) {
        for (var i = 0; i < item.children.length; ++i) {
            var child = item.children[i]
            if (!child.visible) {
                continue
            }
            if (child.objectName === "input") {
                list.push(child)
            } else {
                _inputs(child, list)
            }
        }
        return list
    }

    function _focusNext(item) {
        var inputs = _inputs(column, [])
        var index = inputs.indexOf(item)
        if (index >= 0 && index + 1 < inputs.length) {
            inputs[index + 1].forceActiveFocus()
        } else {
            item.focus = false
        }
    }

    function _init() {
        var initial = NetVfsProviders.initialValues(provider)
        for (var i = 0; i < authModes.length; ++i) {
            if (authModes[i]["id"] === initialAuthMode) {
                initial["auth_mode"] = initialAuthMode
                initial["key_source"] = authModes[i]["source"] || ""
                break
            }
        }
        values = initial
    }

    function _authIndex() {
        for (var i = 0; i < authModes.length; ++i) {
            if (authModes[i]["id"] === values["auth_mode"]
                    && (authModes[i]["source"] || "") === (values["key_source"] || "")) {
                return i
            }
        }
        return 0
    }

    function _selectAuthMode(index) {
        var mode = authModes[index]
        if (mode === undefined || (mode["id"] === values["auth_mode"]
                                   && (mode["source"] || "") === (values["key_source"] || ""))) {
            return
        }
        var copy = {}
        for (var k in values) {
            copy[k] = values[k]
        }
        copy["auth_mode"] = mode["id"]
        copy["key_source"] = mode["source"] || ""
        values = copy
    }

    function _choiceIndex(field) {
        var choices = field["choices"] || []
        for (var i = 0; i < choices.length; ++i) {
            if (choices[i]["value"] === values[field["key"]]) {
                return i
            }
        }
        return 0
    }

    function _text(field) {
        var value = values[field["key"]]
        return value !== undefined && value !== null ? String(value) : ""
    }

    function _inputHints(field) {
        if (field["input"] === "digits") {
            return Qt.ImhDigitsOnly
        }
        if (field["input"] === "url") {
            return Qt.ImhNoAutoUppercase | Qt.ImhNoPredictiveText | Qt.ImhUrlCharactersOnly
        }
        return Qt.ImhNoAutoUppercase | Qt.ImhNoPredictiveText
    }

    onProviderChanged: _init()
    Component.onCompleted: _init()

    canAccept: !passwordMissing && (credentialsOnly || connectionValid)

    Component {
        id: fieldDelegate

        Column {
            id: fieldItem

            readonly property var field: modelData
            readonly property string type: field["type"]
            readonly property string key: field["key"]
            readonly property bool isService: field["service"] !== undefined
            readonly property bool shown: NetVfsProviders.isVisible(field, dialog.values, dialog.services)
                                          && (!dialog.credentialsOnly || type === "note")
            readonly property string problem: NetVfsProviders.problem(dialog.provider, field, dialog.values,
                                                                      dialog.services)
            readonly property string description: NetVfsProviders.text(field["description"] || "")

            visible: shown
            width: column.width

            TextField {
                objectName: fieldItem.type === "text" ? "input" : ""
                visible: fieldItem.type === "text"
                width: parent.width
                label: NetVfsProviders.text(fieldItem.field["label"])
                placeholderText: NetVfsProviders.text(fieldItem.field["placeholder"] || fieldItem.field["label"])
                text: dialog._text(fieldItem.field)
                inputMethodHints: fieldItem.isService ? Qt.ImhNoPredictiveText : dialog._inputHints(fieldItem.field)
                errorHighlight: (fieldItem.isService || text.length > 0) && fieldItem.problem !== ""
                description: errorHighlight ? fieldItem.problem : fieldItem.description
                onTextChanged: {
                    if (fieldItem.type === "text") {
                        dialog.setValue(fieldItem.key, text)
                    }
                }
                EnterKey.iconSource: "image://theme/icon-m-enter-next"
                EnterKey.onClicked: dialog._focusNext(this)
            }

            TextSwitch {
                visible: fieldItem.type === "switch"
                automaticCheck: false
                checked: dialog.values[fieldItem.key] === true
                text: NetVfsProviders.text(fieldItem.field["label"])
                description: fieldItem.problem !== "" ? fieldItem.problem : fieldItem.description
                onClicked: dialog.setValue(fieldItem.key, !checked)
            }

            ComboBox {
                visible: fieldItem.type === "choice"
                width: parent.width
                label: NetVfsProviders.text(fieldItem.field["label"])
                description: fieldItem.description
                currentIndex: dialog._choiceIndex(fieldItem.field)
                menu: ContextMenu {
                    Repeater {
                        model: fieldItem.field["choices"] || []

                        MenuItem {
                            text: NetVfsProviders.text(modelData["label"])
                        }
                    }
                }
                onCurrentIndexChanged: {
                    var choices = fieldItem.field["choices"] || []
                    if (fieldItem.type === "choice" && currentIndex >= 0 && currentIndex < choices.length) {
                        dialog.setValue(fieldItem.key, choices[currentIndex]["value"])
                    }
                }
            }

            Label {
                visible: fieldItem.type === "note"
                x: Theme.horizontalPageMargin
                width: parent.width - 2 * x
                wrapMode: Text.Wrap
                font.pixelSize: Theme.fontSizeExtraSmall
                color: Theme.secondaryHighlightColor
                text: NetVfsProviders.text(fieldItem.field["label"])
            }
        }
    }

    SilicaFlickable {
        anchors.fill: parent
        contentHeight: column.height + Theme.paddingLarge

        Column {
            id: column

            width: parent.width

            DialogHeader {
                acceptText: dialog.credentialsOnly
                            ? //% "Sign in"
                              qsTrId("settings-accounts-netvfs-bt-sign_in")
                            : //% "Connect"
                              qsTrId("settings-accounts-netvfs-bt-connect")
            }

            AccountHeader {
                provider: dialog.provider
                title: dialog.credentialsOnly || dialog.accountName === "" ? dialog.providerName : dialog.accountName
                description: dialog.credentialsOnly ? dialog.accountUserName
                                                    : dialog.accountName !== "" ? dialog.providerName : ""
            }

            Label {
                visible: dialog.credentialsOnly
                x: Theme.horizontalPageMargin
                width: parent.width - 2 * x
                wrapMode: Text.Wrap
                color: Theme.highlightColor
                //% "Sign in to refresh credentials"
                text: qsTrId("settings-accounts-netvfs-la-sign_in_to_refresh")
            }

            Repeater {
                model: dialog._fieldsFor(dialog.mainFields, "")
                delegate: fieldDelegate
            }

            ComboBox {
                id: methodBox

                visible: dialog.authModes.length > 1
                width: parent.width
                //% "Sign-in method"
                label: qsTrId("settings-accounts-netvfs-la-sign_in_method")
                currentIndex: dialog._authIndex()
                menu: ContextMenu {
                    Repeater {
                        model: dialog.authModes

                        MenuItem {
                            text: NetVfsProviders.text(modelData["label"])
                        }
                    }
                }
                onCurrentIndexChanged: dialog._selectAuthMode(currentIndex)
            }

            PasswordField {
                id: passwordField

                visible: dialog.secretKind === "password"
                width: parent.width
                //% "Password"
                label: qsTrId("settings-accounts-netvfs-la-password")
                description: NetVfsProviders.text(dialog.descriptor["passwordNote"] || "")
                EnterKey.iconSource: "image://theme/icon-m-enter-accept"
                EnterKey.onClicked: {
                    if (dialog.canAccept) {
                        dialog.accept()
                    }
                }
            }

            SectionHeader {
                visible: backupSwitch.visible || filesSwitch.visible
                //% "Services"
                text: qsTrId("settings-accounts-netvfs-he-services")
            }

            ServiceSwitch {
                id: backupSwitch

                visible: !dialog.credentialsOnly && dialog.offersBackup
                service: "backup"
                checked: true
                refusal: dialog.backupAllowed ? "" : NetVfsHelpers.serviceRefusalText(dialog.draftParams, "backup")
            }

            Repeater {
                model: dialog.credentialsOnly ? [] : dialog._fieldsFor(dialog.mainFields, "backup")
                delegate: fieldDelegate
            }

            ServiceSwitch {
                id: filesSwitch

                visible: !dialog.credentialsOnly && dialog.offersFiles && dialog.offersBackup && dialog.filesInstalled
                service: "files"
                checked: true
            }

            Repeater {
                model: dialog.credentialsOnly ? [] : dialog._fieldsFor(dialog.mainFields, "files")
                delegate: fieldDelegate
            }

            Label {
                visible: !dialog.credentialsOnly && dialog.provider !== "" && dialog.services.length === 0
                x: Theme.horizontalPageMargin
                width: parent.width - 2 * x
                wrapMode: Text.Wrap
                font.pixelSize: Theme.fontSizeExtraSmall
                color: Theme.errorColor
                //% "At least one service must be enabled"
                text: qsTrId("settings-accounts-netvfs-la-no_service")
            }

            SectionHeader {
                visible: !dialog.credentialsOnly && dialog._anyShown(dialog.advancedFields)
                //% "Advanced"
                text: qsTrId("settings-accounts-netvfs-he-advanced")
            }

            Repeater {
                model: dialog.credentialsOnly ? [] : dialog.advancedFields
                delegate: fieldDelegate
            }
        }

        VerticalScrollDecorator {}
    }
}
