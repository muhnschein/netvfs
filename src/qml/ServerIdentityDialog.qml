// SPDX-License-Identifier: LGPL-2.1-or-later
import QtQuick 2.0
import Sailfish.Silica 1.0
import org.netvfs.accounts 1.0

Dialog {
    id: dialog

    property var identity: ({})
    property var storedIdentity: ({})
    property string accountName

    property bool trustedBySystem
    property bool _acceptChosen
    readonly property bool hasStored: storedIdentity !== undefined && storedIdentity.fingerprint !== undefined
    readonly property bool changed: hasStored || trustedBySystem
    readonly property bool isTls: identity !== undefined && identity.kind === "tls"
    readonly property bool showsCertificate: isTls && _value(identity, "certificateFingerprint") !== ""

    readonly property string _acceptChangedText: isTls
                                                 ? //% "Accept new certificate"
                                                   qsTrId("settings-accounts-netvfs-bt-accept_new_certificate")
                                                 : //% "Accept new key"
                                                   qsTrId("settings-accounts-netvfs-bt-accept_new_key")

    function _value(map, key) {
        return map !== undefined && map[key] !== undefined ? String(map[key]) : ""
    }

    function _keyText(map) {
        if (map === undefined || map.fingerprint === undefined) {
            return ""
        }
        var grouped = map.groupedFingerprint
        if (map.kind === "tls") {
            //% "Public key %1"
            return qsTrId("settings-accounts-netvfs-la-tls_public_key").arg(grouped)
        }
        return map.algorithm + "\n" + grouped
    }

    canAccept: !changed || _acceptChosen

    SilicaFlickable {
        anchors.fill: parent
        contentHeight: column.height + Theme.paddingLarge

        Column {
            id: column

            width: parent.width
            spacing: Theme.paddingLarge

            DialogHeader {
                acceptText: dialog.changed ? dialog._acceptChangedText
                                           : //% "Trust"
                                             qsTrId("settings-accounts-netvfs-bt-trust_key")
            }

            Column {
                visible: dialog.changed
                x: Theme.horizontalPageMargin
                width: parent.width - 2 * x
                spacing: Theme.paddingSmall

                Item {
                    width: 1
                    height: Theme.paddingLarge
                }

                HighlightImage {
                    anchors.horizontalCenter: parent.horizontalCenter
                    source: "image://theme/icon-l-attention"
                    color: Theme.errorColor
                }

                Label {
                    width: parent.width
                    horizontalAlignment: Text.AlignHCenter
                    color: Theme.errorColor
                    font.pixelSize: Theme.fontSizeSmall
                    font.capitalization: Font.AllUppercase
                    //% "Security warning"
                    text: qsTrId("settings-accounts-netvfs-la-security_warning")
                }

                Label {
                    width: parent.width
                    horizontalAlignment: Text.AlignHCenter
                    wrapMode: Text.Wrap
                    color: Theme.errorColor
                    font.pixelSize: Theme.fontSizeExtraLarge
                    font.family: Theme.fontFamilyHeading
                    text: dialog.isTls
                          ? //% "The server's certificate has changed"
                            qsTrId("settings-accounts-netvfs-he-certificate_changed")
                          : //% "The server's key has changed"
                            qsTrId("settings-accounts-netvfs-he-key_changed")
                }
            }

            Label {
                visible: !dialog.changed
                x: Theme.horizontalPageMargin
                width: parent.width - 2 * x
                wrapMode: Text.Wrap
                color: Theme.highlightColor
                font.pixelSize: Theme.fontSizeLarge
                text: dialog.isTls
                      ? //% "Check the server's certificate"
                        qsTrId("settings-accounts-netvfs-he-check_certificate")
                      : //% "Check the server's identity"
                        qsTrId("settings-accounts-netvfs-he-check_identity")
            }

            Label {
                x: Theme.horizontalPageMargin
                width: parent.width - 2 * x
                wrapMode: Text.Wrap
                color: Theme.secondaryHighlightColor
                text: {
                    if (dialog.changed && !dialog.hasStored) {
                        //% "This device trusted the certificate of %1 before, but does not trust the one it presents now. If you did not change this server's certificate, someone may be intercepting the connection."
                        return qsTrId("settings-accounts-netvfs-la-trust_lost_explanation").arg(dialog.accountName)
                    }
                    if (dialog.changed && dialog.isTls) {
                        //% "%1 is not presenting the certificate saved for it. If you did not renew or change this server's certificate, someone may be intercepting the connection."
                        return qsTrId("settings-accounts-netvfs-la-certificate_changed_explanation").arg(dialog.accountName)
                    }
                    if (dialog.changed) {
                        //% "%1 is not presenting the key saved for it. If you did not reinstall or change this server, someone may be intercepting the connection."
                        return qsTrId("settings-accounts-netvfs-la-key_changed_explanation").arg(dialog.accountName)
                    }
                    if (dialog.isTls) {
                        //% "This device cannot check this certificate by itself. That is normal for a server that you set up yourself. Trust it only if the details below match your server."
                        return qsTrId("settings-accounts-netvfs-la-check_certificate_explanation")
                    }
                    //% "This is the first connection to this server. Accept its key only if the fingerprint matches the one on the server. The key is stored with the account and checked on every connection."
                    return qsTrId("settings-accounts-netvfs-la-check_identity_explanation")
                }
            }

            Label {
                visible: dialog.changed
                x: Theme.horizontalPageMargin
                width: parent.width - 2 * x
                wrapMode: Text.Wrap
                color: Theme.highlightColor
                text: dialog.isTls
                      ? //% "Accept the new certificate only if you know why it changed and the details below match your server."
                        qsTrId("settings-accounts-netvfs-la-certificate_changed_advice")
                      : //% "Accept the new key only if you know why it changed and the fingerprint below matches the one on the server."
                        qsTrId("settings-accounts-netvfs-la-key_changed_advice")
            }

            Column {
                visible: dialog.showsCertificate
                width: parent.width

                SectionHeader {
                    text: dialog.changed
                          ? //% "Certificate presented now"
                            qsTrId("settings-accounts-netvfs-he-seen_certificate")
                          : //% "Certificate"
                            qsTrId("settings-accounts-netvfs-he-certificate")
                }

                DetailItem {
                    visible: value !== ""
                    //% "Issued to"
                    label: qsTrId("settings-accounts-netvfs-la-certificate_name")
                    value: dialog._value(dialog.identity, "certificateName")
                }

                DetailItem {
                    visible: dialog.identity !== undefined && dialog.identity.certificateExpires !== undefined
                    //% "Valid until"
                    label: qsTrId("settings-accounts-netvfs-la-certificate_expires")
                    value: visible ? Format.formatDate(dialog.identity.certificateExpires, Formatter.DateLong) : ""
                }

                SectionHeader {
                    //% "Fingerprint"
                    text: qsTrId("settings-accounts-netvfs-he-fingerprint")
                }

                Label {
                    x: Theme.horizontalPageMargin
                    width: parent.width - 2 * x
                    wrapMode: Text.WrapAnywhere
                    font.family: "monospace"
                    font.pixelSize: Theme.fontSizeSmall
                    color: dialog.changed ? Theme.errorColor : Theme.highlightColor
                    text: dialog._value(dialog.identity, "certificateFingerprint")
                }

                Item {
                    width: 1
                    height: Theme.paddingMedium
                }

                Label {
                    x: Theme.horizontalPageMargin
                    width: parent.width - 2 * x
                    wrapMode: Text.Wrap
                    font.pixelSize: Theme.fontSizeExtraSmall
                    color: Theme.secondaryHighlightColor
                    //% "A web browser shows the same fingerprint when you open the server's address and look at its certificate."
                    text: qsTrId("settings-accounts-netvfs-la-browser_fingerprint_hint")
                }
            }

            Column {
                visible: !dialog.showsCertificate
                width: parent.width
                spacing: Theme.paddingMedium

                SectionHeader {
                    visible: dialog.hasStored
                    text: dialog.isTls
                          ? //% "Saved certificate"
                            qsTrId("settings-accounts-netvfs-he-stored_certificate")
                          : //% "Saved key"
                            qsTrId("settings-accounts-netvfs-he-stored_key")
                }

                Label {
                    visible: dialog.hasStored
                    x: Theme.horizontalPageMargin
                    width: parent.width - 2 * x
                    wrapMode: Text.WrapAnywhere
                    font.family: "monospace"
                    font.pixelSize: Theme.fontSizeSmall
                    color: Theme.secondaryColor
                    text: dialog._keyText(dialog.storedIdentity)
                }

                SectionHeader {
                    text: {
                        if (dialog.isTls) {
                            return dialog.changed
                                    ? qsTrId("settings-accounts-netvfs-he-seen_certificate")
                                    : //% "Server certificate"
                                      qsTrId("settings-accounts-netvfs-he-server_certificate")
                        }
                        return dialog.changed
                                ? //% "Key presented now"
                                  qsTrId("settings-accounts-netvfs-he-seen_key")
                                : //% "Server key"
                                  qsTrId("settings-accounts-netvfs-he-server_key")
                    }
                }

                Label {
                    x: Theme.horizontalPageMargin
                    width: parent.width - 2 * x
                    wrapMode: Text.WrapAnywhere
                    font.family: "monospace"
                    font.pixelSize: Theme.fontSizeSmall
                    color: dialog.changed ? Theme.errorColor : Theme.highlightColor
                    text: dialog._keyText(dialog.identity)
                }

                Label {
                    x: Theme.horizontalPageMargin
                    width: parent.width - 2 * x
                    wrapMode: Text.WrapAnywhere
                    font.pixelSize: Theme.fontSizeExtraSmall
                    color: Theme.secondaryHighlightColor
                    text: NetVfsHelpers.hostKeyHint(dialog._value(dialog.identity, "algorithm"))
                }
            }

            Column {
                visible: dialog.changed
                width: parent.width
                spacing: Theme.paddingLarge

                Button {
                    anchors.horizontalCenter: parent.horizontalCenter
                    preferredWidth: Theme.buttonWidthLarge
                    backgroundColor: Theme.rgba(Theme.highlightBackgroundColor, Theme.highlightBackgroundOpacity)
                    //% "Cancel"
                    text: qsTrId("settings-accounts-netvfs-bt-cancel")
                    onClicked: dialog.reject()
                }

                Button {
                    anchors.horizontalCenter: parent.horizontalCenter
                    preferredWidth: Theme.buttonWidthLarge
                    text: dialog._acceptChangedText
                    onClicked: {
                        dialog._acceptChosen = true
                        dialog.accept()
                    }
                }
            }
        }

        VerticalScrollDecorator {}
    }
}
