// SPDX-License-Identifier: LGPL-2.1-or-later
import QtQuick 2.0
import Sailfish.Silica 1.0
import org.netvfs.accounts 1.0

Page {
    id: page

    property alias storePath: consents.storePath
    property bool openRequest
    property bool _requested

    NetVfsConsentModel {
        id: consents
    }

    onStatusChanged: {
        if (status === PageStatus.Activating) {
            consents.reload()
        } else if (status === PageStatus.Active && openRequest && !_requested) {
            _requested = true
            var requested = consents.requested()
            if (requested !== "") {
                pageStack.push(requestDialog, { consumerId: requested })
            }
        }
    }

    Component {
        id: requestDialog

        NetVfsAccessRequestDialog {
            storePath: page.storePath
        }
    }

    Component {
        id: appPage

        NetVfsAccessPage {
            storePath: page.storePath
        }
    }

    SilicaListView {
        id: list

        anchors.fill: parent
        model: consents

        header: Column {
            width: list.width

            PageHeader {
                //% "App access"
                title: qsTrId("settings-accounts-netvfs-he-consent_page")
                wrapMode: Text.Wrap
            }

            Label {
                x: Theme.horizontalPageMargin
                width: parent.width - 2 * x
                wrapMode: Text.Wrap
                color: Theme.secondaryHighlightColor
                font.pixelSize: Theme.fontSizeSmall
                //% "Allow apps to use accounts that have Files enabled. Apps cannot see your passwords or keys."
                text: qsTrId("settings-accounts-netvfs-la-access_explanation")
            }

            Item {
                width: 1
                height: Theme.paddingLarge
            }
        }

        delegate: ListItem {
            contentHeight: Theme.itemSizeMedium
            onClicked: pageStack.push(appPage, { consumerId: model.consumerId })

            Image {
                id: icon

                x: Theme.horizontalPageMargin
                anchors.verticalCenter: parent.verticalCenter
                width: Theme.iconSizeMedium
                height: width
                sourceSize.width: width
                sourceSize.height: height
                source: model.icon
            }

            Label {
                anchors {
                    left: icon.right
                    leftMargin: Theme.paddingLarge
                    right: parent.right
                    rightMargin: Theme.horizontalPageMargin
                    verticalCenter: parent.verticalCenter
                }
                truncationMode: TruncationMode.Fade
                text: model.displayName
            }
        }

        ViewPlaceholder {
            enabled: list.count === 0
            //% "No apps"
            text: qsTrId("settings-accounts-netvfs-la-consent_none")
        }

        VerticalScrollDecorator {}
    }
}
