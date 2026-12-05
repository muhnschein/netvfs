// SPDX-License-Identifier: LGPL-2.1-or-later
import QtQuick 2.0
import Sailfish.Silica 1.0

Item {
    id: header

    property string provider
    property string title
    property string description

    width: parent ? parent.width : 0
    height: Math.max(icon.height, texts.height) + 2 * Theme.paddingLarge

    Image {
        id: icon

        x: Theme.horizontalPageMargin
        anchors.verticalCenter: parent.verticalCenter
        width: Theme.iconSizeLarge
        height: Theme.iconSizeLarge
        sourceSize.width: width
        sourceSize.height: height
        source: header.provider !== "" ? "image://theme/graphic-service-" + header.provider : ""
    }

    Column {
        id: texts

        anchors {
            left: icon.right
            leftMargin: Theme.paddingLarge
            right: parent.right
            rightMargin: Theme.horizontalPageMargin
            verticalCenter: parent.verticalCenter
        }

        Label {
            width: parent.width
            truncationMode: TruncationMode.Fade
            color: Theme.highlightColor
            font.pixelSize: Theme.fontSizeLarge
            text: header.title
        }

        Label {
            visible: text !== ""
            width: parent.width
            truncationMode: TruncationMode.Fade
            color: Theme.secondaryHighlightColor
            font.pixelSize: Theme.fontSizeSmall
            text: header.description
        }
    }
}
