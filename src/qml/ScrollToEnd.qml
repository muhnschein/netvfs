// SPDX-License-Identifier: LGPL-2.1-or-later
import QtQuick 2.0

Item {
    id: root

    property Flickable flickable
    property bool following

    function follow() {
        following = true
        _scroll()
    }

    function cancel() {
        following = false
        animation.stop()
    }

    function _scroll() {
        var end = flickable.originY + Math.max(0, flickable.contentHeight - flickable.height)
        if (following && flickable.contentY < end) {
            animation.to = end
            animation.restart()
        }
    }

    Connections {
        target: root.flickable
        onContentHeightChanged: root._scroll()
        onMovementStarted: root.cancel()
    }

    SmoothedAnimation {
        id: animation

        target: root.flickable
        property: "contentY"
        duration: 160
        easing.type: Easing.InOutQuad
    }
}
