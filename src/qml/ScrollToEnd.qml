// SPDX-License-Identifier: LGPL-2.1-or-later
import QtQuick 2.0

Item {
    id: root

    property Flickable flickable
    property Item target
    property real margin
    property bool following
    readonly property bool scrolling: animation.running

    function follow() {
        following = true
        _scroll()
    }

    function cancel() {
        following = false
        animation.stop()
    }

    function _end() {
        var end = flickable.originY + Math.max(0, flickable.contentHeight - flickable.height)
        if (!target) {
            return end
        }
        var bottom = target.mapToItem(flickable.contentItem, 0, target.height).y + margin
        return Math.min(end, bottom - flickable.height)
    }

    function _scroll() {
        var end = _end()
        if (following && flickable.contentY < end) {
            animation.to = end
            animation.restart()
        }
    }

    function _stopped() {
        if (following && flickable.contentY >= _end() - 1) {
            following = false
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
        onStopped: root._stopped()
    }
}
