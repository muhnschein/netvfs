// SPDX-License-Identifier: LGPL-2.1-or-later
import QtQuick 2.0
import org.netvfs.accounts 1.0

Item {
    id: root

    property string stored: "ask"

    AccessComboBox {
        id: box

        withAsk: true
        choice: root.stored
    }

    function check(ok, what) {
        if (!ok) {
            throw new Error("AccessComboBox self-test failed: " + what)
        }
    }

    Component.onCompleted: {
        check(box.currentIndex === 0, "stored level shown")
        box.currentIndex = 1
        stored = "full"
        stored = "ask"
        check(box.currentIndex === 0 && box.value === box.text("ask"), "stored level shown again after a failed save")
    }
}
