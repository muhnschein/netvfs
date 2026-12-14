// SPDX-License-Identifier: LGPL-2.1-or-later
import QtQuick 2.0
import org.netvfs.accounts 1.0

Item {
    id: root

    property string stored: "ask"
    property bool selfTestDone
    property string picked

    function check(ok, what) {
        if (!ok) {
            throw new Error("AccessComboBox self-test failed: " + what)
        }
    }

    function run() {
        check(box.currentIndex === 0, "stored level shown")
        box.currentIndex = 1
        check(picked === "full", "pick reported")
        check(box.currentIndex === 0 && box.value === box.text("ask"), "stored level shown again after a failed save")
        selfTestDone = true
    }

    AccessComboBox {
        id: box

        withAsk: true
        choice: root.stored
        onChosen: {
            root.picked = picked
            root.stored = picked
            root.stored = "ask"
        }
        onValueChanged: {
            if (value !== "" && !loaded.started) {
                loaded.started = true
                loaded.start()
            }
        }
    }

    Timer {
        id: loaded

        property bool started

        interval: 0
        onTriggered: root.run()
    }
}
