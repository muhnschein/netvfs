// SPDX-License-Identifier: LGPL-2.1-or-later
import QtQuick 2.0
import org.netvfs.accounts 1.0

Item {
    QtObject {
        id: fakeAgent

        property int accountId
        property bool delayDeletion
    }

    NetVfsSettingsPage {
        id: page

        agent: fakeAgent
        provider: "sftp"
    }

    function check(ok, what) {
        if (!ok) {
            throw new Error("NetVfsSettingsPage self-test failed: " + what)
        }
    }

    Component.onCompleted: {
        page._params = NetVfsHelpers.makeParams("sftp", "nas", "", "u",
                                                { "host_key": "ssh-ed25519 old", "public_key": "ssh-ed25519 old" })
        page._attention = "server-identity-changed"
        page._testState = "failed"
        page._loaded = true
        page._backFromUpdate()
        check(page._attention === "server-identity-changed" && page._testState === "failed",
              "stored state kept without an update")
        page._updating = true
        page._backFromUpdate()
        check(page._attention === "", "attention after the update")
        check(page._option("host_key") === "" && page._option("public_key") === "", "server key after the update")
        check(page._testState === "", "test result after the update")
        check(!page._updating, "update flag after the update")
    }
}
