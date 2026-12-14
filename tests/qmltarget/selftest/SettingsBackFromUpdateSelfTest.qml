// SPDX-License-Identifier: LGPL-2.1-or-later
import QtQuick 2.0
import org.netvfs.accounts 1.0

Item {
    QtObject {
        id: fakeAgent

        property int accountId
        property bool delayDeletion
        property string accountsHeaderText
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
        page._loaded = true
        page._backFromUpdate()
        check(page._attention === "server-identity-changed", "stored state kept without an update")
        page._testState = "failed"
        page._testText = "The server presented a different key"
        page._updateCredentials()
        check(page._testState === "" && page._testText === "", "old test result left while updating")
        page._backFromUpdate()
        check(page._attention === "", "attention after the update")
        check(page._option("host_key") === "" && page._option("public_key") === "", "server key after the update")
        check(!page._updating, "update flag after the update")
        page._attention = "auth-failed"
        page._backFromUpdate()
        check(page._attention === "auth-failed", "stored state read again without a new update")
    }
}
