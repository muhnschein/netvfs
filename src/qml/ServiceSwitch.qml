// SPDX-License-Identifier: LGPL-2.1-or-later
import QtQuick 2.0
import Sailfish.Silica 1.0

IconTextSwitch {
    property string service
    property string refusal

    enabled: refusal === ""
    icon.source: service === "backup" ? "image://theme/icon-m-storage" : "image://theme/icon-m-folder"
    text: service === "backup"
          ? //% "Backup"
            qsTrId("settings-accounts-netvfs-la-service_backup")
          : //% "Files"
            qsTrId("settings-accounts-netvfs-la-service_files")
    description: {
        if (refusal !== "") {
            return refusal
        }
        return service === "backup"
                ? //% "Back up this device to the server"
                  qsTrId("settings-accounts-netvfs-la-service_backup_description")
                : //% "Allow apps to browse, open and save files on the server"
                  qsTrId("settings-accounts-netvfs-la-service_files_description")
    }
}
