// SPDX-License-Identifier: LGPL-2.1-or-later
import QtQuick 2.0
import Sailfish.Silica 1.0

IconTextSwitch {
    property string service
    property string refusal

    enabled: refusal === ""
    icon.source: service === "backup" ? "image://theme/icon-m-storage" : "image://theme/icon-m-folder"
    text: service === "backup"
          ? //% "Backups"
            qsTrId("settings-accounts-netvfs-la-service_backup")
          : //% "Files"
            qsTrId("settings-accounts-netvfs-la-service_files")
    description: {
        if (refusal !== "") {
            return refusal
        }
        return service === "backup"
                ? //% "Store backups of this device on this server."
                  qsTrId("settings-accounts-netvfs-la-service_backup_description")
                : //% "Allow apps that you choose to browse, open and save files on this server."
                  qsTrId("settings-accounts-netvfs-la-service_files_description")
    }
}
