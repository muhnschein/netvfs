// SPDX-License-Identifier: LGPL-2.1-or-later
#include "providerdescriptors.h"

#include <QtCore/QtGlobal>

#include <array>

namespace NetVfsUi {

namespace {
constexpr std::array<const char *, 35> TextIds = { {
    //% "Server address"
    QT_TRID_NOOP("settings-accounts-netvfs-la-server"),
    //% "Server name or IP address"
    QT_TRID_NOOP("settings-accounts-netvfs-ph-server"),
    //% "Port"
    QT_TRID_NOOP("settings-accounts-netvfs-la-port"),
    //% "Share"
    QT_TRID_NOOP("settings-accounts-netvfs-la-share"),
    //% "Shared folder name"
    QT_TRID_NOOP("settings-accounts-netvfs-ph-share"),
    //% "Leave empty to show all shares. Required for backup."
    QT_TRID_NOOP("settings-accounts-netvfs-la-share_optional"),
    //% "Username"
    QT_TRID_NOOP("settings-accounts-netvfs-la-user"),
    //% "Domain or workgroup (optional)"
    QT_TRID_NOOP("settings-accounts-netvfs-la-domain"),
    //% "Backup folder"
    QT_TRID_NOOP("settings-accounts-netvfs-la-backups_folder"),
    //% "Folder inside the share"
    QT_TRID_NOOP("settings-accounts-netvfs-la-folder_in_share"),
    //% "Folder inside your home folder, or a full path starting with /"
    QT_TRID_NOOP("settings-accounts-netvfs-la-folder_in_home"),
    //% "Folder inside the WebDAV path"
    QT_TRID_NOOP("settings-accounts-netvfs-la-folder_in_base"),
    //% "WebDAV path (optional)"
    QT_TRID_NOOP("settings-accounts-netvfs-la-base_path"),
    //% "On Nextcloud: /remote.php/dav/files/<username>/"
    QT_TRID_NOOP("settings-accounts-netvfs-la-base_path_description"),
    //% "If the server uses two-step verification, create an app password for this device."
    QT_TRID_NOOP("settings-accounts-netvfs-la-webdav_password_hint"),
    //% "Start folder"
    QT_TRID_NOOP("settings-accounts-netvfs-la-files_root"),
    //% "Password"
    QT_TRID_NOOP("settings-accounts-netvfs-me-password"),
    //% "New SSH key"
    QT_TRID_NOOP("settings-accounts-netvfs-me-key_generate"),
    //% "SSH key from file"
    QT_TRID_NOOP("settings-accounts-netvfs-me-key_import"),
    //% "Use a password you do not use anywhere else."
    QT_TRID_NOOP("settings-accounts-netvfs-la-password_warning"),
    //% "After connecting, you can copy the public key or install it on the server with your password."
    QT_TRID_NOOP("settings-accounts-netvfs-la-key_mode_hint"),
    //% "Connection security"
    QT_TRID_NOOP("settings-accounts-netvfs-la-security_profile"),
    //% "Signed and encrypted (SMB 3)"
    QT_TRID_NOOP("settings-accounts-netvfs-me-profile_strict"),
    //% "Signed, encrypted if supported (SMB 3)"
    QT_TRID_NOOP("settings-accounts-netvfs-me-profile_signed"),
    //% "Guest (no password)"
    QT_TRID_NOOP("settings-accounts-netvfs-me-profile_guest"),
    //% "Show administrative shares"
    QT_TRID_NOOP("settings-accounts-netvfs-la-show_admin_shares"),
    //% "Shares ending in $, such as C$"
    QT_TRID_NOOP("settings-accounts-netvfs-la-show_admin_shares_description"),
    //% "Allow insecure connection"
    QT_TRID_NOOP("settings-accounts-netvfs-la-allow_insecure"),
    //% "Others on the network may be able to read or change your files. Not available for backup."
    QT_TRID_NOOP("settings-accounts-netvfs-la-allow_insecure_smb"),
    //% "Folder inside the share, or /share/folder if no share is set"
    QT_TRID_NOOP("settings-accounts-netvfs-la-files_root_smb"),
    //% "Leave empty to use the home folder"
    QT_TRID_NOOP("settings-accounts-netvfs-la-files_root_home"),
    //% "Home folder"
    QT_TRID_NOOP("settings-accounts-netvfs-ph-files_root_home"),
    //% "Top level of the share"
    QT_TRID_NOOP("settings-accounts-netvfs-ph-files_root_share"),
    //% "Guests can only access public shares."
    QT_TRID_NOOP("settings-accounts-netvfs-la-guest_hint"),
    //% "Change only if the server does not support stronger security"
    QT_TRID_NOOP("settings-accounts-netvfs-la-security_profile_description"),
} };
static_assert(TextIds.back() != nullptr, "one entry per text id");
}

QStringList ProviderDescriptors::knownTextIds()
{
    QStringList ids;
    for (const char *id : TextIds)
        ids << QLatin1String(id);
    return ids;
}

}