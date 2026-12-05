// SPDX-License-Identifier: LGPL-2.1-or-later
#include "providerdescriptors.h"

#include <QtCore/QtGlobal>

#include <array>

namespace NetVfsUi {

namespace {
constexpr std::array<const char *, 35> TextIds = { {
    //% "Server"
    QT_TRID_NOOP("settings-accounts-netvfs-la-server"),
    //% "Server name or IP address"
    QT_TRID_NOOP("settings-accounts-netvfs-ph-server"),
    //% "Port"
    QT_TRID_NOOP("settings-accounts-netvfs-la-port"),
    //% "Share"
    QT_TRID_NOOP("settings-accounts-netvfs-la-share"),
    //% "Name of the shared folder on the server"
    QT_TRID_NOOP("settings-accounts-netvfs-ph-share"),
    //% "Leave empty to see all shares of the server. Backups need a share."
    QT_TRID_NOOP("settings-accounts-netvfs-la-share_optional"),
    //% "User name"
    QT_TRID_NOOP("settings-accounts-netvfs-la-user"),
    //% "Domain or workgroup (optional)"
    QT_TRID_NOOP("settings-accounts-netvfs-la-domain"),
    //% "Backups folder"
    QT_TRID_NOOP("settings-accounts-netvfs-la-backups_folder"),
    //% "Inside the share."
    QT_TRID_NOOP("settings-accounts-netvfs-la-folder_in_share"),
    //% "Relative to the home folder, or starting with / for an absolute path."
    QT_TRID_NOOP("settings-accounts-netvfs-la-folder_in_home"),
    //% "Relative to the server path."
    QT_TRID_NOOP("settings-accounts-netvfs-la-folder_in_base"),
    //% "Path on the server"
    QT_TRID_NOOP("settings-accounts-netvfs-la-base_path"),
    //% "The WebDAV folder, for example /remote.php/dav/files/<user>/ on Nextcloud. Leave empty for the server's root."
    QT_TRID_NOOP("settings-accounts-netvfs-la-base_path_description"),
    //% "Ask the server's administrator for an account. If the server uses two-step verification, create an app password for this device."
    QT_TRID_NOOP("settings-accounts-netvfs-la-webdav_password_hint"),
    //% "Start folder"
    QT_TRID_NOOP("settings-accounts-netvfs-la-files_root"),
    //% "Password"
    QT_TRID_NOOP("settings-accounts-netvfs-me-password"),
    //% "SSH key: generate a new key"
    QT_TRID_NOOP("settings-accounts-netvfs-me-key_generate"),
    //% "SSH key: import a key file"
    QT_TRID_NOOP("settings-accounts-netvfs-me-key_import"),
    //% "Use a password that you use nowhere else. A server you connect to could try to guess it."
    QT_TRID_NOOP("settings-accounts-netvfs-la-password_warning"),
    //% "After checking the server's identity you can copy the public key, or install it on the server with your password."
    QT_TRID_NOOP("settings-accounts-netvfs-la-key_mode_hint"),
    //% "Connection security"
    QT_TRID_NOOP("settings-accounts-netvfs-la-security_profile"),
    //% "Signed and encrypted (SMB 3)"
    QT_TRID_NOOP("settings-accounts-netvfs-me-profile_strict"),
    //% "Signed, encrypted when the server offers it (SMB 3)"
    QT_TRID_NOOP("settings-accounts-netvfs-me-profile_signed"),
    //% "Guest, without signing in"
    QT_TRID_NOOP("settings-accounts-netvfs-me-profile_guest"),
    //% "Show administrative shares"
    QT_TRID_NOOP("settings-accounts-netvfs-la-show_admin_shares"),
    //% "Shares whose name ends in $, such as C$."
    QT_TRID_NOOP("settings-accounts-netvfs-la-show_admin_shares_description"),
    //% "Allow an insecure connection"
    QT_TRID_NOOP("settings-accounts-netvfs-la-allow_insecure"),
    //% "Guest connections are neither signed nor encrypted: others on the network can read or change files. Never used for backups."
    QT_TRID_NOOP("settings-accounts-netvfs-la-allow_insecure_smb"),
    //% "Inside the share, or /share/folder when no share is set."
    QT_TRID_NOOP("settings-accounts-netvfs-la-files_root_smb"),
    //% "Leave empty for the home folder."
    QT_TRID_NOOP("settings-accounts-netvfs-la-files_root_home"),
    //% "Home folder"
    QT_TRID_NOOP("settings-accounts-netvfs-ph-files_root_home"),
    //% "Top of the share"
    QT_TRID_NOOP("settings-accounts-netvfs-ph-files_root_share"),
    //% "Guests can only use shares that the server opens to everyone."
    QT_TRID_NOOP("settings-accounts-netvfs-la-guest_hint"),
    //% "Change this only if the server cannot do better."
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