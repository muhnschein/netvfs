// SPDX-License-Identifier: LGPL-2.1-or-later
#include "errortexts.h"

using namespace NetVfs;

namespace NetVfsUi {

namespace {
QString browseText(Error error)
{
    switch (error) {
    case Error::PermissionDenied:
        //% "No permission to access the start folder"
        return qtTrId("settings-accounts-netvfs-la-error_browse_permission");
    case Error::NotFound:
        //% "Start folder not found"
        return qtTrId("settings-accounts-netvfs-la-error_browse_not_found");
    case Error::NotADirectory:
        //% "Start folder is a file, not a folder"
        return qtTrId("settings-accounts-netvfs-la-error_browse_not_a_folder");
    default:
        return QString();
    }
}

QString activityText(Error error, Activity activity)
{
    if (activity == Activity::Browse)
        return browseText(error);
    if (activity == Activity::ServicePolicy && error == Error::SecurityPolicy) {
        //% "Backup requires an encrypted connection, a share and a saved password or key."
        return qtTrId("settings-accounts-netvfs-la-error_service_policy_backup");
    }
    if (activity == Activity::StoredSecret && error == Error::AuthFailed) {
        //% "Could not read the saved credentials. Update sign-in credentials."
        return qtTrId("settings-accounts-netvfs-la-error_stored_secret");
    }
    if (activity == Activity::InstallKey && error == Error::AuthFailed) {
        //% "Incorrect password. The key was not installed."
        return qtTrId("settings-accounts-netvfs-la-error_install_auth");
    }
    if (activity == Activity::KeyFile && error == Error::Unsupported) {
        //% "This key type is not supported. Use an Ed25519 or ECDSA key, or create a new one."
        return qtTrId("settings-accounts-netvfs-la-error_key_unsupported");
    }
    if (activity == Activity::KeyFile && error == Error::AuthFailed) {
        //% "Incorrect passphrase"
        return qtTrId("settings-accounts-netvfs-la-error_key_passphrase");
    }
    if (activity == Activity::KeyFile) {
        //% "This file is not a valid private key"
        return qtTrId("settings-accounts-netvfs-la-error_key_file");
    }
    return QString();
}

QString genericText(Error error)
{
    switch (error) {
    case Error::None:
        return QString();
    case Error::Canceled:
        //% "Canceled"
        return qtTrId("settings-accounts-netvfs-la-error_canceled");
    case Error::NetworkUnreachable:
        //% "Could not connect to server. Check the server address, port and network connection."
        return qtTrId("settings-accounts-netvfs-la-error_unreachable");
    case Error::Timeout:
        //% "Server did not respond. Try again later."
        return qtTrId("settings-accounts-netvfs-la-error_timeout");
    case Error::ServerIdentityUnknown:
        //% "The server has not been verified"
        return qtTrId("settings-accounts-netvfs-la-error_identity_unknown");
    case Error::ServerIdentityChanged:
        //% "The server key or certificate has changed. If you did not change it, someone may be intercepting the connection."
        return qtTrId("settings-accounts-netvfs-la-error_identity_changed");
    case Error::AuthFailed:
        //% "Could not sign in. Check your username and password or key."
        return qtTrId("settings-accounts-netvfs-la-error_auth_failed");
    case Error::SecurityPolicy:
        //% "The server does not support a secure enough connection"
        return qtTrId("settings-accounts-netvfs-la-error_security_policy");
    case Error::PermissionDenied:
        //% "No permission to save to the backup folder"
        return qtTrId("settings-accounts-netvfs-la-error_permission");
    case Error::NotFound:
        //% "Share or backup folder not found"
        return qtTrId("settings-accounts-netvfs-la-error_not_found");
    case Error::AlreadyExists:
        //% "A file with the same name as the backup folder already exists"
        return qtTrId("settings-accounts-netvfs-la-error_exists");
    case Error::NoSpace:
        //% "Not enough space on the server"
        return qtTrId("settings-accounts-netvfs-la-error_no_space");
    case Error::Unsupported:
        //% "This server does not support backup"
        return qtTrId("settings-accounts-netvfs-la-error_unsupported");
    case Error::ProtocolError:
        //% "Server error"
        return qtTrId("settings-accounts-netvfs-la-error_protocol");
    case Error::ConnectionLost:
        //% "Connection lost"
        return qtTrId("settings-accounts-netvfs-la-error_connection_lost");
    case Error::NotADirectory:
        //% "Part of the folder path is a file, not a folder"
        return qtTrId("settings-accounts-netvfs-la-error_not_a_directory");
    case Error::IsADirectory:
        //% "A folder with the same name already exists"
        return qtTrId("settings-accounts-netvfs-la-error_is_a_directory");
    case Error::DirectoryNotEmpty:
        //% "Folder is not empty"
        return qtTrId("settings-accounts-netvfs-la-error_directory_not_empty");
    case Error::InvalidName:
        //% "The server does not allow this name"
        return qtTrId("settings-accounts-netvfs-la-error_invalid_name");
    case Error::ReadOnlyFilesystem:
        //% "Server storage is read-only"
        return qtTrId("settings-accounts-netvfs-la-error_read_only");
    case Error::Locked:
        //% "File is in use"
        return qtTrId("settings-accounts-netvfs-la-error_locked");
    case Error::TooManyConnections:
        //% "Too many connections to the server. Try again later."
        return qtTrId("settings-accounts-netvfs-la-error_too_many_connections");
    case Error::RateLimited:
        //% "Too many attempts. Try again later."
        return qtTrId("settings-accounts-netvfs-la-error_rate_limited");
    case Error::TargetChanged:
    case Error::Internal:
        break;
    }
    //% "An error has occurred"
    return qtTrId("settings-accounts-netvfs-la-error_internal");
}
}

QString userErrorText(Error error, Activity activity)
{
    if (error == Error::None)
        return QString();
    const QString specific = activityText(error, activity);
    return specific.isEmpty() ? genericText(error) : specific;
}

QString signInErrorText(Error error, const QString &provider)
{
    if (provider == QLatin1String("smb") && error == Error::NotFound) {
        //% "Share not found"
        return qtTrId("settings-accounts-netvfs-la-error_share_not_found");
    }
    if (provider == QLatin1String("smb") && error == Error::PermissionDenied) {
        //% "No permission to access the share"
        return qtTrId("settings-accounts-netvfs-la-error_share_permission");
    }
    if (provider == QLatin1String("webdav") && (error == Error::NotFound || error == Error::Unsupported)) {
        //% "WebDAV folder not found. Check the WebDAV path."
        return qtTrId("settings-accounts-netvfs-la-error_webdav_path");
    }
    if (provider == QLatin1String("sftp") && error == Error::Unsupported) {
        //% "SFTP is not enabled on the server"
        return qtTrId("settings-accounts-netvfs-la-error_sftp_disabled");
    }
    return userErrorText(error);
}

QString backendMissingText()
{
    //% "Support for this server type is not installed"
    return qtTrId("settings-accounts-netvfs-la-error_backend_missing");
}

QString keyTooCostlyText()
{
    //% "This key takes too long to unlock on this device. Create a new key."
    return qtTrId("settings-accounts-netvfs-la-error_key_too_costly");
}

}