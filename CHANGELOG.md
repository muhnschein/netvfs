# Changelog

## Unreleased

- On SFTP servers such as SFTPGo, moving or renaming a file onto a name that is already taken no longer replaces the file that was there. Apps now say the name exists.
- On nginx WebDAV servers, making folders, renaming or moving files and folders, and copying folders now work. Before, they failed with "The parent folder does not exist" or "The server rejected the request as malformed".
- Links to folders on SFTP servers now open as folders in apps such as Lautta, instead of showing as links that cannot be opened.
- On SMB servers, junctions to folders open as folders in apps such as Lautta, and files kept by Windows features such as deduplication or OneDrive show as plain files instead of links. Windows symbolic links still show as links that cannot be opened.
- After a server restarts, the first thing an app asks of it no longer fails with "Not reachable": the bridge sees that the server closed its connection and opens a new one first. If reading a folder or file still finds the old connection gone, the bridge tries once more on a new one; changes are never sent twice.
- The bridge no longer grows to over 100 MB of memory during long sessions with many transfers, and it hands memory back to the phone whenever no server is connected.
- Canceling a transfer, or an app leaving mid-transfer, just as it finishes no longer makes the next operation on that server fail with "Canceled".
- Backups to WebDAV servers that run PHP behind Apache, such as older NextcloudPi and Nextcloud releases from before spring 2024, no longer fail with "Remote size 0 does not match". Such servers silently stored an empty file, because the upload did not say how long the file is. It now does.
- Backups to Nextcloud accounts no longer fail. Files being uploaded now end in ".partial" instead of ".part", which Nextcloud refuses.
- Copying many files to a WebDAV server such as Nextcloud no longer stops partway with "The connection to the server dropped". It happened when the server ended a connection after its request limit (100 requests on a stock Apache) and the next upload still went out on it.
- When Nextcloud or ownCloud refuses a file name, such as one ending in ".filepart" or containing a backslash, apps now say the server doesn't accept that name, instead of "The server rejected the request as malformed".
- WebDAV folders of up to 200,000 files now list, and big folders take far less memory on the phone. Before, folders of some 90,000 files or more failed with "The server's answer is too large".

## 2.0.0 - 2026-11-27

- Breaking: you now choose per app and per account what an app may do: full access, read and add, read only, add only, or not allowed. Tapping an app's request opens the choice in Settings, where every account starts at not allowed; *Settings › Accounts › Apps using network locations* changes it later. An app you allowed before keeps full access. Apps need an update for this bridge, such as Lautta 1.1.0.
- Breaking: apps only reach servers set up as accounts in *Settings › Accounts*. The bridge no longer takes a server address, password or one-time code from an app, and no longer asks an app to trust a server. Apps need an update for this bridge, such as Lautta 1.1.0.
- Breaking: SFTP accounts no longer offer the sign-in "Ask each time (one-time codes)", and servers that ask for a one-time code or a second factor cannot be used for now. Existing such accounts fail to sign in until you switch them to a password or key in Settings.
- WebDAV accounts, such as Nextcloud, over HTTPS in *Settings › Accounts* and for apps through the bridge. Connections use TLS 1.3 only. A certificate the phone does not trust can be accepted once by its fingerprint; it is then checked on every connection.
- FTPS accounts (FTP over TLS) in *Settings › Accounts* and for apps through the bridge. Only explicit TLS 1.3 with protected transfers: plain FTP is refused. Server certificates are trusted as for WebDAV.
- Backups to WebDAV and FTPS servers in *Settings › Backup*: manual, scheduled and restore, as for SFTP and SMB.
- Apps can keep a list of a server's file names fresh with far fewer requests: the bridge checks many folders in one call and lists only those that changed. On Nextcloud and ownCloud a whole unchanged branch is known from one folder's version. For Nextcloud, apps can also let the server search file names. Apps need an update to use this, such as Lautta 1.1.0.
- Apps can ask the bridge whether the phone is on Wi-Fi, mobile data or no network, so they can keep heavy work off mobile data.
- New icons for the four account types in *Settings › Accounts*: the netvfs mark with the protocol name below.
- When a server's identity changes, apps now show that warning instead of "Cancelled" for the folder they were opening.
- A refused sign-in no longer mentions a key for accounts that have none.
- An FTPS server that cannot open a data connection right then is reported as a lost connection, not as a server without extended passive mode.

## 1.0.0 - 2026-11-17

First release, for Sailfish OS 5.2 on aarch64.

- SFTP and SMB 3.1.1 accounts in *Settings › Accounts*. SFTP signs in with a password or a key made on the phone or imported. Passwords and keys stay in the system's credential store.
- Backups to SFTP and SMB servers in *Settings › Backup*: manual, scheduled and restore, as for Nextcloud.
- Sandboxed apps such as Lautta browse SFTP and SMB servers through the netvfs bridge once you allow them. They never see a password or key.
- Apps see each server's connection state: connected, connecting, not connected, or why connecting failed.
- Apps such as Lautta can list, mount and unmount memory cards and USB drives through netvfs, including encrypted ones and drives Sailfish OS does not mount by itself, and can open *Settings › Storage*.
- Updating netvfs restarts its bridge, so apps use the new version without a reboot. A transfer running during the update stops.
- Reproducible builds: a commit always builds to the same RPMs, byte for byte. `tools/verify-rpm.sh` checks them for you (`doc/VERIFYING.md`).
