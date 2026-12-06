# Changelog

## 2.0.2 - 2026-12-06

Reworked account pages in Settings, clearer warnings when a server's key or certificate changes, and many fixes for SFTP, SMB, WebDAV and FTPS servers. Most fixes come from testing against more server programs and from a careful outside review. Thanks to jmacusik for that review and their bug reports, and to doctorflynt, PatsJolla and cedrix for reporting the update problem.

Installs over 2.0.0 and 2.0.1. Works with Lautta 1.1.0 and newer.

### Updating

- Updating no longer fails with "installed netvfs-devel-2.0.0-1 requires 'netvfs = 2.0.0-1'" on phones that got netvfs-devel from an earlier release: the update now removes that package. Developer packages it pulled in stay installed; [#125](https://github.com/muhnschein/netvfs/issues/125) shows how to remove them and get the space back.

### Accounts in Settings

- Adding an account shows Backups and Files as switches, each with its own settings below it. Rarely needed settings, such as the port, are under Advanced at the end.
- The last step of adding an account says Done and, when Files is on, offers Choose apps to pick which apps may use the account.
- An account's pages show the server type's icon and name, and its settings page shows the account's name instead of "Accounts".
- Test connection sits right under the services, and the page scrolls down to show its result.
- Update sign-in details works like it does for the phone's own accounts: it shows the account and its user name and asks you to sign in again. Cancel or Back returns to the account's settings page instead of the Accounts list.
- On the SSH key page, the password field for putting the key on the server has a short label that fits the screen, with "used once, not stored" under it.
- When a server's key or certificate has changed, a clear security warning shows, with Cancel as the main button. Accepting the new one needs its own button. This now also happens for servers the phone trusted on its own before, where it used to ask as if it were the first connection.
- For a server you set up yourself, the page shows who its certificate is issued to, until when it is valid, and the fingerprint a web browser shows for it, so you can compare them.
- Older NAS boxes with an older kind of self-signed certificate can now be accepted, instead of every connection failing with "The TLS handshake failed".
- Importing an SSH key now says what is wrong when the key uses an older kind of encryption or would take too long to open, instead of calling the passphrase wrong or the key type unsupported.

### App access

- Changing the level for new accounts no longer changes the level of accounts you already have.
- A level change that could not be saved is no longer shown as applied.
- Narrowing or taking away an app's access now always takes effect at once, also for requests the app had just sent.

### Backups and file dates

- Files uploaded to Nextcloud, ownCloud, or an FTPS server that supports it (such as ProFTPD) keep their original date instead of getting the time of the upload.
- A restore that cannot put a file in place no longer deletes the file it was meant to replace.

### All servers

- A server whose first address does not answer, often its IPv6 address, is now reached on its next address instead of failing with a timeout.
- An upload whose data stops early, such as a copy from another server that breaks off, now fails instead of keeping the shorter file as if it were complete.
- Copying or uploading no longer overwrites or deletes an existing file named like its temporary copy ("name.partial").
- A copy between two servers that you cancel ends as canceled, not with an error.
- Copying a folder into one of its own subfolders is refused at once instead of copying again and again until the server is full.
- Folders whose links lead back into themselves are no longer walked over and over when removed or copied.

### SFTP

- New files no longer end up writable by every user on servers that don't narrow file permissions themselves, such as ProFTPD's SFTP server.
- Scrubbing through a video or jumping around in a file no longer drops the connection on a slow network.
- Renaming a file onto itself under another name, such as a change of upper or lower case, no longer deletes it.
- Replacing a file on the server no longer leaves a mix of old and new when the copy fails or is canceled: the old file stays as it was.
- Uploading a file dated before 1970 or after 2106 fails with a clear error instead of storing it dated 1 January 1970.
- A connection that drops while signing in is reported as a lost connection instead of "SFTP is not enabled for this user".
- A faulty server can no longer keep a folder listing running forever: it stops with "The folder has too many entries" after 200,000 entries.

### SMB

- After the server drops a share or ends the session, the connection is replaced at once instead of every action failing for about a minute.
- Removing a folder that another computer still has open is no longer reported as failed.
- On Windows servers, removing or renaming a junction or link now acts on the link itself. Before, removing a junction could delete the files in the folder it points to.
- Files Windows keeps in a special way, such as OneDrive placeholders, show as files or folders everywhere, not as links.
- Only shared folders can be opened; system shares such as IPC$ and printers are refused.
- A faulty server can no longer keep a folder listing running forever: it stops with an error after 200,000 entries.

### WebDAV and Nextcloud

- Uploads that take longer than a minute no longer fail with "The server did not answer in time".
- Uploads to ownCloud Infinite Scale (oCIS) no longer fail while the server is still checking the new file: netvfs waits up to a minute for it.
- Copying a folder on oCIS right after uploading into it no longer fails with "The name is taken" or leaves a half-made copy behind.
- Renaming or copying a file onto the name of an existing folder says the name is taken. Before, servers such as lighttpd put the file inside that folder.
- Removing a folder that looks empty no longer deletes files in it that the server names in a way the app can't read.
- Copying, moving or removing a folder no longer reports success when the server could not handle some of the files in it.
- When the connection drops right after the server did what was asked, the app reports the lost connection instead of trying again and failing with "not found" or "already exists".
- Playing media and showing previews from the server no longer opens a new connection for every piece of the file.

### FTPS

- A folder with more files than the server will list (Pure-FTPd stops at 10,000) says "The folder has too many entries" instead of quietly showing only some of them.
- Uploading or moving into a folder that no longer exists says the folder was not found on Pure-FTPd, instead of a confusing error.
- Resumed downloads and reading from the middle of a file no longer get the wrong data on some FTP servers.
- A server that won't protect file transfers is reported as such, instead of the account asking for a new password.
- Cancelling something before the server answers no longer breaks the connection for the next request.
- Servers on a local IPv6 address now list folders and transfer files, not only sign in.
- Listings and transfers no longer fail with a lost connection when the server is briefly busy, such as during two transfers at once.

### Battery and memory

- The background service no longer wakes the phone every 5 seconds while an app stays connected without using a server, nor 50 times a second while an app in the background stops reading a folder.
- The background service no longer grows in memory each time the phone's sign-in service restarts.
- Checking a folder with very many files for changes no longer takes memory for the whole folder, and cancelling stops it at once.
- With two accounts on one server, work for one starts as soon as the other's transfers end, instead of up to a minute later.
- Checking many folders for changes stops at once with a clear error when the connection drops, and works again after a server restart.
- Apps can reach network locations again at once after their data is cleared several times in a row, instead of waiting up to three minutes.
- Drives and the network type no longer stay unavailable until a restart when the phone looked at them too early after booting.

### Security

- An app allowed only to add files can no longer take over, read details of, or destroy someone else's file.
- A program on the phone can no longer make every network location vanish from apps by storing oversized server keys on accounts.
- An SSH key file made in an unusual way can no longer keep the phone busy for hours while it is opened.
- Passwords from the phone's account store are cleared from memory after use, as intended.
- Putting an SSH key on a server whose key list is larger than 1 MiB is refused instead of loading it all into memory.

### Command line (netvfs-cli)

- Error messages from a server can no longer change the terminal's colours, title or contents.
- Pressing Ctrl-C at a password prompt no longer leaves the terminal without echo.
- `cp -r` refuses to copy a folder into itself or one of its subfolders, and `get` no longer deletes the file it was meant to replace when it can't put the download in place.

## 2.0.1 - 2026-12-01

Fixes for Nextcloud, NextcloudPi, nginx and large WebDAV folders, and a leaner bridge. Thanks to cedrix, Gepardi55 and kan_ibal for their reports.

Installs over 2.0.0. Works with Lautta 1.1.0 and 1.1.1.

### WebDAV and Nextcloud

- Backups to Nextcloud no longer fail: temporary files now end in ".partial", since Nextcloud refuses ".part".
- Backups to NextcloudPi, and to other servers running PHP behind Apache, no longer fail with "Remote size 0 does not match". The upload now says how long the file is; before, such servers stored an empty file.
- Copying many files to Nextcloud no longer stops partway with "The connection to the server dropped".
- Folders of up to 200,000 files list, and big folders take far less memory.
- On nginx, making folders, renaming, moving and copying folders work.
- When Nextcloud or ownCloud refuses a file name, apps say the server doesn't accept that name instead of "malformed request".

### SFTP and SMB

- Links to folders on SFTP servers open as folders.
- On SMB, junctions to folders open as folders, and files kept by Windows deduplication or OneDrive show as plain files.
- On SFTP servers such as SFTPGo, renaming onto a name that is taken no longer replaces the file there.

### Bridge

- After a server restarts, the first request no longer fails with "Not reachable".
- The bridge no longer grows past 100 MB of memory in long sessions, and hands memory back when no server is connected.
- Cancelling a transfer just as it finishes no longer makes the next one fail with "Canceled".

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
