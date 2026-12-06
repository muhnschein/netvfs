# Changelog

## Unreleased

- Apps that use network locations, such as Lautta, can reach them again at once after their data is cleared several times in a row. Before, the third or fourth time within three minutes left them without network locations for up to three minutes.
- On the SSH key page, the password field for installing the key now has a short label that fits the screen, and "used once, not stored" is shown under it.
- The settings page of an account now shows the account's name in its header instead of "Accounts".
- Cancel or Back in Update sign-in details now returns to the account's settings page instead of the Accounts list.
- A copy between two servers that you cancel now ends as canceled, not with an error such as a lost connection.
- Drives and the network kind no longer stay unavailable until the bridge restarts when the first look at them came too early after boot.
- The background service no longer wakes the phone every 5 seconds while an app stays connected without any open server connection.
- Updating no longer fails with "installed netvfs-devel-2.0.0-1 requires 'netvfs = 2.0.0-1'" on phones that got netvfs-devel from an earlier release: the update removes that package. Thanks to doctorflynt, PatsJolla and cedrix for their reports.
- After Test connection on an account's settings page, the page now scrolls down to show the result.
- The background service no longer grows in memory each time the phone's sign-in service restarts while it stays open.
- Adding an account now shows Backups and Files as switches under Services, each with its own settings below it. Settings that are rarely needed, such as the port, are under Advanced at the end.
- The header of an account's pages shows the server type's icon and name.
- Test connection now sits right under the services on an account's settings page, so its result shows without scrolling past the server details.
- Update sign-in details now also lets you change the user name.
- The last step of adding an account says Done and, when Files is on, offers Choose apps to pick which apps may use the account.
- When a server's key or certificate has changed, a clear security warning now shows, and Cancel is the main button. Accepting the new one needs its own button.
- When the phone cannot check a server's certificate by itself, such as for a server you set up yourself, the page now shows who the certificate is issued to, until when it is valid, and the fingerprint that a web browser shows for it.

### SFTP

- New files no longer end up writable by every account on servers that do not narrow file permissions themselves, such as ProFTPD's SFTP server. netvfs now lets the server choose the permissions when the app does not ask for specific ones.
- Importing an encrypted PEM key that uses an older kind of encryption the app cannot open now says so and how to fix it, instead of claiming the passphrase is wrong.
- Importing a key that would take too long to open now says so, instead of claiming the key type is not supported.
- Jumping around in a file, such as scrubbing through a video, no longer drops the connection on a slow network.
- A folder listing stops with "The folder has too many entries" after 200,000 entries, as with WebDAV and FTPS, instead of running on for as long as a faulty server keeps sending.
- Uploading a file dated before 1970 or after 2106 now fails with a clear error before anything is written, instead of storing the file dated 1 January 1970.
- A connection that drops while signing in is now reported as a lost connection instead of "SFTP is not enabled for this user".
- Renaming a file with Replace onto itself under another name, such as a change of upper or lower case or a path through a linked folder, no longer deletes it.
- Copying a file over another one on the server no longer leaves a mix of both when the copy fails or is canceled: the old file stays as it was.

### WebDAV and Nextcloud

- Uploading to ownCloud Infinite Scale (oCIS), and renaming, copying, opening or deleting a file just uploaded there, no longer fails with "The server answered with an error" while the server is still checking the new file. The app now waits up to a minute for the check to finish, and then says the server is still processing the file.
- Copying a folder on oCIS right after uploading into it no longer fails with "The name is taken" and no longer leaves a half-made copy behind. The app waits for the new files to be checked and then copies the folder.
- Renaming or copying a file to the name of an existing folder now says the name is taken. Before, servers such as lighttpd put the file inside that folder and the app reported success.
- Uploads that take longer than a minute no longer fail with "The server did not answer in time".
- Removing a folder that looks empty no longer deletes files in it that the server names in a way the app cannot read, such as a bare "%" in the name. The folder is left alone instead, and moving a file onto such a folder no longer replaces it.
- Copying, moving or removing a folder no longer reports success when the server could not handle some of the files in it.
- When the connection drops right after the server carried out a rename, move, copy, removal or new folder, the app reports the lost connection instead of sending the request again and failing with "not found" or "already exists".
- Playing media and showing previews from the server no longer opens a new connection for every part of the file read.

### SMB

- Pipe and printer shares, such as IPC$, can no longer be opened as folders; only disk shares can. A sign-in onto such a share is refused.
- After the server drops a share or ends the session (for example a Samba "close-share" or an expired session), the connection is replaced at once instead of every call failing for about a minute.
- Removing a folder that another computer still has open is no longer reported as failed.
- A folder listing stops with an error after 200,000 entries, as on WebDAV and FTPS, so a faulty server can no longer keep a listing running and growing forever.
- Files that Windows stores in a special way, such as deduplicated files or OneDrive placeholders, now show as files or folders when opened or checked directly, as they do in the folder listing, instead of as links.
- On Windows servers, removing or renaming a junction or symbolic link now removes or renames the link itself. Before, removing a junction could delete the files in the folder it points to, and renaming one moved that folder; symbolic links could not be removed or renamed at all. Opening a symbolic link now says that following it is not supported instead of failing with an unknown error.

### Security

- Narrowing or revoking an app's access in Settings now takes effect even when the bridge can no longer watch its settings file, for example after an app used up the system's file watches: the bridge then reads the file before each call. Calls the app sent just before a narrowing are no longer carried out.
- An encrypted SSH key file with unusually long or short lines no longer slips past the limit on how long opening a key may take; such a file could keep the phone busy for hours.
- An app allowed only to add files can no longer take over someone else's file by cancelling an upload or copy onto its name.
- A program on the phone can no longer make every network location vanish from apps by recording oversized server keys on accounts.
- An app allowed only to add files can no longer read a file's size, dates and owner by asking whether it changed.
- Copying or uploading a file no longer overwrites or deletes an existing file named like its temporary copy ("name.partial"), so an app allowed only to add files can no longer destroy such a file.
- Passwords fetched from the phone's account store are now cleared from memory after use, as intended; before, only a copy was cleared.
- Installing an SSH key on a server whose authorized_keys file is larger than 1 MiB is refused instead of loading the whole file into memory.

### FTPS

- A folder with more files than the server is willing to list (Pure-FTPd stops at 10,000 by default) now says "The folder has too many entries" instead of showing only part of its files as if that were all.
- Uploading or moving into a folder that no longer exists now says the folder was not found on Pure-FTPd servers, instead of "the server refused the name" or "unexpected reply from the server".
- Reading a file from the middle (resumed downloads, ranged reads) no longer returns the wrong bytes on FTP servers that forget the restart position when a transfer is prepared.
- A server that will not set up protected transfers (PBSZ) is now reported as not protecting file transfers, instead of the account asking for a new password.
- Cancelling a request while the server has not answered yet no longer breaks the connection, so the next request goes on without signing in again.
- Servers reached at an IPv6 link-local address (fe80::…%wlan0) now list folders and transfer files, not only sign in.
- A listing or transfer no longer fails with a lost connection when the server is briefly out of free data ports, as can happen with two transfers at once: the app asks for a port again.

### SFTP, SMB, WebDAV and FTPS

- A server whose first address does not answer, often its IPv6 address, is now reached on its next address instead of failing with a timeout.

### SFTP, SMB and FTPS

- An upload whose data stops early, such as a copy from another server that breaks off, now fails instead of reporting the shorter file as complete.

### WebDAV and FTPS

- Files uploaded to Nextcloud, ownCloud or an FTPS server that offers it (such as ProFTPD) now keep their original modified date instead of getting the time of the upload. Other WebDAV servers have no way to set it.
- Servers with an older kind of self-signed certificate (X.509 version 1, found on some older NAS boxes) can now be accepted and pinned, instead of every connection failing with "The TLS handshake failed".

### Bridge

- Walking, removing or copying a folder that follows links no longer repeats it over and over when a link leads back through a second link.
- Copying a folder into one of its own subfolders on the same server is refused at once instead of copying it again and again until the server is full.
- The bridge no longer wakes the phone 50 times a second while an app in the background stops reading a folder listing.
- With two accounts on one server, work for one account starts as soon as the other account's transfers end, instead of up to a minute later.
- Checking many folders for changes stops at once with a clear error when the connection drops, instead of failing each folder one by one, and works again on a fresh connection after a server restart.
- Checking a folder with very many files no longer takes memory for the whole folder, and cancelling it stops it at once.

### Command line

- Error messages from a server can no longer change the terminal's colours, title or contents: control characters in them are shown as "?".
### Accounts

- When a WebDAV or FTPS server that the phone used to trust presents a certificate the phone does not trust, updating the sign-in details now warns that the certificate has changed instead of asking as if it were the first connection.
- `netvfs-cli cp -r` refuses to copy a folder into itself or one of its subfolders.
- Pressing Ctrl-C at a password prompt no longer leaves the terminal without echo.
### App access

- Changing the level for new accounts no longer changes the level of accounts you already have.
- A level change that could not be saved is no longer shown as applied: the page shows the levels in effect and says the change was not saved.
### Restore and command line

- A restore or `netvfs-cli get` that cannot put the downloaded file in place no longer deletes the file it was meant to replace.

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
