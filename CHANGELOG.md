# Changelog

## Unreleased

### All servers

- Opening a password account, a backup or *Test connection* no longer waits forever when the phone's sign-in service was just restarting: the password is asked for again, and after about 30 seconds without an answer you get an error. ([#300])
- Cancelling a copy or a folder listing that waits behind other work on the same server now stops it at once, instead of after the work ahead of it ends. ([#351])
- Copying between two locations no longer fails with "Too many connections" while idle connections hold the server's slots: one idle connection is closed to make room. ([#351])
- Reading from or closing a file whose connection was dropped now says the connection was closed, instead of signing in to the server again for nothing. ([#351])
- Cancelling a copy between two servers ends within a few seconds when the server it copies to has stopped answering, instead of up to a minute later. ([#357])
- Copying a folder into one of its own subfolders is refused also when the folder is reached through a link, instead of copying it into itself again and again until the path gets too long. ([#357])

### SFTP

- Copying a big file within one server no longer fails after a minute, and a copy that was cut off no longer blocks the next copy to the same name. ([#352])
- Listing a folder no longer hangs for good when the server answers with an empty list reply. ([#351])
- Opening a named pipe, socket or device on the server now fails at once with a clear message, instead of holding up the account's other files for a minute or, for a device, reading without end. ([#298])

### SMB

- Pipes and sockets on a share show as special files, and opening one says it can't be opened instead of showing a raw error code. ([#294])
- A network drop while signing in is reported as a lost connection, not as a server that doesn't meet the security settings. ([#302])
- An empty Windows drive opens as an empty folder instead of showing an error. ([#352])
- Deleting a read-only file, or changing anything on a read-only file system, says you don't have permission instead of showing a raw error code. ([#352])

### WebDAV and Nextcloud

- Nextcloud answers faster: netvfs keeps the server's sign-in cookie while connected, so Nextcloud no longer checks the password on every request. The cookie stays in memory only and is dropped when the server refuses it. ([#306])
- An upload into a full Nextcloud account says there is not enough space, also when the file's size isn't known in advance, instead of saying the file is too large. ([#296])
- On Apache 2.4.72 and newer, making a folder or moving one onto the name of an existing file says the name is taken instead of "No such file or folder". ([#291])
- On nginx, oCIS, rclone and SFTPGo WebDAV servers, an upload that must only create a new file no longer replaces a file with the same name. ([#305])

### Accounts in Settings

- After *Update sign-in details*, the account page shows the new server key and public key at once and no longer the old warning, and *Test connection* checks against the new key. ([#357])

### Apps using network locations

- When a change to an app's access can't be saved, the page goes back to the levels in effect and says so, also after the *New accounts* list closes, and the unsaved level is no longer written out later. ([#357])
- An app's access request no longer stays behind in Events when the phone updates or removes netvfs or the user logs out, and one left behind by a crash goes away the next time the app connects. ([#303])
- An app that connects just as netvfs is about to close after a quiet spell is no longer cut off while it signs in. ([#361])
- Checking many folders with long names for changes no longer fails with "Arguments too large": one check may now carry up to 1 MiB. ([#361])

### FTPS

- On FTPS servers such as Pure-FTPd, copying files and opening folders no longer signs in again each time, so many small files copy much faster. ([#295])
- A wrong port or a server that never answers fails after 15 seconds instead of a minute. ([#352])

### WebDAV and FTPS

- A server that cuts the connection while Lautta connects to it says it can't be reached, as SFTP servers already did, instead of saying the connection was lost. ([#304])

### FTPS and SMB

- Canceling a transfer on a connection that stopped answering ends at once instead of after a second. ([#293])

### Command line

- Copying a folder with `cp -r` copies everything it can, then says how many pipes, sockets or links that don't lead to a file it skipped, and ends with an error instead of reporting success. ([#301])
- `mv --replace` from a file to the same file reached through a linked folder no longer deletes it. ([#351])
- `get` and backup restores no longer empty or delete an existing file named like the download plus `.partial`, or write through a link of that name. ([#357])
- `cp -r --to-url` that names the same place as `--url` refuses to copy a folder into itself, as plain `cp -r` does. ([#357])

### Checking a package

- `tools/verify-rpm.sh` says DIFFERENT when a package's install scripts, triggers, dependencies or file capabilities differ from the rebuild, instead of calling it SAME FILES. ([#353])

[#291]: https://github.com/muhnschein/netvfs/pull/291
[#293]: https://github.com/muhnschein/netvfs/pull/293
[#294]: https://github.com/muhnschein/netvfs/pull/294
[#295]: https://github.com/muhnschein/netvfs/pull/295
[#296]: https://github.com/muhnschein/netvfs/pull/296
[#298]: https://github.com/muhnschein/netvfs/pull/298
[#300]: https://github.com/muhnschein/netvfs/pull/300
[#301]: https://github.com/muhnschein/netvfs/pull/301
[#302]: https://github.com/muhnschein/netvfs/pull/302
[#303]: https://github.com/muhnschein/netvfs/pull/303
[#304]: https://github.com/muhnschein/netvfs/pull/304
[#305]: https://github.com/muhnschein/netvfs/pull/305
[#306]: https://github.com/muhnschein/netvfs/pull/306
[#351]: https://github.com/muhnschein/netvfs/pull/351
[#352]: https://github.com/muhnschein/netvfs/pull/352
[#353]: https://github.com/muhnschein/netvfs/pull/353
[#357]: https://github.com/muhnschein/netvfs/pull/357
[#361]: https://github.com/muhnschein/netvfs/pull/361

## 2.0.2 - 2026-12-06

Reworked account pages, clearer server security warnings, and many fixes for all four server types. Thanks to jmacusik for a careful review and many bug reports, and to doctorflynt, PatsJolla and cedrix for reporting the update problem.

Installs over 2.0.0 and 2.0.1. Works with Lautta 1.1.0 and newer.

### Updating

- Updating no longer fails when netvfs-devel from an earlier release is installed: the update removes it. To also remove the developer packages it pulled in, see [#125](https://github.com/muhnschein/netvfs/issues/125). ([#148])

### Accounts in Settings

- Adding and editing an account is tidier: Backups and Files are switches with their own settings, rarely needed settings sit under Advanced, the header shows the server type and the account's name, Test connection sits right under the services and scrolls to its result, and the last step offers Choose apps. ([#274], [#252], [#256])
- Update sign-in details works like it does for the phone's own accounts, and Cancel returns to the account's settings. ([#282], [#258])
- A changed server key or certificate shows a clear security warning, also for servers the phone trusted on its own before. For a server you set up yourself, the page shows the certificate's details. ([#274], [#236])
- Older NAS boxes with an older kind of self-signed certificate can be accepted. ([#181])
- SSH keys: clearer messages when a key can't be imported, and a password label that fits the screen. ([#218], [#257], [#253])

### App access

- Changing the level for new accounts leaves existing accounts alone, and a change that could not be saved is no longer shown as applied. ([#234])
- Narrowing or taking away an app's access always takes effect at once. ([#200])

### All servers

- A server whose first address doesn't answer, often its IPv6 address, is reached on its next one. ([#222])
- Uploads keep their original date on Nextcloud, ownCloud, and FTPS servers that support it. ([#262])
- Broken-off uploads and failed replacements no longer leave a short or mixed-up file behind, and an existing "name.partial" file is never overwritten. ([#158], [#157], [#229])
- Copying a folder into its own subfolder is refused, and folders whose links loop are no longer walked forever. ([#227], [#231])
- A copy between two servers that you cancel ends as canceled, not with an error. ([#197])
- A faulty server can no longer keep a folder listing running forever. ([#220], [#193])

### SFTP

- New files are no longer writable by everyone on servers such as ProFTPD. ([#276])
- Scrubbing through a video on a slow network no longer drops the connection. ([#214])
- Renaming a file onto itself under another name, such as a change of case, no longer deletes it. ([#146])
- Clearer errors for a connection lost while signing in, and for files dated before 1970 or after 2106. ([#216], [#212])

### SMB

- A dropped share or session is reconnected at once instead of failing for about a minute. ([#159])
- On Windows servers, removing or renaming a junction or link acts on the link, not on the folder it points to, and OneDrive placeholders show as files. ([#195])
- Removing a folder another computer has open is no longer reported as failed, and system shares such as IPC$ can't be opened. ([#145], [#160])

### WebDAV and Nextcloud

- Uploads that take longer than a minute no longer time out. ([#154])
- ownCloud Infinite Scale: uploads, and working with files and folders right after uploading, no longer fail while the server checks the new files. ([#285], [#287])
- Copying, moving or removing a folder no longer reports success when some files failed, and never deletes files the app couldn't read. ([#155], [#156])
- Renaming onto an existing folder's name says the name is taken, also on lighttpd. ([#279])
- A connection that drops right after a change is reported as lost, instead of a confusing "not found" or "already exists". ([#185])
- Media and previews no longer open a new connection for every read. ([#186])

### FTPS

- Big folders on Pure-FTPd say "The folder has too many entries" instead of quietly showing only some files, and a missing folder is reported as not found. ([#277], [#280])
- Resumed downloads read the right data, cancelling no longer breaks the connection, and a busy server is asked again for a data port. ([#142], [#180], [#255])
- Servers on a local IPv6 address work fully, and a server that won't protect transfers says so instead of asking for a new password. ([#179], [#178])

### Background service

- It no longer wakes the phone every 5 seconds, or 50 times a second, while apps sit idle, and no longer grows in memory when the phone's sign-in service restarts. ([#202], [#173], [#267])
- Checking folders for changes takes less memory and stops at once on cancel or a lost connection. ([#161])
- With two accounts on one server, one no longer waits up to a minute for the other. ([#153])
- Apps reach network locations at once after their data is cleared several times, and drives no longer stay unavailable when checked too early after booting. ([#264], [#189])

### Security

- An app allowed only to add files can no longer take over other files or read their details. ([#150], [#172], [#229])
- A program on the phone can no longer hide every network location from apps. ([#169])
- Unusual SSH key files can no longer keep the phone busy for hours, an oversized key list on a server is refused, and passwords are cleared from memory after use. ([#152], [#204], [#208])

### Command line and restore

- Server error messages can no longer change the terminal, Ctrl-C at a password prompt no longer leaves the terminal without echo, and `cp -r` refuses to copy a folder into itself. ([#210], [#225], [#227])
- A restore or `netvfs-cli get` that can't put a file in place no longer deletes the file it was meant to replace. ([#206])

[#142]: https://github.com/muhnschein/netvfs/pull/142
[#145]: https://github.com/muhnschein/netvfs/pull/145
[#146]: https://github.com/muhnschein/netvfs/pull/146
[#148]: https://github.com/muhnschein/netvfs/pull/148
[#150]: https://github.com/muhnschein/netvfs/pull/150
[#152]: https://github.com/muhnschein/netvfs/pull/152
[#153]: https://github.com/muhnschein/netvfs/pull/153
[#154]: https://github.com/muhnschein/netvfs/pull/154
[#155]: https://github.com/muhnschein/netvfs/pull/155
[#156]: https://github.com/muhnschein/netvfs/pull/156
[#157]: https://github.com/muhnschein/netvfs/pull/157
[#158]: https://github.com/muhnschein/netvfs/pull/158
[#159]: https://github.com/muhnschein/netvfs/pull/159
[#160]: https://github.com/muhnschein/netvfs/pull/160
[#161]: https://github.com/muhnschein/netvfs/pull/161
[#169]: https://github.com/muhnschein/netvfs/pull/169
[#172]: https://github.com/muhnschein/netvfs/pull/172
[#173]: https://github.com/muhnschein/netvfs/pull/173
[#178]: https://github.com/muhnschein/netvfs/pull/178
[#179]: https://github.com/muhnschein/netvfs/pull/179
[#180]: https://github.com/muhnschein/netvfs/pull/180
[#181]: https://github.com/muhnschein/netvfs/pull/181
[#185]: https://github.com/muhnschein/netvfs/pull/185
[#186]: https://github.com/muhnschein/netvfs/pull/186
[#189]: https://github.com/muhnschein/netvfs/pull/189
[#193]: https://github.com/muhnschein/netvfs/pull/193
[#195]: https://github.com/muhnschein/netvfs/pull/195
[#197]: https://github.com/muhnschein/netvfs/pull/197
[#200]: https://github.com/muhnschein/netvfs/pull/200
[#202]: https://github.com/muhnschein/netvfs/pull/202
[#204]: https://github.com/muhnschein/netvfs/pull/204
[#206]: https://github.com/muhnschein/netvfs/pull/206
[#208]: https://github.com/muhnschein/netvfs/pull/208
[#210]: https://github.com/muhnschein/netvfs/pull/210
[#212]: https://github.com/muhnschein/netvfs/pull/212
[#214]: https://github.com/muhnschein/netvfs/pull/214
[#216]: https://github.com/muhnschein/netvfs/pull/216
[#218]: https://github.com/muhnschein/netvfs/pull/218
[#220]: https://github.com/muhnschein/netvfs/pull/220
[#222]: https://github.com/muhnschein/netvfs/pull/222
[#225]: https://github.com/muhnschein/netvfs/pull/225
[#227]: https://github.com/muhnschein/netvfs/pull/227
[#229]: https://github.com/muhnschein/netvfs/pull/229
[#231]: https://github.com/muhnschein/netvfs/pull/231
[#234]: https://github.com/muhnschein/netvfs/pull/234
[#236]: https://github.com/muhnschein/netvfs/pull/236
[#252]: https://github.com/muhnschein/netvfs/pull/252
[#253]: https://github.com/muhnschein/netvfs/pull/253
[#255]: https://github.com/muhnschein/netvfs/pull/255
[#256]: https://github.com/muhnschein/netvfs/pull/256
[#257]: https://github.com/muhnschein/netvfs/pull/257
[#258]: https://github.com/muhnschein/netvfs/pull/258
[#262]: https://github.com/muhnschein/netvfs/pull/262
[#264]: https://github.com/muhnschein/netvfs/pull/264
[#267]: https://github.com/muhnschein/netvfs/pull/267
[#274]: https://github.com/muhnschein/netvfs/pull/274
[#276]: https://github.com/muhnschein/netvfs/pull/276
[#277]: https://github.com/muhnschein/netvfs/pull/277
[#279]: https://github.com/muhnschein/netvfs/pull/279
[#280]: https://github.com/muhnschein/netvfs/pull/280
[#282]: https://github.com/muhnschein/netvfs/pull/282
[#285]: https://github.com/muhnschein/netvfs/pull/285
[#287]: https://github.com/muhnschein/netvfs/pull/287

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
