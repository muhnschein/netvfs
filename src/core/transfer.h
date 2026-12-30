// SPDX-License-Identifier: LGPL-2.1-or-later
#ifndef NETVFS_TRANSFER_H
#define NETVFS_TRANSFER_H

#include "backend.h"

#include <QtCore/QDateTime>

namespace NetVfs::Transfer {

// Called by a backend once a file at the upload's destination counts as its own.
NETVFS_EXPORT void uploadOpened(QIODevice *source);
NETVFS_EXPORT QString partName(const QString &path);
// The version of a file seen earlier. Every part set must match; an etag's "W/" is not compared (Apache
// drops it once a file is a second old).
struct NETVFS_EXPORT FileVersion {
    QByteArray etag;
    QDateTime modified;
    qint64 size = -1;

    bool isEmpty() const;
    bool matches(const Entry &entry) const;
};

// Defaults are the backup policy: "<name>.partial" temporary, size verification, Replace on commit,
// files 0600.
struct TransferPolicy {
    QString tempName;
    bool useTempName = true;
    bool verifySize = true;
    RenameMode commitMode = RenameMode::Replace;
    qint32 createMode = 0600;
    QDateTime modified;
    // Resume: openWrite(Resume) on the temporary name after checking `resumeOffset` equals its
    // remote size; `source` positioned to it first. Needs WriteResume.
    bool resume = false;
    qint64 resumeOffset = 0;
    // Looks at the target before anything is sent: a folder, or under NoReplace any entry, is
    // AlreadyExists; a replaced file's permission bits go to the new one instead of createMode.
    bool checkTarget = false;
    // Replaces the target only while it still has this version, else TargetChanged (detail "changed" or
    // "deleted") and the target stays as it is; a link is Unsupported. Looked at before anything is
    // sent, then by the server itself (ConditionalReplace) or right before the rename. Temporary name,
    // commitMode and permission bits as with checkTarget.
    FileVersion onlyIf;
    // With onlyIf: the version written. Set on success, and on a failure that may have come after the
    // replacement; else left alone.
    Entry *written = nullptr;
};

// Free-space check, upload to the temporary name, size check against bytes sent, rename to
// "<final>" with policy.commitMode. Without tempName or resume the temporary "<final>.partial" is
// created new, never replaced: when it exists, "<final>.<random>.partial" is created instead.
// Long names use a short random sibling ending in .partial. On failure only a confirmed open
// permits cleanup (best effort), except canceled or failed resumable upload, which
// keeps it. After a cancel the removal gets 1 s, then is canceled too. `size` -1: unknown,
// free-space check skipped.
NETVFS_EXPORT Result upload(Backend *backend, QIODevice *source, qint64 size,
                            const QString &finalPath, Progress *progress = nullptr,
                            const TransferPolicy &policy = TransferPolicy());
NETVFS_EXPORT Result uploadFile(Backend *backend, const QString &localPath,
                                const QString &finalPath, Progress *progress = nullptr,
                                const TransferPolicy &policy = TransferPolicy());

// Download to "<local>.partial" created new (taken: "<local>.<random>.partial"), flush, size check,
// long names use a short random sibling ending in .partial. Rename to "<local>" (replacing).
// That temporary is removed on failure.
NETVFS_EXPORT Result downloadFile(Backend *backend, const QString &remotePath,
                                  const QString &localPath, Progress *progress = nullptr);

// Removes regular files in `dir` matching `pattern` (wildcard, default "*.partial") older than `now -
// maxAgeSecs`. Missing directory is not an error.
NETVFS_EXPORT Result removeStaleParts(Backend *backend, const QString &dir,
                                      const QDateTime &now = QDateTime::currentDateTimeUtc(),
                                      qint64 maxAgeSecs = 24 * 60 * 60,
                                      const QString &pattern = QStringLiteral("*.partial"));

}
#endif
