// SPDX-License-Identifier: LGPL-2.1-or-later
#include "transfer.h"
#include "logging.h"
#include "names.h"
#include "paths.h"

#include <QtCore/QFile>
#include <QtCore/QFileInfo>
#include <QtCore/QRegExp>
#include <QtCore/QUuid>

#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <memory>
#include <mutex>
#include <system_error>
#include <thread>

#include <fcntl.h>
#include <unistd.h>

namespace NetVfs::Transfer {

namespace {

class CountingReader : public QIODevice
{
public:
    explicit CountingReader(QIODevice *source) : m_source(source) {}

    bool isSequential() const override { return true; }
    qint64 size() const override { return m_source->size(); }
    qint64 count() const { return m_count; }
    bool opened() const { return m_opened; }
    void markOpened() { m_opened = true; }

protected:
    qint64 readData(char *data, qint64 maxSize) override
    {
        const qint64 n = m_source->read(data, maxSize);
        if (n > 0)
            m_count += n;
        return n;
    }
    qint64 writeData(const char *, qint64) override { return -1; }

private:
    QIODevice *m_source;
    qint64 m_count = 0;
    bool m_opened = false;
};

void logRemovalFailure(const char *what, const Result &r)
{
    qCWarning(lcNetVfsCore) << "Could not remove" << what << errorName(r.error());
    qCDebug(lcNetVfsCore) << r.message();
}

constexpr std::chrono::seconds CleanupBudget(1);
constexpr qint32 PermissionBits = 0777;

class CancelLater
{
public:
    explicit CancelLater(Backend *backend) : m_backend(backend) {}
    CancelLater(const CancelLater &) = delete;
    CancelLater &operator=(const CancelLater &) = delete;
    ~CancelLater()
    {
        {
            std::scoped_lock lock(m_mutex);
            m_finished = true;
        }
        m_wake.notify_all();
        if (m_thread.joinable())
            m_thread.join();
    }

    bool start()
    {
        try {
            m_thread = std::thread([this] { run(); });
        } catch (const std::system_error &) {
            return false;
        }
        return true;
    }

private:
    void run()
    {
        std::unique_lock lock(m_mutex);
        if (!m_wake.wait_for(lock, CleanupBudget, [this] { return m_finished; }))
            m_backend->cancel();
    }

    Backend *m_backend;
    std::mutex m_mutex;
    std::condition_variable m_wake;
    bool m_finished = false;
    std::thread m_thread;
};

void removeQuietly(Backend *backend, const QString &path, const Result &cause)
{
    Result r = cause.error() == Error::Canceled ? cause : backend->removeFile(path);
    if (r.error() == Error::Canceled) {
        backend->resetCancel();
        if (CancelLater budget(backend); budget.start())
            r = backend->removeFile(path);
    }
    if (!r.ok() && r.error() != Error::NotFound)
        logRemovalFailure("partial file", r);
}

QByteArray strongPart(const QByteArray &etag)
{
    return etag.startsWith("W/") ? etag.mid(2) : etag;
}

}
void uploadOpened(QIODevice *source)
{
    if (auto *reader = dynamic_cast<CountingReader *>(source))
        reader->markOpened();
}

bool FileVersion::isEmpty() const
{
    return etag.isEmpty() && !modified.isValid() && size < 0;
}

bool FileVersion::matches(const Entry &entry) const
{
    return (etag.isEmpty() || strongPart(etag) == strongPart(entry.etag))
        && (!modified.isValid() || modified == entry.modified) && (size < 0 || size == entry.size);
}

QString partName(const QString &path)
{
    return path + QStringLiteral(".partial");
}

namespace {

bool ownsTemporaryName(const TransferPolicy &policy)
{
    return policy.useTempName && policy.tempName.isEmpty() && !policy.resume;
}

QString automaticPart(const QString &target, qint64 limit, bool retry)
{
    if (limit <= 0)
        limit = 255;
    const QString suffix = QStringLiteral(".partial");
    const qint64 length = Names::encode(Paths::fileName(target)).size();
    if (!retry && length + suffix.size() <= limit)
        return partName(target);
    const QString tag = QString::fromLatin1(QUuid::createUuid().toRfc4122().toHex());
    if (length + 9 + suffix.size() <= limit)
        return target + QLatin1Char('.') + tag.left(8) + suffix;
    const auto room = int(qBound<qint64>(1, limit - suffix.size(), tag.size()));
    return Paths::join(Paths::parent(target), tag.left(room) + suffix);
}

int createNew(const QString &path)
{
    return ::open(QFile::encodeName(path).constData(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0666); // NOSONAR
}

QString temporaryPath(const QString &target, const TransferPolicy &policy, qint64 limit)
{
    if (!policy.useTempName)
        return target;
    if (policy.tempName.isEmpty())
        return policy.resume ? partName(target) : automaticPart(target, limit, false);
    return Paths::join(Paths::parent(target), policy.tempName);
}

Result checkFreeSpace(Backend *backend, const QString &target, qint64 needed)
{
    if (needed < 0)
        return Result::success();
    qint64 available = -1;
    const Result r = backend->freeSpace(Paths::parent(target), &available);
    if (r.error() == Error::Canceled)
        return r;
    if (r.ok() && available >= 0 && available < needed) {
        return Result(Error::NoSpace,
                      QStringLiteral("The server has %1 bytes free, %2 needed").arg(available).arg(needed));
    }
    if (!r.ok() && r.error() != Error::Unsupported)
        qCDebug(lcNetVfsCore) << "Free space unknown:" << r.toString();
    return Result::success();
}

bool skipSource(QIODevice *source, qint64 offset)
{
    if (!source->isSequential())
        return source->seek(offset);
    QByteArray scratch;
    qint64 left = offset;
    while (left > 0) {
        scratch = source->read(qMin<qint64>(left, 256 * 1024));
        if (scratch.isEmpty())
            return false;
        left -= scratch.size();
    }
    return true;
}

Result writeResumed(Backend *backend, CountingReader *reader, const QString &path, qint64 size,
                    const TransferPolicy &policy, Progress *progress)
{
    WriteOptions options;
    options.disposition = WriteOptions::Disposition::Resume;
    options.resumeOffset = policy.resumeOffset;
    options.createMode = policy.createMode;
    options.expectedSize = size;
    options.modified = policy.modified;
    WriteHandle *raw = nullptr;
    Result r = backend->openWrite(path, options, &raw);
    std::unique_ptr<WriteHandle> handle(raw);
    if (!r.ok())
        return r;
    QByteArray buffer(256 * 1024, Qt::Uninitialized);
    for (;;) {
        if (progress && progress->canceled()) {
            handle->abort();
            return Result(Error::Canceled);
        }
        const qint64 n = reader->read(buffer.data(), buffer.size());
        if (n < 0) {
            handle->abort();
            return Result(Error::Internal, QStringLiteral("Cannot read the local file"));
        }
        if (n == 0)
            break;
        r = handle->write(buffer.constData(), n);
        if (!r.ok()) {
            handle->abort();
            return r;
        }
        if (progress)
            progress->update(policy.resumeOffset + reader->count(), size);
    }
    return handle->commit();
}

Result checkPolicy(const QString &target, const TransferPolicy &policy)
{
    if (Paths::fileName(target).isEmpty())
        return Result(Error::Internal, QStringLiteral("Upload target has no file name"));
    if (policy.resume && (!policy.useTempName || policy.resumeOffset < 0))
        return Result(Error::Internal, QStringLiteral("Resuming needs a temporary name and an offset"));
    return Result::success();
}

Result prepareResume(Backend *backend, QIODevice *source, const QString &part, const TransferPolicy &policy)
{
    Entry existing;
    if (const Result r = backend->stat(part, &existing); !r.ok())
        return r;
    if (existing.size != policy.resumeOffset) {
        return Result(Error::ProtocolError,
                      QStringLiteral("Cannot resume at %1: the partial file has %2 bytes")
                          .arg(policy.resumeOffset).arg(existing.size));
    }
    if (!skipSource(source, policy.resumeOffset))
        return Result(Error::Internal, QStringLiteral("Cannot position the local file for resuming"));
    return Result::success();
}

Result writeFresh(Backend *backend, CountingReader *reader, const QString &path, qint64 size,
                  const TransferPolicy &policy, const QByteArray &ifEtag, Progress *progress)
{
    UploadOptions options;
    const bool createNew = ownsTemporaryName(policy)
        || (!policy.useTempName && policy.commitMode == RenameMode::NoReplace);
    options.write.disposition = createNew ? WriteOptions::Disposition::CreateNew : WriteOptions::Disposition::Truncate;
    options.write.createMode = policy.createMode;
    options.write.expectedSize = size;
    options.write.modified = policy.modified;
    options.write.ifEtag = ifEtag;
    return backend->upload(reader, path, options, progress);
}

qint32 keptModeOf(const Backend *backend, const Entry &existing)
{
    const bool known = existing.mode >= 0 && backend->capabilities().has(Capability::PosixModes);
    return known ? existing.mode & PermissionBits : -1;
}

Result lookAtTarget(Backend *backend, const QString &target, RenameMode mode, qint32 *keptMode)
{
    Entry existing;
    const Result r = backend->stat(target, &existing);
    if (r.error() == Error::NotFound)
        return Result::success();
    if (!r.ok())
        return r;
    if (existing.isDir())
        return Result(Error::AlreadyExists, QStringLiteral("%1 is a folder").arg(target));
    if (mode == RenameMode::NoReplace)
        return Result(Error::AlreadyExists, QStringLiteral("%1 already exists").arg(target));
    *keptMode = keptModeOf(backend, existing);
    return Result::success();
}

Result lookAtVersion(Backend *backend, const QString &target, const FileVersion &expected, Entry *existing)
{
    const Result r = backend->lstat(target, existing);
    if (r.error() == Error::NotFound) {
        return Result(Error::TargetChanged, QStringLiteral("%1 is gone from the server").arg(target),
                      QStringLiteral("deleted"));
    }
    if (!r.ok())
        return r;
    if (existing->type == EntryType::Symlink)
        return Result(Error::Unsupported, QStringLiteral("%1 is a link").arg(target));
    if (existing->isDir() || !expected.matches(*existing)) {
        return Result(Error::TargetChanged, QStringLiteral("%1 changed on the server").arg(target),
                      QStringLiteral("changed"));
    }
    return Result::success();
}

QDateTime wholeSeconds(const QDateTime &time)
{
    const QDateTime known = time.isValid() ? time : QDateTime::currentDateTimeUtc();
    return QDateTime::fromMSecsSinceEpoch(known.toMSecsSinceEpoch() / 1000 * 1000, Qt::UTC);
}

Entry versionWritten(Backend *backend, const QString &target, const Entry &own)
{
    Entry now;
    const bool confirmed =
        backend->stat(target, &now).ok() && now.size == own.size && now.modified == own.modified;
    return confirmed ? now : own;
}

void keepMode(Backend *backend, const QString &part, const Entry &written, qint32 mode)
{
    if (mode < 0 || written.mode < 0 || (written.mode & PermissionBits) == mode)
        return;
    AttributeChanges changes;
    changes.mode = mode;
    if (const Result r = backend->setAttributes(part, changes); !r.ok())
        qCDebug(lcNetVfsCore) << "Cannot keep the permissions of a replaced file:" << r.toString();
}

Result commitUpload(Backend *backend, const QString &part, const QString &target, qint64 sent,
                    const TransferPolicy &policy, qint32 keptMode)
{
    Result r = Result::success();
    if (policy.verifySize) {
        Entry entry;
        r = backend->stat(part, &entry);
        if (r.ok())
            keepMode(backend, part, entry, keptMode);
        if (r.ok() && entry.size != sent) {
            r = Result(Error::ProtocolError,
                       QStringLiteral("Remote size %1 does not match %2 bytes sent")
                           .arg(entry.size).arg(sent));
        }
        if (r.ok() && !policy.onlyIf.isEmpty()) {
            Entry existing;
            r = lookAtVersion(backend, target, policy.onlyIf, &existing);
            entry.etag.clear();
            if (r.ok() && policy.written)
                *policy.written = entry;
        }
    }
    if (r.ok() && part != target)
        r = backend->rename(part, target, policy.commitMode);
    if (r.ok() && policy.written && !policy.onlyIf.isEmpty())
        *policy.written = versionWritten(backend, target, *policy.written);
    return r;
}

void cleanupPartial(Backend *backend, const QString &part, const TransferPolicy &policy, const Result &cause)
{
    if (policy.useTempName && !policy.resume)
        removeQuietly(backend, part, cause);
}

Result prepareTarget(Backend *backend, const QString &target, TransferPolicy *policy, QByteArray *ifEtag,
                     qint32 *keptMode)
{
    Result r;
    if (!policy->onlyIf.isEmpty()) {
        Entry existing;
        r = lookAtVersion(backend, target, policy->onlyIf, &existing);
        if (!r.ok())
            return r;
        if (backend->capabilities().has(Capability::ConditionalReplace))
            *ifEtag = existing.etag;
        if (ifEtag->isEmpty() && !backend->capabilities().has(Capability::AtomicReplace))
            return Result(Error::Unsupported, QStringLiteral("The server cannot replace a file in one step"));
        *keptMode = keptModeOf(backend, existing);
        policy->commitMode = RenameMode::Replace;
        policy->useTempName = ifEtag->isEmpty();
        policy->verifySize = policy->useTempName;
        if (!policy->useTempName)
            policy->modified = wholeSeconds(policy->modified);
    } else if (policy->checkTarget) {
        r = lookAtTarget(backend, target, policy->commitMode, keptMode);
    }
    if (r.ok() && *keptMode >= 0)
        policy->createMode = *keptMode;
    return r;
}

bool lostTarget(Backend *backend, const QString &target, const TransferPolicy &policy, const Result &cause)
{
    Entry there;
    return !policy.onlyIf.isEmpty() && cause.error() != Error::TargetChanged
        && backend->lstat(target, &there).error() == Error::NotFound;
}

void tellReplaced(const TransferPolicy &policy, const Result &r, qint64 sent, qint64 size)
{
    if (const bool allSent = r.ok() || sent == size;
        policy.written && allSent && r.error() != Error::TargetChanged) {
        policy.written->type = EntryType::File;
        policy.written->size = sent;
        policy.written->modified = policy.modified;
    }
}

}
Result upload(Backend *backend, QIODevice *source, qint64 size, const QString &finalPath,
              Progress *progress, const TransferPolicy &wanted)
{
    TransferPolicy policy = wanted;
    QString target;
    Result r = Paths::normalize(finalPath, &target);
    if (!r.ok())
        return r;
    r = checkPolicy(target, policy);
    if (!r.ok())
        return r;

    qint32 keptMode = -1;
    QByteArray ifEtag;
    r = prepareTarget(backend, target, &policy, &ifEtag, &keptMode);
    if (!r.ok())
        return r;

    const qint64 base = policy.resume ? policy.resumeOffset : 0;
    r = checkFreeSpace(backend, target, size < 0 ? -1 : size - base);
    if (!r.ok())
        return r;

    const qint64 limit = backend->capabilities().maxNameBytes;
    QString part = temporaryPath(target, policy, limit);
    if (policy.resume) {
        r = prepareResume(backend, source, part, policy);
        if (!r.ok())
            return r;
    }

    CountingReader reader(source);
    reader.open(QIODevice::ReadOnly);
    r = policy.resume ? writeResumed(backend, &reader, part, size, policy, progress)
                      : writeFresh(backend, &reader, part, size, policy, ifEtag, progress);
    if (r.error() == Error::AlreadyExists && ownsTemporaryName(policy) && !reader.opened() && reader.count() == 0) {
        part = automaticPart(target, limit, true);
        r = writeFresh(backend, &reader, part, size, policy, ifEtag, progress);
    }
    if (!ifEtag.isEmpty())
        tellReplaced(policy, r, reader.count(), size);
    if (!r.ok()) {
        if (reader.opened() && !(r.error() == Error::AlreadyExists && ownsTemporaryName(policy)))
            cleanupPartial(backend, part, policy, r);
        return r;
    }
    const qint64 sent = base + reader.count();
    if (size >= 0 && sent != size) {
        cleanupPartial(backend, part, policy, r);
        return Result(Error::Internal,
                      QStringLiteral("Local file changed during upload (%1 of %2 bytes read)")
                          .arg(sent).arg(size));
    }

    r = commitUpload(backend, part, target, sent, policy, keptMode);
    if (!r.ok() && !lostTarget(backend, target, policy, r))
        cleanupPartial(backend, part, policy, r);
    return r;
}

Result uploadFile(Backend *backend, const QString &localPath, const QString &finalPath,
                  Progress *progress, const TransferPolicy &policy)
{
    QFile file(localPath);
    if (!file.open(QIODevice::ReadOnly))
        return Result(Error::NotFound, QStringLiteral("Cannot open %1: %2").arg(localPath, file.errorString()));
    return upload(backend, &file, file.size(), finalPath, progress, policy);
}

Result downloadFile(Backend *backend, const QString &remotePath, const QString &localPath,
                    Progress *progress)
{
    QString source;
    Result r = Paths::normalize(remotePath, &source);
    if (!r.ok())
        return r;

    Entry entry;
    r = backend->stat(source, &entry);
    if (!r.ok())
        return r;
    if (entry.isDir())
        return Result(Error::IsADirectory, QStringLiteral("%1 is a directory").arg(source));

    const long limit = ::pathconf(QFile::encodeName(QFileInfo(localPath).absolutePath()).constData(), _PC_NAME_MAX);
    QString part = automaticPart(localPath, limit, false);
    int fd = createNew(part);
    if (fd < 0 && errno == EEXIST) {
        part = automaticPart(localPath, limit, true);
        fd = createNew(part);
    }
    if (fd < 0) {
        return Result(Error::PermissionDenied,
                      QStringLiteral("Cannot write %1: %2").arg(part, QString::fromLocal8Bit(std::strerror(errno))));
    }
    QFile file;
    if (!file.open(fd, QIODevice::WriteOnly, QFileDevice::AutoCloseHandle)) {
        ::close(fd);
        QFile::remove(part);
        return Result(Error::PermissionDenied, QStringLiteral("Cannot write %1: %2").arg(part, file.errorString()));
    }

    r = backend->download(source, &file, DownloadOptions(), progress);
    if (r.ok() && (!file.flush() || ::fsync(file.handle()) != 0))
        r = Result(Error::NoSpace, QStringLiteral("Cannot write %1: %2").arg(part, file.errorString()));
    if (r.ok() && entry.size >= 0 && file.size() != entry.size) {
        r = Result(Error::ProtocolError, QStringLiteral("Received %1 bytes, the server reported %2")
                                             .arg(file.size()).arg(entry.size));
    }
    file.close();

    if (r.ok() && ::rename(QFile::encodeName(part).constData(), QFile::encodeName(localPath).constData()) != 0) {
        r = Result(Error::PermissionDenied, QStringLiteral("Cannot rename %1 to %2: %3")
                                                .arg(part, localPath, QString::fromLocal8Bit(std::strerror(errno))));
    }
    if (!r.ok())
        QFile::remove(part);
    return r;
}

Result removeStaleParts(Backend *backend, const QString &dir, const QDateTime &now, qint64 maxAgeSecs,
                        const QString &pattern)
{
    QVector<Entry> entries;
    Result r = backend->list(dir, &entries);
    if (r.error() == Error::NotFound)
        return Result::success();
    if (!r.ok())
        return r;

    const QRegExp matcher(pattern, Qt::CaseSensitive, QRegExp::WildcardUnix);
    const QDateTime cutoff = now.addSecs(-maxAgeSecs);
    for (const Entry &entry : entries) {
        if (entry.type != EntryType::File || !matcher.exactMatch(entry.name))
            continue;
        if (!entry.modified.isValid() || entry.modified >= cutoff)
            continue;
        r = backend->removeFile(Paths::join(dir, entry.name));
        if (r.error() == Error::Canceled)
            return r;
        if (!r.ok())
            logRemovalFailure("stale partial file", r);
    }
    return Result::success();
}

}