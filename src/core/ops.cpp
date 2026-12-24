// SPDX-License-Identifier: LGPL-2.1-or-later
#include "ops.h"
#include "boundedpipe.h"
#include "paths.h"
#include "transfer.h"

#include <QtCore/QStringList>
#include <QtCore/QVector>

#include <algorithm>
#include <deque>
#include <memory>
#include <system_error>
#include <thread>

namespace NetVfs::Ops {

namespace {
constexpr int MaxTreeDepth = 4096;
constexpr int MaxLinkHops = 40;
constexpr qint32 PermissionBits = 0777;
constexpr qint32 OwnerBits = 0700;

bool isFatal(const Result &r)
{
    return r.error() == Error::Canceled || r.error() == Error::ConnectionLost;
}

void countRemoved(TreeCounts *counts, bool isDir)
{
    if (isDir)
        ++counts->dirs;
    else
        ++counts->files;
}

class CollectSink : public ListSink
{
public:
    explicit CollectSink(QVector<Entry> *out) : m_out(out) {}
    bool entries(const QVector<Entry> &batch) override
    {
        *m_out += batch;
        return true;
    }

private:
    QVector<Entry> *m_out;
};

QString resolveTarget(const QString &base, const QString &target)
{
    const bool absolute = target.startsWith(QLatin1Char('/'));
    QStringList parts = absolute ? QStringList() : Paths::components(base);
    const bool baseAbsolute = !absolute && Paths::isAbsolute(base);
    for (const QString &part : Paths::components(target)) {
        if (part == QLatin1String(".")) {
            continue;
        }
        if (part != QLatin1String("..")) {
            parts.append(part);
        } else if (!parts.isEmpty() && parts.last() != QLatin1String("..")) {
            parts.removeLast();
        } else if (!absolute && !baseAbsolute) {
            parts.append(part);
        }
    }
    const QString joined = parts.join(QLatin1Char('/'));
    return (absolute || baseAbsolute) ? QLatin1Char('/') + joined : joined;
}

struct Frame {
    QString path;
    QString identity;
    Entry entry;
    int depth = -1;
    QVector<Entry> remaining;
};

class Walker
{
public:
    Walker(Backend *backend, WalkVisitor *visitor, const WalkOptions &options)
        : m_backend(backend), m_visitor(visitor), m_options(options) {}

    Result run(const QString &root);

private:
    Result list(Frame *frame);
    Result pushFolder(const QString &path, const QString &identity, const Entry &entry, int depth);
    Result step(const Frame &parent, const Entry &entry);
    Result finish(const Frame &frame);
    bool followTarget(const QString &path, const Frame &parent, const Entry &entry, QString *identity);
    bool canonical(const QString &base, const QString &target, int *hops, QString *out);
    Result leaf(const QString &path, const Entry &entry, int depth);

    Backend *m_backend;
    WalkVisitor *m_visitor;
    WalkOptions m_options;
    std::deque<Frame> m_stack;
    QSet<QString> m_branch;
};

Result Walker::list(Frame *frame)
{
    ListOptions listOptions;
    listOptions.batchSize = m_options.batchSize;
    CollectSink sink(&frame->remaining);
    const Result r = m_backend->list(frame->path, &sink, listOptions);
    std::reverse(frame->remaining.begin(), frame->remaining.end());
    if (r.ok())
        return r;
    frame->remaining.clear();
    if (isFatal(r) || !m_visitor->listFailed(frame->path, r))
        return r;
    return Result::success();
}

Result Walker::pushFolder(const QString &path, const QString &identity, const Entry &entry, int depth)
{
    if (depth >= MaxTreeDepth)
        return Result(Error::ProtocolError, QStringLiteral("The folder tree is too deep"));
    Frame frame;
    frame.path = path;
    frame.identity = identity;
    frame.entry = entry;
    frame.depth = depth;
    const Result r = list(&frame);
    if (!r.ok())
        return r;
    m_branch.insert(identity);
    m_stack.push_back(std::move(frame));
    return r;
}

bool Walker::followTarget(const QString &path, const Frame &parent, const Entry &entry, QString *identity)
{
    EntryType target = entry.targetType;
    if (target == EntryType::Unknown) {
        Entry resolved;
        if (!m_backend->stat(path, &resolved).ok())
            return false;
        target = resolved.type;
    }
    QString link;
    if (target != EntryType::Directory || !m_backend->readLink(path, &link).ok())
        return false;
    int hops = MaxLinkHops;
    return canonical(parent.identity, link, &hops, identity);
}

bool Walker::canonical(const QString &base, const QString &target, int *hops, QString *out)
{
    QString current = target.startsWith(QLatin1Char('/')) ? QStringLiteral("/") : base;
    for (const QString &part : Paths::components(target)) {
        if (part == QLatin1String("."))
            continue;
        if (part == QLatin1String("..")) {
            current = resolveTarget(current, part);
            continue;
        }
        const QString candidate = Paths::join(current, part);
        Entry entry;
        if (!m_backend->lstat(candidate, &entry).ok())
            return false;
        if (entry.type != EntryType::Symlink) {
            current = candidate;
            continue;
        }
        QString link;
        if (--*hops < 0 || !m_backend->readLink(candidate, &link).ok() || !canonical(current, link, hops, &current))
            return false;
    }
    *out = current;
    return true;
}

Result Walker::leaf(const QString &path, const Entry &entry, int depth)
{
    bool descend = false;
    return m_visitor->visit(path, entry, depth, &descend) ? Result::success() : Result(Error::Canceled);
}

Result Walker::step(const Frame &parent, const Entry &entry)
{
    const QString path = Paths::join(parent.path, entry.name);
    const int depth = parent.depth + 1;
    QString identity = Paths::join(parent.identity, entry.name);
    bool folder = entry.type == EntryType::Directory;
    if (!folder && entry.type == EntryType::Symlink && m_options.symlinks == SymlinkPolicy::Follow)
        folder = followTarget(path, parent, entry, &identity);
    if (!folder || m_branch.contains(identity))
        return leaf(path, entry, depth);

    if (m_options.preOrder) {
        bool descend = true;
        if (!m_visitor->visit(path, entry, depth, &descend))
            return Result(Error::Canceled);
        if (!descend)
            return Result::success();
    }
    if (m_options.maxDepth >= 0 && depth >= m_options.maxDepth) {
        Frame closed;
        closed.path = path;
        closed.entry = entry;
        closed.depth = depth;
        return finish(closed);
    }
    return pushFolder(path, identity, entry, depth);
}

Result Walker::finish(const Frame &frame)
{
    if (!m_options.preOrder) {
        bool descend = false;
        if (!m_visitor->visit(frame.path, frame.entry, frame.depth, &descend))
            return Result(Error::Canceled);
    }
    if (m_options.postOrder && !m_visitor->leave(frame.path, frame.entry, frame.depth))
        return Result(Error::Canceled);
    return Result::success();
}

Result Walker::run(const QString &root)
{
    Frame rootFrame;
    rootFrame.path = root;
    rootFrame.identity = root;
    rootFrame.depth = -1;
    Result r = list(&rootFrame);
    if (!r.ok())
        return r;
    m_branch.insert(root);
    m_stack.push_back(std::move(rootFrame));
    while (!m_stack.empty()) {
        if (Frame &top = m_stack.back(); !top.remaining.isEmpty()) {
            const Entry entry = top.remaining.takeLast();
            r = step(top, entry);
        } else {
            m_branch.remove(top.identity);
            r = m_stack.size() == 1 ? Result::success() : finish(top);
            m_stack.pop_back();
        }
        if (!r.ok())
            return r;
    }
    return Result::success();
}

}
Result walk(Backend *backend, const QString &root, WalkVisitor *visitor, const WalkOptions &options)
{
    QString normalized;
    if (const Result r = Paths::normalize(root, &normalized); !r.ok())
        return r;
    Walker walker(backend, visitor, options);
    return walker.run(normalized);
}

namespace {

bool mayBeFolderOrLink(const Entry &listed, const Entry &real)
{
    return listed.type == EntryType::Directory && listed.targetType == EntryType::Directory
        && real.flags.testFlag(EntryFlag::TargetUnknown);
}

bool linkUnsettled(const Entry &entry)
{
    return entry.type == EntryType::Directory && entry.flags.testFlag(EntryFlag::TargetUnknown);
}

Result unsettledLink()
{
    return Result(Error::Unsupported,
                  QStringLiteral("Not deleted: the server does not show whether this folder is a link to another one"));
}

class RemoveVisitor : public WalkVisitor
{
public:
    RemoveVisitor(Backend *backend, TreeProgress *progress, bool continueOnError, TreeCounts *counts)
        : m_backend(backend), m_progress(progress), m_continue(continueOnError), m_counts(counts) {}

    bool visit(const QString &path, const Entry &entry, int depth, bool *descend) override
    {
        Q_UNUSED(depth)
        if (entry.type != EntryType::Directory)
            return removeEntry(path, false);
        Entry real;
        if (const Result r = m_backend->lstat(path, &real);
            !r.ok() || (real.type != EntryType::Directory && !mayBeFolderOrLink(entry, real))) {
            *descend = false;
            if (r.error() == Error::NotFound)
                return true;
            return r.ok() ? removeEntry(path, false) : fail(path, r);
        }
        if (linkUnsettled(real)) {
            *descend = false;
            return fail(path, unsettledLink());
        }
        m_marks.append(m_failures);
        return true;
    }

    bool leave(const QString &path, const Entry &entry, int depth) override
    {
        Q_UNUSED(entry) Q_UNUSED(depth)
        if (const qint64 mark = m_marks.takeLast(); mark != m_failures)
            return true;
        return removeEntry(path, true);
    }

    bool listFailed(const QString &path, const Result &result) override { return fail(path, result); }

    bool removeEntry(const QString &path, bool isDir)
    {
        const Result r = isDir ? m_backend->removeDir(path) : m_backend->removeFile(path);
        if (!r.ok() && r.error() != Error::NotFound)
            return fail(path, r);
        if (r.ok()) {
            countRemoved(m_counts, isDir);
            if (m_progress && !m_progress->removed(path, isDir, m_counts->files, m_counts->dirs)) {
                m_stopped = true;
                return false;
            }
        }
        return true;
    }

    bool fail(const QString &path, const Result &r)
    {
        if (isFatal(r) || !m_continue) {
            m_fatal = r;
            return false;
        }
        ++m_counts->failed;
        ++m_failures;
        if (m_first.ok())
            m_first = r;
        if (m_progress)
            m_progress->failed(path, r);
        return true;
    }

    qint64 failures() const { return m_failures; }
    bool stopped() const { return m_stopped; }
    const Result &fatal() const { return m_fatal; }
    const Result &first() const { return m_first; }

private:
    Backend *m_backend;
    TreeProgress *m_progress;
    bool m_continue;
    TreeCounts *m_counts;
    QVector<qint64> m_marks;
    qint64 m_failures = 0;
    bool m_stopped = false;
    Result m_fatal;
    Result m_first;
};

Result nativeRemove(Backend *backend, const QString &path, TreeProgress *progress, TreeCounts *counts)
{
    const Result r = backend->removeTreeNative(path);
    if (r.ok()) {
        ++counts->dirs;
        if (progress && !progress->removed(path, true, counts->files, counts->dirs))
            return Result(Error::Canceled);
    }
    return r;
}

Result removeRoot(Backend *backend, const QString &path, bool isDir, TreeProgress *progress, TreeCounts *counts)
{
    const Result r = isDir ? backend->removeDir(path) : backend->removeFile(path);
    if (!r.ok())
        return r;
    countRemoved(counts, isDir);
    if (progress && !progress->removed(path, isDir, counts->files, counts->dirs))
        return Result(Error::Canceled);
    return r;
}

Result removeContents(Backend *backend, const QString &path, TreeProgress *progress,
                      const RemoveTreeOptions &options, TreeCounts *counts)
{
    RemoveVisitor visitor(backend, progress, options.continueOnError, counts);
    WalkOptions walkOptions;
    walkOptions.preOrder = true;
    walkOptions.postOrder = true;
    walkOptions.symlinks = SymlinkPolicy::Never;
    const Result walked = walk(backend, path, &visitor, walkOptions);
    if (!visitor.fatal().ok())
        return visitor.fatal();
    if (visitor.stopped())
        return Result(Error::Canceled);
    if (!walked.ok()) {
        if (options.continueOnError && !isFatal(walked)) {
            ++counts->failed;
            if (progress)
                progress->failed(path, walked);
        }
        return walked;
    }
    if (visitor.failures() > 0)
        return visitor.first();
    const Result removed = removeRoot(backend, path, true, progress, counts);
    if (!removed.ok() && options.continueOnError && !isFatal(removed)) {
        ++counts->failed;
        if (progress)
            progress->failed(path, removed);
    }
    return removed;
}

}
Result removeTree(Backend *backend, const QString &path, TreeProgress *progress,
                  const RemoveTreeOptions &options, TreeCounts *counts)
{
    TreeCounts local;
    TreeCounts *tally = counts ? counts : &local;
    *tally = TreeCounts();
    QString normalized;
    Result r = Paths::normalize(path, &normalized);
    if (!r.ok())
        return r;
    if (normalized.isEmpty() || normalized == QLatin1String("/"))
        return Result(Error::InvalidName, QStringLiteral("Refusing to remove the root folder"));

    Entry entry;
    r = backend->lstat(normalized, &entry);
    if (!r.ok())
        return r;
    if (entry.type != EntryType::Directory)
        return removeRoot(backend, normalized, false, progress, tally);

    if (options.useNative && backend->capabilities().has(Capability::RecursiveDelete)) {
        r = nativeRemove(backend, normalized, progress, tally);
        if (r.error() != Error::Unsupported)
            return r;
    }
    if (linkUnsettled(entry))
        return unsettledLink();
    return removeContents(backend, normalized, progress, options, tally);
}

namespace {
class SourceProgress : public Progress
{
public:
    explicit SourceProgress(BoundedPipe *pipe) : m_pipe(pipe) {}
    void update(qint64, qint64) override {} // NOSONAR
    bool canceled() const override { return !m_pipe->result().ok(); }

private:
    BoundedPipe *m_pipe;
};

class DestinationProgress : public Progress
{
public:
    DestinationProgress(BoundedPipe *pipe, Progress *outer, qint64 base, qint64 total)
        : m_pipe(pipe), m_outer(outer), m_base(base), m_total(total) {}

    void update(qint64 done, qint64 total) override
    {
        Q_UNUSED(total)
        if (m_outer)
            m_outer->update(m_base + done, m_total);
    }

    bool canceled() const override
    {
        if (m_outer && m_outer->canceled())
            m_pipe->cancel();
        return !m_pipe->result().ok();
    }

private:
    BoundedPipe *m_pipe;
    Progress *m_outer;
    qint64 m_base;
    qint64 m_total;
};

struct FileJob {
    Backend *source = nullptr;
    QString sourcePath;
    Backend *destination = nullptr;
    QString destinationPath;
    qint64 size = -1;
    QDateTime modified;
    qint64 base = 0;
    qint64 total = -1;
    qint32 mode = -1;
};

Transfer::TransferPolicy policyFor(const FileJob &job, const CopyAcrossOptions &options)
{
    const Capabilities caps = job.destination->capabilities();
    Transfer::TransferPolicy policy;
    policy.useTempName = !caps.has(Capability::AtomicPut);
    policy.commitMode = options.mode;
    policy.createMode = job.mode;
    policy.checkTarget = options.checkTarget;
    if (options.preserveModified && job.modified.isValid()
        && (caps.has(Capability::SetModified) || caps.has(Capability::SetModifiedOnUpload))) {
        policy.modified = job.modified;
    }
    return policy;
}

class DownloadWorker
{
public:
    DownloadWorker(const FileJob &job, BoundedPipe *pipe) : m_job(job), m_pipe(pipe), m_progress(pipe) {}

    bool start()
    {
        try {
            m_thread = std::thread([this] { run(); });
        } catch (const std::system_error &) {
            return false;
        }
        return true;
    }
    void join()
    {
        if (m_thread.joinable())
            m_thread.join();
    }
    const Result &result() const { return m_result; }

private:
    void run()
    {
        m_result = m_job.source->download(m_job.sourcePath, m_pipe->writer(), DownloadOptions(), &m_progress);
        if (m_result.ok())
            m_pipe->writer()->close();
        else
            m_pipe->fail(m_result);
    }

    FileJob m_job;
    BoundedPipe *m_pipe;
    SourceProgress m_progress;
    Result m_result;
    std::thread m_thread;
};

Result copyFile(const FileJob &job, const CopyAcrossOptions &options, Progress *progress)
{
    BoundedPipe pipe(options.pipeCapacity);
    DownloadWorker worker(job, &pipe);
    if (!worker.start())
        return Result(Error::Internal, QStringLiteral("Cannot start the download thread"));

    DestinationProgress destinationProgress(&pipe, progress, job.base, job.total);
    if (const Result uploaded = Transfer::upload(job.destination, pipe.reader(), job.size, job.destinationPath,
                                                 &destinationProgress, policyFor(job, options));
        !uploaded.ok()) {
        pipe.fail(uploaded);
        worker.join();
        return pipe.result();
    }
    const bool sourceHadFailed = !pipe.result().ok();
    pipe.reader()->close();
    worker.join();
    if (worker.result().ok())
        return Result::success();
    if (sourceHadFailed)
        return worker.result();
    return Result(Error::Internal, QStringLiteral("The source delivered more data than the destination consumed"));
}

bool endsTheCopy(const Result &r)
{
    switch (r.error()) {
    case Error::Canceled:
    case Error::ConnectionLost:
    case Error::NetworkUnreachable:
    case Error::Timeout:
    case Error::AuthFailed:
    case Error::ServerIdentityUnknown:
    case Error::ServerIdentityChanged:
    case Error::NoSpace:
    case Error::TooManyConnections:
    case Error::RateLimited:
        return true;
    default:
        return false;
    }
}

bool copiesModes(const Backend *source, const Backend *destination, const CopyAcrossOptions &options)
{
    return options.preserveMode && source->capabilities().has(Capability::PosixModes)
        && destination->capabilities().has(Capability::PosixModes);
}

qint32 fileMode(const Entry &entry, bool copyModes)
{
    return copyModes && entry.mode >= 0 ? entry.mode & PermissionBits : -1;
}

Result restrictFolder(Backend *backend, const QString &path, qint32 mode)
{
    Entry made;
    if (const Result r = backend->stat(path, &made); !r.ok() || made.mode < 0)
        return r;
    AttributeChanges changes;
    changes.mode = made.mode & (mode | OwnerBits | ~PermissionBits);
    return changes.mode == made.mode ? Result::success() : backend->setAttributes(path, changes);
}

Result makeFolder(Backend *backend, const QString &path, bool exclusive, qint32 mode, Result *restricted)
{
    if (mode < 0)
        return backend->makeDir(path, exclusive);
    const Result r = backend->makeDir(path, true);
    if (r.ok())
        *restricted = restrictFolder(backend, path, mode);
    return !exclusive && r.error() == Error::AlreadyExists ? backend->makeDir(path, false) : r;
}

class CopyTreeVisitor : public WalkVisitor
{
public:
    CopyTreeVisitor(Backend *source, const QString &sourceRoot, Backend *destination, const QString &destinationRoot,
                    const CopyAcrossOptions &options, Progress *progress)
        : m_source(source), m_destination(destination), m_options(options), m_progress(progress),
          m_modes(copiesModes(source, destination, options)),
          m_sourcePrefix(sourceRoot.isEmpty() || sourceRoot.endsWith(QLatin1Char('/'))
                             ? sourceRoot : sourceRoot + QLatin1Char('/')),
          m_destinationRoot(destinationRoot)
    {
    }

    bool visit(const QString &path, const Entry &entry, int depth, bool *descend) override
    {
        Q_UNUSED(depth)
        if (m_progress && m_progress->canceled()) {
            m_result = Result(Error::Canceled);
            return false;
        }
        const QString target = Paths::join(m_destinationRoot, path.mid(m_sourcePrefix.size()));
        if (entry.type == EntryType::Directory)
            m_result = copyFolder(path, target, false, entry.mode);
        else if (entry.type == EntryType::File || entry.type == EntryType::Symlink)
            m_result = copyLeaf(path, target, entry.type == EntryType::Symlink);
        else
            ++m_skipped;
        if (m_result.ok())
            return true;
        *descend = false;
        if (!passOver(path, m_result))
            return false;
        m_result = Result::success();
        return true;
    }

    bool listFailed(const QString &path, const Result &result) override { return passOver(path, result); }

    Result copyFolder(const QString &path, const QString &target, bool exclusive, qint32 mode)
    {
        Result restricted;
        const Result made = makeFolder(m_destination, target, exclusive, m_modes ? mode : -1, &restricted);
        if (!made.ok() || restricted.ok())
            return made;
        if (endsTheCopy(restricted))
            return restricted;
        const Result open(restricted.error(),
                          QStringLiteral("The copy may be open to more users than the original: %1")
                              .arg(restricted.message()));
        return passOver(path, open) ? made : open;
    }

    const Result &result() const { return m_result; }
    const Result &firstFailure() const { return m_firstFailure; }
    int failed() const { return m_failed; }
    int skipped() const { return m_skipped; }

private:
    bool passOver(const QString &path, const Result &result)
    {
        if (!m_options.entryFailed)
            return false;
        if (result.error() != Error::Canceled)
            m_options.entryFailed(path, result);
        if (endsTheCopy(result))
            return false;
        if (m_failed++ == 0)
            m_firstFailure = result;
        return true;
    }

    Result copyOne(const QString &path, const QString &target, const Entry &entry)
    {
        FileJob job;
        job.source = m_source;
        job.sourcePath = path;
        job.destination = m_destination;
        job.destinationPath = target;
        job.size = entry.size;
        job.modified = entry.modified;
        job.base = m_done;
        job.mode = fileMode(entry, m_modes);
        const Result r = copyFile(job, m_options, m_progress);
        if (r.ok() && entry.size > 0)
            m_done += entry.size;
        return r;
    }

    Result copyLeaf(const QString &path, const QString &target, bool link)
    {
        Entry current;
        const Result looked = m_source->stat(path, &current);
        if (!looked.ok() && (!link || endsTheCopy(looked)))
            return looked;
        if (!looked.ok() || current.type != EntryType::File) {
            ++m_skipped;
            return Result::success();
        }
        return copyOne(path, target, current);
    }

    Backend *m_source;
    Backend *m_destination;
    CopyAcrossOptions m_options;
    Progress *m_progress;
    bool m_modes;
    QString m_sourcePrefix;
    QString m_destinationRoot;
    qint64 m_done = 0;
    int m_skipped = 0;
    int m_failed = 0;
    Result m_firstFailure;
    Result m_result;
};

Result skippedResult(int skipped)
{
    return Result(Error::Unsupported,
                  skipped == 1
                      ? QStringLiteral("1 item was skipped: a special file or a link that does not lead to a file")
                      : QStringLiteral("%1 items were skipped: special files or links that do not lead to a file")
                            .arg(skipped));
}

QString resolvedPath(Backend *backend, const QString &path, int *hops)
{
    QString current = path.startsWith(QLatin1Char('/')) ? QStringLiteral("/") : QString();
    for (const QString &part : Paths::components(path)) {
        if (part == QLatin1String(".")) {
            continue;
        }
        if (part == QLatin1String("..")) {
            current = resolveTarget(current, part);
            continue;
        }
        const QString candidate = Paths::join(current, part);
        Entry entry;
        QString link;
        if (*hops > 0 && backend->lstat(candidate, &entry).ok() && entry.type == EntryType::Symlink
            && backend->readLink(candidate, &link).ok()) {
            --*hops;
            current = resolvedPath(backend, link.startsWith(QLatin1Char('/')) ? link : Paths::join(current, link), hops);
        } else {
            current = candidate;
        }
    }
    return current;
}

QString resolvedPath(Backend *backend, const QString &path)
{
    int hops = MaxLinkHops;
    return resolvedPath(backend, path, &hops);
}

bool holds(const QString &folder, const QString &path)
{
    if (path == folder)
        return true;
    if (folder.isEmpty())
        return !Paths::isAbsolute(path);
    const QString prefix = folder.endsWith(QLatin1Char('/')) ? folder : folder + QLatin1Char('/');
    return path.startsWith(prefix);
}

Result failedResult(const CopyTreeVisitor &visitor)
{
    QString message = visitor.failed() == 1 ? QStringLiteral("1 item could not be fully copied")
                                            : QStringLiteral("%1 items could not be fully copied").arg(visitor.failed());
    if (visitor.skipped() > 0)
        message += QStringLiteral("; ") + skippedResult(visitor.skipped()).message();
    return Result(visitor.firstFailure().error(), message);
}

Result copyTree(Backend *source, const QString &sourcePath, qint32 mode, Backend *destination,
                const QString &destinationPath, const CopyAcrossOptions &wanted, Progress *progress)
{
    CopyAcrossOptions options = wanted;
    options.checkTarget = wanted.checkTarget && wanted.mode == RenameMode::Replace;
    if (options.samePlace
        && holds(resolvedPath(source, sourcePath), resolvedPath(destination, destinationPath)))
        return Result(Error::InvalidName, QStringLiteral("A folder cannot be copied into itself"));
    CopyTreeVisitor visitor(source, sourcePath, destination, destinationPath, options, progress);
    Result r = visitor.copyFolder(sourcePath, destinationPath, options.mode == RenameMode::NoReplace, mode);
    if (!r.ok())
        return r;
    r = walk(source, sourcePath, &visitor);
    if (!visitor.result().ok())
        return visitor.result();
    if (r.ok() && visitor.failed() > 0)
        return failedResult(visitor);
    if (r.ok() && visitor.skipped() > 0)
        return skippedResult(visitor.skipped());
    return r;
}

}
Result copyAcross(Backend *source, const QString &sourcePath, Backend *destination, const QString &destinationPath,
                  const CopyAcrossOptions &options, Progress *progress)
{
    if (source == destination)
        return Result(Error::Internal, QStringLiteral("Source and destination must be different backends"));
    QString from;
    QString to;
    Result r = Paths::normalize(sourcePath, &from);
    if (r.ok())
        r = Paths::normalize(destinationPath, &to);
    if (!r.ok())
        return r;
    if (Paths::fileName(to).isEmpty())
        return Result(Error::InvalidName, QStringLiteral("The destination has no name"));

    Entry entry;
    r = source->stat(from, &entry);
    if (!r.ok())
        return r;
    if (entry.type == EntryType::Directory) {
        if (!options.recursive)
            return Result(Error::IsADirectory, QStringLiteral("The source is a folder and recursive is not set"));
        return copyTree(source, from, entry.mode, destination, to, options, progress);
    }

    FileJob job;
    job.source = source;
    job.sourcePath = from;
    job.destination = destination;
    job.destinationPath = to;
    job.size = entry.size;
    job.modified = entry.modified;
    job.total = entry.size;
    job.mode = fileMode(entry, copiesModes(source, destination, options));
    return copyFile(job, options, progress);
}

}