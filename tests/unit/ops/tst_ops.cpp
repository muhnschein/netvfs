// SPDX-License-Identifier: LGPL-2.1-or-later
#include "transfer.h"
#include "memorybackend.h"
#include "ops.h"
#include "paths.h"

#include <QtTest/QtTest>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <future>
#include <mutex>
#include <thread>

using namespace NetVfs;
using namespace NetVfs::Ops;

namespace {

class RecordingProgress : public TreeProgress
{
public:
    bool removed(const QString &path, bool isDir, qint64 files, qint64 dirs) override
    {
        removedPaths << path;
        lastFiles = files;
        lastDirs = dirs;
        Q_UNUSED(isDir)
        return stopAfter < 0 || removedPaths.size() < stopAfter;
    }
    void failed(const QString &path, const Result &result) override
    {
        failedPaths << path;
        failedErrors << result.error();
    }

    int stopAfter = -1;
    QStringList removedPaths;
    QStringList failedPaths;
    QVector<Error> failedErrors;
    qint64 lastFiles = 0;
    qint64 lastDirs = 0;
};

class StalledBackend : public MemoryBackend
{
public:
    Result upload(QIODevice *source, const QString &path, const UploadOptions &options, Progress *progress) override
    {
        addFile(path, {});
        Transfer::uploadOpened(source);
        return MemoryBackend::upload(source, path, options, progress);
    }

    StalledBackend()
    {
        intercept = [this](const QString &op, const QString &) {
            if (op != QLatin1String("upload") && op != QLatin1String("removeFile"))
                return Result::success();
            std::unique_lock<std::mutex> lock(m_mutex);
            m_entered << op;
            m_changed.notify_all();
            m_changed.wait(lock, [this] { return m_tripped; });
            return Result(Error::Canceled);
        };
    }
    void cancel() override
    {
        MemoryBackend::cancel();
        std::lock_guard<std::mutex> lock(m_mutex);
        m_tripped = true;
        m_changed.notify_all();
    }
    void resetCancel() override
    {
        MemoryBackend::resetCancel();
        std::lock_guard<std::mutex> lock(m_mutex);
        m_tripped = false;
    }
    bool waitEntered(const QString &op)
    {
        std::unique_lock<std::mutex> lock(m_mutex);
        return m_changed.wait_for(lock, std::chrono::seconds(10), [this, &op] { return m_entered.contains(op); });
    }

private:
    std::mutex m_mutex;
    std::condition_variable m_changed;
    QStringList m_entered;
    bool m_tripped = false;
};

class Recorder : public WalkVisitor
{
public:
    bool visit(const QString &path, const Entry &entry, int depth, bool *descend) override
    {
        events << QStringLiteral("V %1 %2").arg(path).arg(depth);
        types.insert(path, entry.type);
        if (path == noDescendAt)
            *descend = false;
        return path != stopAt;
    }
    bool leave(const QString &path, const Entry &, int depth) override
    {
        events << QStringLiteral("L %1 %2").arg(path).arg(depth);
        return true;
    }
    bool listFailed(const QString &path, const Result &result) override
    {
        listFailures << path;
        Q_UNUSED(result)
        return continueOnListFailure;
    }

    QStringList events;
    QStringList listFailures;
    QMap<QString, EntryType> types;
    QString noDescendAt;
    QString stopAt;
    bool continueOnListFailure = false;
};

class CopyProgress : public Progress
{
public:
    void update(qint64 done, qint64 total) override
    {
        ++updates;
        lastDone = done;
        lastTotal = total;
        if (cancelAfterUpdates >= 0 && updates > cancelAfterUpdates)
            cancelRequested = true;
    }
    bool canceled() const override { return cancelRequested; }

    int updates = 0;
    qint64 lastDone = 0;
    qint64 lastTotal = 0;
    int cancelAfterUpdates = -1;
    bool cancelRequested = false;
};

QStringList withPrefix(const QStringList &list, const QString &prefix)
{
    return list.filter(QRegExp(QStringLiteral("^%1").arg(QRegExp::escape(prefix))));
}

QString sharedTimestamp()
{
    return QStringLiteral("2020-01-02T03:04:05Z");
}

}

class TstOps : public QObject
{
    Q_OBJECT

    static void makeTree(MemoryBackend *be)
    {
        be->addDir(QStringLiteral("a"));
        be->addDir(QStringLiteral("a/b"));
        be->addFile(QStringLiteral("a/b/f1"), "one");
        be->addFile(QStringLiteral("a/b/f2"), "two");
        be->addDir(QStringLiteral("a/c"));
        be->addFile(QStringLiteral("a/f3"), "three");
        be->addDir(QStringLiteral("other"));
        be->addFile(QStringLiteral("other/keep.txt"), "keep");
        be->addSymlink(QStringLiteral("a/link"), QStringLiteral("../other"));
    }

    static QStringList removals(const MemoryBackend &be)
    {
        QStringList out;
        for (const QString &line : be.log) {
            if (line.startsWith(QLatin1String("removeFile ")) || line.startsWith(QLatin1String("removeDir ")))
                out << line;
        }
        return out;
    }

private slots:

    void removeTreeOrderAndCounts()
    {
        MemoryBackend be;
        makeTree(&be);
        RecordingProgress progress;
        TreeCounts counts;
        QVERIFY(removeTree(&be, QStringLiteral("a"), &progress, RemoveTreeOptions(), &counts).ok());
        QCOMPARE(counts.files, qint64(4));
        QCOMPARE(counts.dirs, qint64(3));
        QCOMPARE(counts.failed, qint64(0));
        QCOMPARE(progress.removedPaths.size(), 7);
        QCOMPARE(progress.lastFiles, qint64(4));
        QCOMPARE(progress.lastDirs, qint64(3));
        QVERIFY(!be.exists(QStringLiteral("a")));
        QCOMPARE(be.paths(), QStringList({ QStringLiteral("other"), QStringLiteral("other/keep.txt") }));

        const QStringList ops = removals(be);
        QCOMPARE(ops.size(), 7);
        for (int i = 0; i < ops.size(); ++i) {
            if (!ops.at(i).startsWith(QLatin1String("removeDir ")))
                continue;
            const QString dir = ops.at(i).mid(10) + QLatin1Char('/');
            for (int later = i + 1; later < ops.size(); ++later)
                QVERIFY2(!ops.at(later).contains(dir), qPrintable(ops.at(later)));
        }
        QCOMPARE(ops.last(), QStringLiteral("removeDir a"));
    }

    void removeTreeCountsParameterIsOptional()
    {
        MemoryBackend be;
        makeTree(&be);
        QVERIFY(removeTree(&be, QStringLiteral("a")).ok());
        QVERIFY(!be.exists(QStringLiteral("a/b/f1")));
    }

    void removeTreeNeverFollowsSymlinks()
    {
        MemoryBackend be;
        makeTree(&be);
        QVERIFY(removeTree(&be, QStringLiteral("a")).ok());
        QVERIFY(be.exists(QStringLiteral("other/keep.txt")));
        QVERIFY(be.log.contains(QStringLiteral("removeFile a/link")));
        QVERIFY(withPrefix(be.log, QStringLiteral("list other")).isEmpty());
        QVERIFY(withPrefix(be.log, QStringLiteral("list a/link")).isEmpty());
    }

    void removeTreeDoesNotTrustListedFolderType()
    {
        MemoryBackend be;
        makeTree(&be);
        be.listSymlinksAsTargets = true;
        QVERIFY(removeTree(&be, QStringLiteral("a")).ok());
        QVERIFY(be.exists(QStringLiteral("other/keep.txt")));
        QVERIFY(be.log.contains(QStringLiteral("removeFile a/link")));
        QVERIFY(withPrefix(be.log, QStringLiteral("list a/link")).isEmpty());
    }

    void removeTreeOfFoldersThatMayBeLinksToEachOther()
    {
        MemoryBackend be;
        makeTree(&be);
        be.addSymlink(QStringLiteral("a/1"), QStringLiteral("b"));
        be.listSymlinksAsEither = true;
        be.intercept = [](const QString &op, const QString &) {
            return op == QLatin1String("removeFile") ? Result(Error::DirectoryNotEmpty) : Result::success();
        };
        QCOMPARE(removeTree(&be, QStringLiteral("a/1")).error(), Error::DirectoryNotEmpty);
        QVERIFY(withPrefix(be.log, QStringLiteral("list")).isEmpty());
        be.intercept = nullptr;
        be.log.clear();
        QCOMPARE(removeTree(&be, QStringLiteral("a")).error(), Error::NotADirectory);
        QCOMPARE(removals(be), QStringList({ QStringLiteral("removeFile a/1/f1"), QStringLiteral("removeFile a/1/f2"),
                                             QStringLiteral("removeDir a/1") }));
    }

    void removeTreeStopsAtAFolderThatTurnsOutToBeALink()
    {
        MemoryBackend be;
        makeTree(&be);
        be.listSymlinksAsEither = true;
        be.certainLinks.insert(QStringLiteral("a/link"));
        QVERIFY(removeTree(&be, QStringLiteral("a")).ok());
        QVERIFY(be.exists(QStringLiteral("other/keep.txt")));
        QVERIFY(be.log.contains(QStringLiteral("removeFile a/link")));
        QVERIFY(withPrefix(be.log, QStringLiteral("list a/link")).isEmpty());
    }

    void removeTreeKeepsOutOfAFolderThatMayBeALink()
    {
        MemoryBackend be;
        makeTree(&be);
        be.mayBeLinks = QStringList({ QStringLiteral("a/b") });
        QCOMPARE(removeTree(&be, QStringLiteral("a/b")).error(), Error::Unsupported);
        QVERIFY(withPrefix(be.log, QStringLiteral("list")).isEmpty());
        RemoveTreeOptions options;
        options.continueOnError = true;
        RecordingProgress progress;
        const Result r = removeTree(&be, QStringLiteral("a"), &progress, options);
        QCOMPARE(r.error(), Error::Unsupported);
        QVERIFY2(r.message().contains(QStringLiteral("link")), qPrintable(r.message()));
        QCOMPARE(progress.failedPaths, QStringList({ QStringLiteral("a/b") }));
        QVERIFY(withPrefix(be.log, QStringLiteral("list a/b")).isEmpty());
        QCOMPARE(be.paths(), QStringList({ QStringLiteral("a"), QStringLiteral("a/b"), QStringLiteral("a/b/f1"),
                                           QStringLiteral("a/b/f2"), QStringLiteral("other"),
                                           QStringLiteral("other/keep.txt") }));
    }

    void removeTreeOnSymlinkRoot()
    {
        MemoryBackend be;
        makeTree(&be);
        TreeCounts counts;
        QVERIFY(removeTree(&be, QStringLiteral("a/link"), nullptr, RemoveTreeOptions(), &counts).ok());
        QCOMPARE(counts.files, qint64(1));
        QCOMPARE(counts.dirs, qint64(0));
        QVERIFY(!be.exists(QStringLiteral("a/link")));
        QVERIFY(be.exists(QStringLiteral("other/keep.txt")));
        QCOMPARE(withPrefix(be.log, QStringLiteral("list")).size(), 0);
    }

    void removeTreeOnFileAndMissing()
    {
        MemoryBackend be;
        makeTree(&be);
        TreeCounts counts;
        QVERIFY(removeTree(&be, QStringLiteral("a/f3"), nullptr, RemoveTreeOptions(), &counts).ok());
        QCOMPARE(counts.files, qint64(1));
        QVERIFY(!be.exists(QStringLiteral("a/f3")));
        QCOMPARE(removeTree(&be, QStringLiteral("a/missing")).error(), Error::NotFound);
    }

    void removeTreeRefusesTheRoot()
    {
        MemoryBackend be;
        makeTree(&be);
        QCOMPARE(removeTree(&be, QString()).error(), Error::InvalidName);
        QCOMPARE(removeTree(&be, QStringLiteral("/")).error(), Error::InvalidName);
        QCOMPARE(removeTree(&be, QStringLiteral("a/../b")).error(), Error::InvalidName);
        QVERIFY(be.log.isEmpty());
    }

    void removeTreeStopsAtFirstError()
    {
        MemoryBackend be;
        makeTree(&be);
        be.intercept = [](const QString &op, const QString &path) {
            return op == QLatin1String("removeFile") && path == QLatin1String("a/b/f1")
                ? Result(Error::PermissionDenied, QStringLiteral("no")) : Result::success();
        };
        RecordingProgress progress;
        TreeCounts counts;
        const Result r = removeTree(&be, QStringLiteral("a"), &progress, RemoveTreeOptions(), &counts);
        QCOMPARE(r.error(), Error::PermissionDenied);
        QVERIFY(be.exists(QStringLiteral("a/b/f1")));
        QVERIFY(be.exists(QStringLiteral("a/b/f2")));
        QVERIFY(be.exists(QStringLiteral("a/c")));
        QCOMPARE(counts.files, qint64(0));
        QVERIFY(progress.failedPaths.isEmpty());
    }

    void removeTreeContinueOnError()
    {
        MemoryBackend be;
        makeTree(&be);
        be.intercept = [](const QString &op, const QString &path) {
            return op == QLatin1String("removeFile") && path == QLatin1String("a/b/f1")
                ? Result(Error::PermissionDenied, QStringLiteral("no")) : Result::success();
        };
        RemoveTreeOptions options;
        options.continueOnError = true;
        RecordingProgress progress;
        TreeCounts counts;
        const Result r = removeTree(&be, QStringLiteral("a"), &progress, options, &counts);
        QCOMPARE(r.error(), Error::PermissionDenied);
        QCOMPARE(counts.failed, qint64(1));
        QCOMPARE(counts.files, qint64(3));
        QCOMPARE(counts.dirs, qint64(1));
        QCOMPARE(progress.failedPaths, QStringList({ QStringLiteral("a/b/f1") }));
        QCOMPARE(progress.failedErrors, QVector<Error>({ Error::PermissionDenied }));
        QCOMPARE(be.paths(), QStringList({ QStringLiteral("a"), QStringLiteral("a/b"), QStringLiteral("a/b/f1"),
                                           QStringLiteral("other"), QStringLiteral("other/keep.txt") }));
        QVERIFY(!be.log.contains(QStringLiteral("removeDir a/b")));
        QVERIFY(!be.log.contains(QStringLiteral("removeDir a")));
    }

    void removeTreeContinueOnListFailure()
    {
        MemoryBackend be;
        makeTree(&be);
        be.intercept = [](const QString &op, const QString &path) {
            return op == QLatin1String("list") && path == QLatin1String("a/b")
                ? Result(Error::PermissionDenied) : Result::success();
        };
        RemoveTreeOptions options;
        options.continueOnError = true;
        RecordingProgress progress;
        TreeCounts counts;
        QCOMPARE(removeTree(&be, QStringLiteral("a"), &progress, options, &counts).error(), Error::PermissionDenied);
        QCOMPARE(counts.failed, qint64(1));
        QCOMPARE(progress.failedPaths, QStringList({ QStringLiteral("a/b") }));
        QVERIFY(be.exists(QStringLiteral("a/b/f1")));
        QVERIFY(be.exists(QStringLiteral("a/b")));
        QVERIFY(be.exists(QStringLiteral("a")));
        QVERIFY(!be.exists(QStringLiteral("a/f3")));
        QVERIFY(!be.exists(QStringLiteral("a/c")));

        MemoryBackend strict;
        makeTree(&strict);
        strict.intercept = be.intercept;
        QCOMPARE(removeTree(&strict, QStringLiteral("a")).error(), Error::PermissionDenied);
        QVERIFY(strict.exists(QStringLiteral("a/f3")) || strict.exists(QStringLiteral("a/c")));
    }

    void removeTreeConnectionLostIsFatal()
    {
        MemoryBackend be;
        makeTree(&be);
        be.intercept = [](const QString &op, const QString &path) {
            return op == QLatin1String("removeFile") && path == QLatin1String("a/b/f1")
                ? Result(Error::ConnectionLost) : Result::success();
        };
        RemoveTreeOptions options;
        options.continueOnError = true;
        QCOMPARE(removeTree(&be, QStringLiteral("a"), nullptr, options).error(), Error::ConnectionLost);
        QVERIFY(be.exists(QStringLiteral("a/b/f2")));
        QVERIFY(be.exists(QStringLiteral("a/f3")));
    }

    void removeTreeCancelBetweenEntries()
    {
        for (const bool continueOnError : { false, true }) {
            MemoryBackend be;
            makeTree(&be);
            RecordingProgress progress;
            progress.stopAfter = 2;
            RemoveTreeOptions options;
            options.continueOnError = continueOnError;
            TreeCounts counts;
            QCOMPARE(removeTree(&be, QStringLiteral("a"), &progress, options, &counts).error(), Error::Canceled);
            QCOMPARE(removals(be).size(), 2);
            QCOMPARE(counts.files + counts.dirs, qint64(2));
            QVERIFY(be.exists(QStringLiteral("a/f3")));
        }
    }

    void removeTreeBackendCancel()
    {
        MemoryBackend be;
        makeTree(&be);
        int removedFiles = 0;
        be.intercept = [&](const QString &op, const QString &) {
            if (op == QLatin1String("removeFile") && ++removedFiles == 2)
                be.cancel();
            return Result::success();
        };
        QCOMPARE(removeTree(&be, QStringLiteral("a")).error(), Error::Canceled);
        QVERIFY(be.exists(QStringLiteral("a/f3")));
    }

    void removeTreeUsesNativeDelete()
    {
        MemoryBackend be;
        makeTree(&be);
        be.caps.flags.insert(Capability::RecursiveDelete);
        RemoveTreeOptions options;
        options.useNative = true;
        RecordingProgress progress;
        TreeCounts counts;
        QVERIFY(removeTree(&be, QStringLiteral("a"), &progress, options, &counts).ok());
        QVERIFY(be.log.contains(QStringLiteral("removeTreeNative a")));
        QVERIFY(removals(be).isEmpty());
        QVERIFY(withPrefix(be.log, QStringLiteral("list")).isEmpty());
        QVERIFY(!be.exists(QStringLiteral("a")));
        QVERIFY(be.exists(QStringLiteral("other/keep.txt")));
        QCOMPARE(counts.dirs, qint64(1));
        QCOMPARE(progress.removedPaths, QStringList({ QStringLiteral("a") }));
    }

    void removeTreeNativeNeedsTheCapabilityAndTheOption()
    {
        {
            MemoryBackend be;
            makeTree(&be);
            RemoveTreeOptions options;
            options.useNative = true;
            QVERIFY(removeTree(&be, QStringLiteral("a"), nullptr, options).ok());
            QVERIFY(!be.log.contains(QStringLiteral("removeTreeNative a")));
            QVERIFY(!removals(be).isEmpty());
        }
        {
            MemoryBackend be;
            makeTree(&be);
            be.caps.flags.insert(Capability::RecursiveDelete);
            QVERIFY(removeTree(&be, QStringLiteral("a")).ok());
            QVERIFY(!be.log.contains(QStringLiteral("removeTreeNative a")));
            QVERIFY(!removals(be).isEmpty());
        }
    }

    void removeTreeNativeUnsupportedFallsBack()
    {
        MemoryBackend be;
        makeTree(&be);
        be.caps.flags.insert(Capability::RecursiveDelete);
        be.intercept = [](const QString &op, const QString &) {
            return op == QLatin1String("removeTreeNative") ? Result(Error::Unsupported) : Result::success();
        };
        RemoveTreeOptions options;
        options.useNative = true;
        TreeCounts counts;
        QVERIFY(removeTree(&be, QStringLiteral("a"), nullptr, options, &counts).ok());
        QVERIFY(!be.exists(QStringLiteral("a")));
        QCOMPARE(counts.files, qint64(4));
    }

    void removeTreeNativeFailureIsReported()
    {
        MemoryBackend be;
        makeTree(&be);
        be.caps.flags.insert(Capability::RecursiveDelete);
        be.intercept = [](const QString &op, const QString &) {
            return op == QLatin1String("removeTreeNative") ? Result(Error::PermissionDenied) : Result::success();
        };
        RemoveTreeOptions options;
        options.useNative = true;
        QCOMPARE(removeTree(&be, QStringLiteral("a"), nullptr, options).error(), Error::PermissionDenied);
        QVERIFY(withPrefix(be.log, QStringLiteral("list")).isEmpty());
        QVERIFY(removals(be).isEmpty());
        QVERIFY(be.exists(QStringLiteral("a/f3")));
    }


    static void makeWalkTree(MemoryBackend *be)
    {
        be->addDir(QStringLiteral("t"));
        be->addFile(QStringLiteral("t/f"), "f");
        be->addDir(QStringLiteral("t/x"));
        be->addFile(QStringLiteral("t/x/y.txt"), "y");
        be->addDir(QStringLiteral("t/x/z"));
    }

    void walkPreOrder()
    {
        MemoryBackend be;
        makeWalkTree(&be);
        Recorder visitor;
        QVERIFY(walk(&be, QStringLiteral("t"), &visitor).ok());
        QCOMPARE(visitor.events, QStringList({ QStringLiteral("V t/f 0"), QStringLiteral("V t/x 0"),
                                               QStringLiteral("V t/x/y.txt 1"), QStringLiteral("V t/x/z 1") }));
        QCOMPARE(visitor.types.value(QStringLiteral("t/x")), EntryType::Directory);
        QCOMPARE(visitor.types.value(QStringLiteral("t/f")), EntryType::File);
    }

    void walkPreAndPostOrder()
    {
        MemoryBackend be;
        makeWalkTree(&be);
        Recorder visitor;
        WalkOptions options;
        options.postOrder = true;
        QVERIFY(walk(&be, QStringLiteral("t"), &visitor, options).ok());
        QCOMPARE(visitor.events, QStringList({ QStringLiteral("V t/f 0"), QStringLiteral("V t/x 0"),
                                               QStringLiteral("V t/x/y.txt 1"), QStringLiteral("V t/x/z 1"),
                                               QStringLiteral("L t/x/z 1"), QStringLiteral("L t/x 0") }));
    }

    void walkPostOrderOnly()
    {
        MemoryBackend be;
        makeWalkTree(&be);
        Recorder visitor;
        WalkOptions options;
        options.preOrder = false;
        QVERIFY(walk(&be, QStringLiteral("t"), &visitor, options).ok());
        QCOMPARE(visitor.events, QStringList({ QStringLiteral("V t/f 0"), QStringLiteral("V t/x/y.txt 1"),
                                               QStringLiteral("V t/x/z 1"), QStringLiteral("V t/x 0") }));
    }

    void walkDepthLimit()
    {
        MemoryBackend be;
        makeWalkTree(&be);
        {
            Recorder visitor;
            WalkOptions options;
            options.maxDepth = 0;
            options.postOrder = true;
            QVERIFY(walk(&be, QStringLiteral("t"), &visitor, options).ok());
            QCOMPARE(visitor.events, QStringList({ QStringLiteral("V t/f 0"), QStringLiteral("V t/x 0"),
                                                   QStringLiteral("L t/x 0") }));
            QVERIFY(!be.log.contains(QStringLiteral("list t/x")));
        }
        {
            Recorder visitor;
            WalkOptions options;
            options.maxDepth = 1;
            QVERIFY(walk(&be, QStringLiteral("t"), &visitor, options).ok());
            QCOMPARE(visitor.events.size(), 4);
        }
        {
            Recorder visitor;
            WalkOptions options;
            options.maxDepth = -1;
            QVERIFY(walk(&be, QStringLiteral("t"), &visitor, options).ok());
            QCOMPARE(visitor.events.size(), 4);
        }
    }

    void walkSkipsSubtreeOnDescendFalse()
    {
        MemoryBackend be;
        makeWalkTree(&be);
        Recorder visitor;
        visitor.noDescendAt = QStringLiteral("t/x");
        WalkOptions options;
        options.postOrder = true;
        QVERIFY(walk(&be, QStringLiteral("t"), &visitor, options).ok());
        QCOMPARE(visitor.events, QStringList({ QStringLiteral("V t/f 0"), QStringLiteral("V t/x 0") }));
        QVERIFY(!be.log.contains(QStringLiteral("list t/x")));
    }

    void walkStopsWhenVisitorReturnsFalse()
    {
        MemoryBackend be;
        makeWalkTree(&be);
        Recorder visitor;
        visitor.stopAt = QStringLiteral("t/x");
        QCOMPARE(walk(&be, QStringLiteral("t"), &visitor).error(), Error::Canceled);
        QCOMPARE(visitor.events.last(), QStringLiteral("V t/x 0"));
    }

    void walkListFailure()
    {
        MemoryBackend be;
        makeWalkTree(&be);
        be.intercept = [](const QString &op, const QString &path) {
            return op == QLatin1String("list") && path == QLatin1String("t/x")
                ? Result(Error::PermissionDenied) : Result::success();
        };
        {
            Recorder visitor;
            QCOMPARE(walk(&be, QStringLiteral("t"), &visitor).error(), Error::PermissionDenied);
            QCOMPARE(visitor.listFailures, QStringList({ QStringLiteral("t/x") }));
        }
        {
            Recorder visitor;
            visitor.continueOnListFailure = true;
            WalkOptions options;
            options.postOrder = true;
            QVERIFY(walk(&be, QStringLiteral("t"), &visitor, options).ok());
            QCOMPARE(visitor.events.last(), QStringLiteral("L t/x 0"));
        }
        {
            Recorder visitor;
            QCOMPARE(walk(&be, QStringLiteral("t/x"), &visitor).error(), Error::PermissionDenied);
        }
    }

    void walkBatchesAreStreamed()
    {
        MemoryBackend be;
        be.addDir(QStringLiteral("big"));
        for (int i = 0; i < 25; ++i)
            be.addFile(QStringLiteral("big/f%1").arg(i, 2, 10, QLatin1Char('0')), "x");
        Recorder visitor;
        WalkOptions options;
        options.batchSize = 10;
        QVERIFY(walk(&be, QStringLiteral("big"), &visitor, options).ok());
        QCOMPARE(visitor.events.size(), 25);
        QCOMPARE(visitor.events.first(), QStringLiteral("V big/f00 0"));
        QCOMPARE(visitor.events.last(), QStringLiteral("V big/f24 0"));
    }

    static void makeLinkTree(MemoryBackend *be)
    {
        be->addDir(QStringLiteral("w"));
        be->addDir(QStringLiteral("w/real"));
        be->addFile(QStringLiteral("w/real/f.txt"), "f");
        be->addSymlink(QStringLiteral("w/real/up"), QStringLiteral(".."));
        be->addSymlink(QStringLiteral("w/ln"), QStringLiteral("real"));
        be->addSymlink(QStringLiteral("w/file-link"), QStringLiteral("real/f.txt"));
        be->addSymlink(QStringLiteral("w/dangling"), QStringLiteral("nowhere"));
    }

    void walkNeverFollowsLinks()
    {
        MemoryBackend be;
        makeLinkTree(&be);
        Recorder visitor;
        QVERIFY(walk(&be, QStringLiteral("w"), &visitor).ok());
        QVERIFY(visitor.events.contains(QStringLiteral("V w/ln 0")));
        QCOMPARE(visitor.types.value(QStringLiteral("w/ln")), EntryType::Symlink);
        QVERIFY(withPrefix(visitor.events, QStringLiteral("V w/ln/")).isEmpty());
        QVERIFY(!be.log.contains(QStringLiteral("list w/ln")));
        QVERIFY(visitor.events.contains(QStringLiteral("V w/real/f.txt 1")));
    }

    void walkFollowsLinksAndSkipsLoops()
    {
        MemoryBackend be;
        makeLinkTree(&be);
        Recorder visitor;
        WalkOptions options;
        options.symlinks = SymlinkPolicy::Follow;
        options.postOrder = true;
        QVERIFY(walk(&be, QStringLiteral("w"), &visitor, options).ok());
        QVERIFY(visitor.events.contains(QStringLiteral("V w/ln 0")));
        QVERIFY(visitor.events.contains(QStringLiteral("V w/ln/f.txt 1")));
        QVERIFY(visitor.events.contains(QStringLiteral("L w/ln 0")));
        QVERIFY(visitor.events.contains(QStringLiteral("V w/file-link 0")));
        QVERIFY(visitor.events.contains(QStringLiteral("V w/dangling 0")));
        QVERIFY(!visitor.events.contains(QStringLiteral("L w/file-link 0")));
        QVERIFY(visitor.events.contains(QStringLiteral("V w/real/up 1")));
        QVERIFY(visitor.events.contains(QStringLiteral("V w/ln/up 1")));
        QVERIFY(withPrefix(visitor.events, QStringLiteral("V w/real/up/")).isEmpty());
        QVERIFY(withPrefix(visitor.events, QStringLiteral("V w/ln/up/")).isEmpty());
        QVERIFY(!visitor.events.contains(QStringLiteral("L w/real/up 1")));
    }

    void walkDetectsMutualLoops()
    {
        MemoryBackend be;
        be.addDir(QStringLiteral("p"));
        be.addDir(QStringLiteral("p/A"));
        be.addDir(QStringLiteral("p/B"));
        be.addSymlink(QStringLiteral("p/A/lnB"), QStringLiteral("../B"));
        be.addSymlink(QStringLiteral("p/B/lnA"), QStringLiteral("../A"));
        Recorder visitor;
        WalkOptions options;
        options.symlinks = SymlinkPolicy::Follow;
        QVERIFY(walk(&be, QStringLiteral("p"), &visitor, options).ok());
        QVERIFY(visitor.events.contains(QStringLiteral("V p/A/lnB 1")));
        QVERIFY(visitor.events.contains(QStringLiteral("V p/A/lnB/lnA 2")));
        QVERIFY(visitor.events.contains(QStringLiteral("V p/B/lnA/lnB 2")));
        for (const QString &event : visitor.events)
            QVERIFY2(!event.contains(QStringLiteral("lnB/lnA/")) && !event.contains(QStringLiteral("lnA/lnB/")),
                     qPrintable(event));
    }

    void walkDetectsAbsoluteLoops()
    {
        MemoryBackend be;
        be.addDir(QStringLiteral("q"));
        be.addDir(QStringLiteral("q/sub"));
        be.addSymlink(QStringLiteral("q/sub/self"), QStringLiteral("/q"));
        Recorder visitor;
        WalkOptions options;
        options.symlinks = SymlinkPolicy::Follow;
        QVERIFY(walk(&be, QStringLiteral("/q"), &visitor, options).ok());
        QCOMPARE(visitor.events, QStringList({ QStringLiteral("V /q/sub 0"), QStringLiteral("V /q/sub/self 1") }));
    }

    void walkDetectsLoopsThroughASecondLink()
    {
        MemoryBackend be;
        be.addDir(QStringLiteral("s"));
        be.addFile(QStringLiteral("s/f"), "f");
        be.addSymlink(QStringLiteral("s/x"), QStringLiteral("y"));
        be.addSymlink(QStringLiteral("s/y"), QStringLiteral("."));
        be.addDir(QStringLiteral("u"));
        be.addDir(QStringLiteral("u/d"));
        be.addSymlink(QStringLiteral("u/d/back"), QStringLiteral("../alias"));
        be.addSymlink(QStringLiteral("u/alias"), QStringLiteral("d"));
        Recorder visitor;
        WalkOptions options;
        options.symlinks = SymlinkPolicy::Follow;
        QVERIFY(walk(&be, QStringLiteral("s"), &visitor, options).ok());
        QVERIFY(walk(&be, QStringLiteral("u"), &visitor, options).ok());
        QStringList events = visitor.events;
        events.sort();
        QCOMPARE(events, QStringList({ QStringLiteral("V s/f 0"), QStringLiteral("V s/x 0"), QStringLiteral("V s/y 0"),
                                       QStringLiteral("V u/alias 0"), QStringLiteral("V u/alias/back 1"),
                                       QStringLiteral("V u/d 0"), QStringLiteral("V u/d/back 1") }));
    }

    void walkGivesUpOnALinkThatNeverResolves()
    {
        class SelfLinkBackend : public MemoryBackend
        {
        public:
            Result readLink(const QString &path, QString *target) override
            {
                const Result r = MemoryBackend::readLink(path, target);
                if (r.ok())
                    *target = Paths::fileName(path);
                return r;
            }
        };
        SelfLinkBackend be;
        be.addDir(QStringLiteral("v"));
        be.addDir(QStringLiteral("v/d"));
        be.addSymlink(QStringLiteral("v/x"), QStringLiteral("d"));
        Recorder visitor;
        WalkOptions options;
        options.symlinks = SymlinkPolicy::Follow;
        QVERIFY(walk(&be, QStringLiteral("v"), &visitor, options).ok());
        QStringList events = visitor.events;
        events.sort();
        QCOMPARE(events, QStringList({ QStringLiteral("V v/d 0"), QStringLiteral("V v/x 0") }));
    }

    void walkTreatsALinkWhosePathCannotBeCheckedAsALeaf()
    {
        class HiddenFolderBackend : public MemoryBackend
        {
        public:
            Result lstat(const QString &path, Entry *out) override
            {
                if (path == QLatin1String("z/d"))
                    return Result(Error::PermissionDenied);
                return MemoryBackend::lstat(path, out);
            }
        };
        HiddenFolderBackend be;
        be.addDir(QStringLiteral("z"));
        be.addDir(QStringLiteral("z/d"));
        be.addFile(QStringLiteral("z/d/f"), "f");
        be.addSymlink(QStringLiteral("z/x"), QStringLiteral("d"));
        Recorder visitor;
        WalkOptions options;
        options.symlinks = SymlinkPolicy::Follow;
        QVERIFY(walk(&be, QStringLiteral("z"), &visitor, options).ok());
        QStringList events = visitor.events;
        events.sort();
        QCOMPARE(events, QStringList({ QStringLiteral("V z/d 0"), QStringLiteral("V z/d/f 1"), QStringLiteral("V z/x 0") }));
    }

    void walkFollowedLinkToSiblingIsNotALoop()
    {
        MemoryBackend be;
        be.addDir(QStringLiteral("r"));
        be.addDir(QStringLiteral("r/d1"));
        be.addFile(QStringLiteral("r/d1/file"), "x");
        be.addSymlink(QStringLiteral("r/d2"), QStringLiteral("d1"));
        Recorder visitor;
        WalkOptions options;
        options.symlinks = SymlinkPolicy::Follow;
        QVERIFY(walk(&be, QStringLiteral("r"), &visitor, options).ok());
        QVERIFY(visitor.events.contains(QStringLiteral("V r/d1/file 1")));
        QVERIFY(visitor.events.contains(QStringLiteral("V r/d2/file 1")));
    }


    static QByteArray randomData(int size)
    {
        QByteArray data(size, Qt::Uninitialized);
        quint32 state = 12345;
        for (char &c : data) {
            state = state * 1664525u + 1013904223u;
            c = char(state >> 24);
        }
        return data;
    }

    void copyAcrossFile()
    {
        MemoryBackend source;
        MemoryBackend destination;
        const QByteArray data = randomData(300000);
        source.addDir(QStringLiteral("src"));
        source.addFile(QStringLiteral("src/f"), data);
        destination.addDir(QStringLiteral("dst"));
        CopyProgress progress;
        CopyAcrossOptions options;
        options.pipeCapacity = 32 * 1024;
        QVERIFY(copyAcross(&source, QStringLiteral("src/f"), &destination, QStringLiteral("dst/g"), options,
                           &progress).ok());
        QCOMPARE(destination.fileData(QStringLiteral("dst/g")), data);
        QCOMPARE(destination.paths(), QStringList({ QStringLiteral("dst"), QStringLiteral("dst/g") }));
        QVERIFY(progress.updates > 0);
        QCOMPARE(progress.lastDone, qint64(data.size()));
        QCOMPARE(progress.lastTotal, qint64(data.size()));
        QVERIFY(destination.log.contains(QStringLiteral("rename dst/g.partial")));
    }

    void copyAcrossAtomicPutSkipsTemporaryName()
    {
        MemoryBackend source;
        MemoryBackend destination;
        source.addFile(QStringLiteral("f"), "hello");
        destination.addDir(QStringLiteral("dst"));
        destination.caps.flags.insert(Capability::AtomicPut);
        QVERIFY(copyAcross(&source, QStringLiteral("f"), &destination, QStringLiteral("dst/g")).ok());
        QCOMPARE(destination.fileData(QStringLiteral("dst/g")), QByteArray("hello"));
        QVERIFY(!destination.log.contains(QStringLiteral("upload dst/g.partial")));
    }

    void copyAcrossEmptyFile()
    {
        MemoryBackend source;
        MemoryBackend destination;
        source.addFile(QStringLiteral("empty"), QByteArray());
        QVERIFY(copyAcross(&source, QStringLiteral("empty"), &destination, QStringLiteral("e2")).ok());
        QVERIFY(destination.exists(QStringLiteral("e2")));
        QCOMPARE(destination.node(QStringLiteral("e2")).size, qint64(0));
    }

    void copyAcrossPreservesModified()
    {
        MemoryBackend source;
        source.addFile(QStringLiteral("f"), "x");
        const QDateTime stamp = QDateTime::fromString(sharedTimestamp(), Qt::ISODate);
        QVERIFY(stamp.isValid());
        {
            MemoryBackend destination;
            destination.caps.flags.insert(Capability::SetModifiedOnUpload);
            QVERIFY(copyAcross(&source, QStringLiteral("f"), &destination, QStringLiteral("g")).ok());
            QCOMPARE(destination.node(QStringLiteral("g")).modified, stamp);
        }
        {
            MemoryBackend destination;
            QVERIFY(copyAcross(&source, QStringLiteral("f"), &destination, QStringLiteral("g")).ok());
            QVERIFY(!destination.node(QStringLiteral("g")).modified.isValid());
        }
        {
            MemoryBackend destination;
            destination.caps.flags.insert(Capability::SetModified);
            destination.caps.flags.insert(Capability::SetModifiedOnUpload);
            CopyAcrossOptions options;
            options.preserveModified = false;
            QVERIFY(copyAcross(&source, QStringLiteral("f"), &destination, QStringLiteral("g"), options).ok());
            QVERIFY(!destination.node(QStringLiteral("g")).modified.isValid());
        }
    }

    void copyAcrossModes()
    {
        MemoryBackend source;
        MemoryBackend destination;
        source.addFile(QStringLiteral("f"), "new");
        destination.addFile(QStringLiteral("g"), "old");
        CopyAcrossOptions options;
        QCOMPARE(copyAcross(&source, QStringLiteral("f"), &destination, QStringLiteral("g"), options).error(),
                 Error::AlreadyExists);
        QCOMPARE(destination.fileData(QStringLiteral("g")), QByteArray("old"));
        QVERIFY(!destination.exists(QStringLiteral("g.partial")));
        options.mode = RenameMode::Replace;
        QVERIFY(copyAcross(&source, QStringLiteral("f"), &destination, QStringLiteral("g"), options).ok());
        QCOMPARE(destination.fileData(QStringLiteral("g")), QByteArray("new"));
    }


    void walkReleasesVisitedEntries()
    {
        struct Tree : MemoryBackend {
            QVector<QByteArray> tags;
            int held = 0;
            Result list(const QString &, ListSink *sink, const ListOptions &) override
            {
                if (tags.size() == 8) {
                    for (const auto &tag : tags)
                        held += !tag.isDetached();
                    return Result::success();
                }
                tags.append(QByteArray(128, 'x'));
                Entry file, sub;
                file.name = QStringLiteral("file");
                file.type = EntryType::File;
                file.etag = tags.last();
                sub.name = QStringLiteral("dir");
                sub.type = EntryType::Directory;
                Entry last;
                last.name = QStringLiteral("last");
                last.type = EntryType::File;
                return sink->entries({ file, sub, last }) ? Result::success() : Result(Error::Canceled);
            }
        } tree;
        Recorder recorder;
        QVERIFY(walk(&tree, QStringLiteral("root"), &recorder).ok());
        QCOMPARE(tree.tags.size(), 8);
        QVERIFY2(tree.held == 0, qPrintable(QString::number(tree.held)));
    }


    void copyAcrossArgumentErrors()
    {
        MemoryBackend source;
        MemoryBackend destination;
        source.addFile(QStringLiteral("f"), "x");
        source.addDir(QStringLiteral("d"));
        QCOMPARE(copyAcross(&source, QStringLiteral("missing"), &destination, QStringLiteral("g")).error(),
                 Error::NotFound);
        QVERIFY(destination.paths().isEmpty());
        QCOMPARE(copyAcross(&source, QStringLiteral("f"), &source, QStringLiteral("g")).error(), Error::Internal);
        QCOMPARE(copyAcross(&source, QStringLiteral("f"), &destination, QString()).error(), Error::InvalidName);
        QCOMPARE(copyAcross(&source, QStringLiteral("../f"), &destination, QStringLiteral("g")).error(),
                 Error::InvalidName);
        QCOMPARE(copyAcross(&source, QStringLiteral("d"), &destination, QStringLiteral("g")).error(),
                 Error::IsADirectory);
        QVERIFY(!destination.exists(QStringLiteral("g")));
    }

    void copyAcrossSourceFailure()
    {
        MemoryBackend source;
        MemoryBackend destination;
        source.addGenerated(QStringLiteral("f"), 4 * 1024 * 1024);
        source.failDownloadAfter = 40000;
        CopyAcrossOptions options;
        options.pipeCapacity = 16 * 1024;
        const Result r = copyAcross(&source, QStringLiteral("f"), &destination, QStringLiteral("g"), options);
        QCOMPARE(r.error(), Error::ConnectionLost);
        QVERIFY(destination.paths().isEmpty());
        QVERIFY(destination.log.contains(QStringLiteral("removeFile g.partial")));
    }

    void copyAcrossDestinationFailure()
    {
        MemoryBackend source;
        MemoryBackend destination;
        source.addGenerated(QStringLiteral("f"), 64 * 1024 * 1024);
        destination.failUploadAfter = 40000;
        CopyAcrossOptions options;
        options.pipeCapacity = 16 * 1024;
        const Result r = copyAcross(&source, QStringLiteral("f"), &destination, QStringLiteral("g"), options);
        QCOMPARE(r.error(), Error::NoSpace);
        QVERIFY(source.bytesWritten < 64 * 1024 + 4 * 16 * 1024);
        QVERIFY(destination.paths().isEmpty());
    }

    void copyAcrossCancel()
    {
        MemoryBackend source;
        MemoryBackend destination;
        source.addGenerated(QStringLiteral("f"), 256 * 1024 * 1024);
        destination.chunkDelayUs = 100;
        CopyProgress progress;
        progress.cancelAfterUpdates = 20;
        CopyAcrossOptions options;
        options.pipeCapacity = 64 * 1024;
        const Result r = copyAcross(&source, QStringLiteral("f"), &destination, QStringLiteral("g"), options,
                                    &progress);
        QCOMPARE(r.error(), Error::Canceled);
        QVERIFY(destination.paths().isEmpty());
        QVERIFY(source.bytesWritten < 4 * 1024 * 1024);
    }

    void copyAcrossCancelEndsWhenTheDestinationStalls()
    {
        MemoryBackend source;
        StalledBackend destination;
        source.addFile(QStringLiteral("f"), randomData(100000));
        std::future<Result> copied = std::async(std::launch::async, [&] {
            return copyAcross(&source, QStringLiteral("f"), &destination, QStringLiteral("g"));
        });
        QVERIFY(destination.waitEntered(QStringLiteral("upload")));
        destination.cancel();
        const bool ended = copied.wait_for(std::chrono::seconds(10)) == std::future_status::ready;
        if (!ended)
            destination.cancel();
        const Result r = copied.get();
        QVERIFY2(ended, "the copy waited on its stalled cleanup");
        QCOMPARE(r.error(), Error::Canceled);
        QVERIFY(destination.log.contains(QStringLiteral("removeFile g.partial")));
    }

    void copyAcrossCanceledBeforeStart()
    {
        MemoryBackend source;
        MemoryBackend destination;
        source.addFile(QStringLiteral("f"), randomData(100000));
        CopyProgress progress;
        progress.cancelRequested = true;
        QCOMPARE(copyAcross(&source, QStringLiteral("f"), &destination, QStringLiteral("g"),
                            CopyAcrossOptions(), &progress).error(), Error::Canceled);
        QVERIFY(destination.paths().isEmpty());
    }

    void copyAcrossLargeFileStreamsInConstantMemory()
    {
        MemoryBackend source;
        MemoryBackend destination;
        const qint64 size = 64LL * 1024 * 1024;
        source.addGenerated(QStringLiteral("big"), size);
        source.chunkSize = 32 * 1024;
        destination.chunkSize = 32 * 1024;
        destination.discardData = true;
        destination.chunkDelayUs = 5;

        std::atomic<bool> stop { false };
        std::atomic<qint64> worstLead { 0 };
        std::thread monitor([&] {
            while (!stop) {
                const qint64 written = source.bytesWritten;
                const qint64 read = destination.bytesRead;
                worstLead = qMax(worstLead.load(), written - read);
                std::this_thread::yield();
            }
        });
        CopyAcrossOptions options;
        options.pipeCapacity = 64 * 1024;
        const Result r = copyAcross(&source, QStringLiteral("big"), &destination, QStringLiteral("copy"), options);
        stop = true;
        monitor.join();
        QVERIFY2(r.ok(), qPrintable(r.toString()));
        QCOMPARE(destination.node(QStringLiteral("copy")).size, size);
        QCOMPARE(destination.node(QStringLiteral("copy")).hash, MemoryBackend::patternHash(size));
        QVERIFY2(worstLead <= options.pipeCapacity + 2 * 32 * 1024, qPrintable(QString::number(worstLead)));
        QVERIFY(worstLead > 0);
    }

    static void makeCopyTree(MemoryBackend *be)
    {
        be->addDir(QStringLiteral("src"));
        be->addDir(QStringLiteral("src/d1"));
        be->addFile(QStringLiteral("src/d1/a.txt"), "aaa");
        be->addFile(QStringLiteral("src/d1/b.bin"), randomData(70000));
        be->addDir(QStringLiteral("src/e"));
        be->addFile(QStringLiteral("src/top.txt"), "top");
        be->addSymlink(QStringLiteral("src/lnk"), QStringLiteral("top.txt"));
    }

    void copyAcrossRecursive()
    {
        MemoryBackend source;
        MemoryBackend destination;
        makeCopyTree(&source);
        destination.addDir(QStringLiteral("dst"));
        CopyProgress progress;
        CopyAcrossOptions options;
        options.recursive = true;
        options.pipeCapacity = 16 * 1024;
        const Result r = copyAcross(&source, QStringLiteral("src"), &destination, QStringLiteral("dst/copy"), options,
                                    &progress);
        QVERIFY2(r.ok(), qPrintable(r.toString()));
        QCOMPARE(destination.paths(), QStringList({ QStringLiteral("dst"), QStringLiteral("dst/copy"),
                                                    QStringLiteral("dst/copy/d1"), QStringLiteral("dst/copy/d1/a.txt"),
                                                    QStringLiteral("dst/copy/d1/b.bin"), QStringLiteral("dst/copy/e"),
                                                    QStringLiteral("dst/copy/lnk"), QStringLiteral("dst/copy/top.txt") }));
        QCOMPARE(destination.fileData(QStringLiteral("dst/copy/d1/b.bin")), source.fileData(QStringLiteral("src/d1/b.bin")));
        QCOMPARE(destination.fileData(QStringLiteral("dst/copy/lnk")), QByteArray("top"));
        QCOMPARE(destination.node(QStringLiteral("dst/copy/e")).type, EntryType::Directory);
        QCOMPARE(progress.lastDone, qint64(3 + 70000 + 3 + 3));
        QCOMPARE(progress.lastTotal, qint64(-1));
    }

    void copyAcrossRecursiveCopiesTheRestAndCountsWhatItSkipped()
    {
        MemoryBackend source;
        MemoryBackend destination;
        makeCopyTree(&source);
        source.addSpecial(QStringLiteral("src/0-fifo"));
        source.addSpecial(QStringLiteral("src/d1/socket"));
        source.addSymlink(QStringLiteral("src/dlnk"), QStringLiteral("d1"));
        source.addSymlink(QStringLiteral("src/dangling"), QStringLiteral("nowhere"));
        source.addSymlink(QStringLiteral("src/to-fifo"), QStringLiteral("0-fifo"));
        destination.addDir(QStringLiteral("dst"));
        CopyAcrossOptions options;
        options.recursive = true;
        const Result r = copyAcross(&source, QStringLiteral("src"), &destination, QStringLiteral("dst/copy"), options);
        QCOMPARE(r.error(), Error::Unsupported);
        QCOMPARE(r.message(),
                 QStringLiteral("5 items were skipped: special files or links that do not lead to a file"));
        QCOMPARE(destination.paths(), QStringList({ QStringLiteral("dst"), QStringLiteral("dst/copy"),
                                                    QStringLiteral("dst/copy/d1"), QStringLiteral("dst/copy/d1/a.txt"),
                                                    QStringLiteral("dst/copy/d1/b.bin"), QStringLiteral("dst/copy/e"),
                                                    QStringLiteral("dst/copy/lnk"), QStringLiteral("dst/copy/top.txt") }));
    }

    void copyAcrossRecursiveNamesASingleSkippedItem()
    {
        MemoryBackend source;
        MemoryBackend destination;
        source.addDir(QStringLiteral("src"));
        source.addSpecial(QStringLiteral("src/fifo"));
        source.addFile(QStringLiteral("src/z.txt"), "z");
        CopyAcrossOptions options;
        options.recursive = true;
        const Result r = copyAcross(&source, QStringLiteral("src"), &destination, QStringLiteral("copy"), options);
        QCOMPARE(r.error(), Error::Unsupported);
        QCOMPARE(r.message(),
                 QStringLiteral("1 item was skipped: a special file or a link that does not lead to a file"));
        QCOMPARE(destination.fileData(QStringLiteral("copy/z.txt")), QByteArray("z"));
    }

    void copyAcrossRecursiveFailureBeatsSkippedCount()
    {
        MemoryBackend source;
        MemoryBackend destination;
        makeCopyTree(&source);
        source.addSpecial(QStringLiteral("src/0-fifo"));
        destination.addDir(QStringLiteral("dst"));
        source.intercept = [](const QString &op, const QString &path) {
            return op == QLatin1String("download") && path == QLatin1String("src/top.txt")
                ? Result(Error::PermissionDenied) : Result::success();
        };
        CopyAcrossOptions options;
        options.recursive = true;
        QCOMPARE(copyAcross(&source, QStringLiteral("src"), &destination, QStringLiteral("dst/copy"), options).error(),
                 Error::PermissionDenied);
    }

    void copyAcrossRecursiveModes()
    {
        MemoryBackend source;
        MemoryBackend destination;
        makeCopyTree(&source);
        destination.addDir(QStringLiteral("dst"));
        CopyAcrossOptions options;
        QCOMPARE(copyAcross(&source, QStringLiteral("src"), &destination, QStringLiteral("dst/copy"), options).error(),
                 Error::IsADirectory);
        QVERIFY(!destination.exists(QStringLiteral("dst/copy")));

        options.recursive = true;
        QVERIFY(copyAcross(&source, QStringLiteral("src"), &destination, QStringLiteral("dst/copy"), options).ok());
        QCOMPARE(copyAcross(&source, QStringLiteral("src"), &destination, QStringLiteral("dst/copy"), options).error(),
                 Error::AlreadyExists);
        destination.addDir(QStringLiteral("dst/empty"));
        QCOMPARE(copyAcross(&source, QStringLiteral("src"), &destination, QStringLiteral("dst/empty"), options).error(),
                 Error::AlreadyExists);
        QVERIFY(!destination.exists(QStringLiteral("dst/empty/top.txt")));
        QVERIFY(!destination.exists(QStringLiteral("dst/empty/d1")));
        destination.addFile(QStringLiteral("dst/copy/top.txt"), "stale");
        options.mode = RenameMode::Replace;
        QVERIFY(copyAcross(&source, QStringLiteral("src"), &destination, QStringLiteral("dst/copy"), options).ok());
        QCOMPARE(destination.fileData(QStringLiteral("dst/copy/top.txt")), QByteArray("top"));
    }

    void copyAcrossRecursiveStopsAtFirstFailure()
    {
        MemoryBackend source;
        MemoryBackend destination;
        makeCopyTree(&source);
        destination.addDir(QStringLiteral("dst"));
        source.intercept = [](const QString &op, const QString &path) {
            return op == QLatin1String("download") && path == QLatin1String("src/d1/b.bin")
                ? Result(Error::PermissionDenied) : Result::success();
        };
        CopyAcrossOptions options;
        options.recursive = true;
        QCOMPARE(copyAcross(&source, QStringLiteral("src"), &destination, QStringLiteral("dst/copy"), options).error(),
                 Error::PermissionDenied);
        QVERIFY(destination.exists(QStringLiteral("dst/copy/d1/a.txt")));
        QVERIFY(!destination.exists(QStringLiteral("dst/copy/top.txt")));
        QVERIFY(!destination.exists(QStringLiteral("dst/copy/d1/b.bin.partial")));
    }

    void copyAcrossRecursiveCancel()
    {
        MemoryBackend source;
        MemoryBackend destination;
        makeCopyTree(&source);
        destination.addDir(QStringLiteral("dst"));
        CopyProgress progress;
        progress.cancelRequested = true;
        CopyAcrossOptions options;
        options.recursive = true;
        QCOMPARE(copyAcross(&source, QStringLiteral("src"), &destination, QStringLiteral("dst/copy"), options,
                            &progress).error(), Error::Canceled);
        QVERIFY(!destination.exists(QStringLiteral("dst/copy/top.txt")));
    }

    static void enableModes(MemoryBackend *be) { be->caps.flags.insert(Capability::PosixModes); }

    void copyAcrossFollowsTheSourceModes()
    {
        MemoryBackend source;
        MemoryBackend destination;
        enableModes(&source);
        enableModes(&destination);
        source.addDir(QStringLiteral("src"), 0700);
        source.addDir(QStringLiteral("src/open"), 0777);
        source.addDir(QStringLiteral("src/readonly"), 0500);
        source.addDir(QStringLiteral("src/old"), 0700);
        source.addFile(QStringLiteral("src/secret"), "s", 0600);
        source.addFile(QStringLiteral("src/run.sh"), "x", 04777);
        source.addFile(QStringLiteral("src/readonly/f"), "x", 0444);
        destination.addDir(QStringLiteral("dst"), 0755);
        destination.addDir(QStringLiteral("dst/old"), 0750);
        CopyAcrossOptions options;
        options.recursive = true;
        options.preserveMode = true;
        options.checkTarget = true;
        options.mode = RenameMode::Replace;
        QVERIFY(copyAcross(&source, QStringLiteral("src"), &destination, QStringLiteral("dst"), options).ok());
        QCOMPARE(destination.node(QStringLiteral("dst")).mode, 0755);
        QCOMPARE(destination.node(QStringLiteral("dst/old")).mode, 0750);
        QCOMPARE(destination.node(QStringLiteral("dst/open")).mode, 0755);
        QCOMPARE(destination.node(QStringLiteral("dst/readonly")).mode, 0700);
        QCOMPARE(destination.node(QStringLiteral("dst/readonly/f")).mode, 0444);
        QCOMPARE(destination.node(QStringLiteral("dst/secret")).mode, 0600);
        QCOMPARE(destination.node(QStringLiteral("dst/run.sh")).mode, 0755);

        options.mode = RenameMode::NoReplace;
        QVERIFY(copyAcross(&source, QStringLiteral("src"), &destination, QStringLiteral("new"), options).ok());
        QCOMPARE(destination.node(QStringLiteral("new")).mode, 0700);
        QVERIFY(copyAcross(&source, QStringLiteral("src/secret"), &destination, QStringLiteral("one"), options).ok());
        QCOMPARE(destination.node(QStringLiteral("one")).mode, 0600);
    }

    void copyAcrossLeavesModesToTheServerUnlessAskedAndBothSidesHaveThem()
    {
        CopyAcrossOptions options;
        options.recursive = true;
        for (const bool asked : { false, true }) {
            MemoryBackend source;
            MemoryBackend destination;
            enableModes(&destination);
            if (!asked)
                enableModes(&source);
            source.addDir(QStringLiteral("src"), 0700);
            source.addFile(QStringLiteral("src/f"), "s", 0600);
            options.preserveMode = asked;
            QVERIFY(copyAcross(&source, QStringLiteral("src"), &destination, QStringLiteral("dst"), options).ok());
            QCOMPARE(destination.node(QStringLiteral("dst")).mode, 0755);
            QCOMPARE(destination.node(QStringLiteral("dst/f")).mode, 0644);
        }
    }

    void copyAcrossSaysWhichFoldersMayBeMoreOpen_data()
    {
        QTest::addColumn<QString>("refused");
        QTest::newRow("no chmod") << QStringLiteral("setAttributes");
        QTest::newRow("permissions unreadable") << QStringLiteral("stat");
    }

    void copyAcrossSaysWhichFoldersMayBeMoreOpen()
    {
        QFETCH(QString, refused);
        MemoryBackend source;
        MemoryBackend destination;
        enableModes(&source);
        enableModes(&destination);
        source.addDir(QStringLiteral("src"), 0700);
        source.addDir(QStringLiteral("src/private"), 0700);
        source.addFile(QStringLiteral("src/private/f"), "s", 0644);
        destination.intercept = [refused](const QString &op, const QString &path) {
            const bool folder = path == QLatin1String("dst") || path == QLatin1String("dst/private");
            return folder && op == refused ? Result(Error::PermissionDenied, QStringLiteral("no")) : Result::success();
        };
        QStringList failed;
        CopyAcrossOptions options;
        options.recursive = true;
        options.preserveMode = true;
        options.entryFailed = [&failed](const QString &path, const Result &result) {
            failed << path + QLatin1Char(' ') + result.toString();
        };
        const Result r = copyAcross(&source, QStringLiteral("src"), &destination, QStringLiteral("dst"), options);
        QCOMPARE(r.error(), Error::PermissionDenied);
        QCOMPARE(r.message(), QStringLiteral("2 items could not be fully copied"));
        const QString text = QStringLiteral(" PermissionDenied: The copy may be open to more users than the original: no");
        QCOMPARE(failed, QStringList({ QStringLiteral("src") + text, QStringLiteral("src/private") + text }));
        QCOMPARE(destination.fileData(QStringLiteral("dst/private/f")), QByteArray("s"));
    }

    void copyAcrossEndsWhenAFolderCannotBeRestrictedForGood_data()
    {
        QTest::addColumn<QString>("folder");
        QTest::addColumn<int>("error");
        QTest::addColumn<bool>("goesOn");
        QTest::addColumn<int>("told");
        QTest::newRow("the first folder, connection") << QStringLiteral("dst") << int(Error::ConnectionLost) << true << 0;
        QTest::newRow("the first folder, no list") << QStringLiteral("dst") << int(Error::PermissionDenied) << false << 0;
        QTest::newRow("a folder in it, connection") << QStringLiteral("dst/a") << int(Error::ConnectionLost) << true << 1;
        QTest::newRow("a folder in it, canceled") << QStringLiteral("dst/a") << int(Error::Canceled) << true << 0;
        QTest::newRow("a folder in it, no list") << QStringLiteral("dst/a") << int(Error::PermissionDenied) << false << 0;
    }

    void copyAcrossEndsWhenAFolderCannotBeRestrictedForGood()
    {
        QFETCH(QString, folder);
        QFETCH(int, error);
        QFETCH(bool, goesOn);
        QFETCH(int, told);
        MemoryBackend source;
        MemoryBackend destination;
        enableModes(&source);
        enableModes(&destination);
        source.addDir(QStringLiteral("src"), 0700);
        source.addDir(QStringLiteral("src/a"), 0700);
        source.addFile(QStringLiteral("src/a/f"), "s", 0644);
        destination.intercept = [folder, error](const QString &op, const QString &path) {
            return op == QLatin1String("setAttributes") && path == folder ? Result(Error(error)) : Result::success();
        };
        int failures = 0;
        CopyAcrossOptions options;
        options.recursive = true;
        options.preserveMode = true;
        if (goesOn)
            options.entryFailed = [&failures](const QString &, const Result &) { ++failures; };
        QCOMPARE(int(copyAcross(&source, QStringLiteral("src"), &destination, QStringLiteral("dst"), options).error()),
                 error);
        QCOMPARE(failures, told);
        QVERIFY(!destination.exists(QStringLiteral("dst/a/f")));
    }

    void copyAcrossReplacedFileKeepsItsMode_data()
    {
        QTest::addColumn<qint32>("mode");
        QTest::addColumn<bool>("refused");
        QTest::addColumn<qint32>("kept");
        QTest::newRow("wider than the umask") << 0666 << false << 0666;
        QTest::newRow("narrow") << 0640 << false << 0640;
        QTest::newRow("a server that refuses") << 0666 << true << 0644;
    }

    void copyAcrossReplacedFileKeepsItsMode()
    {
        QFETCH(qint32, mode);
        QFETCH(bool, refused);
        QFETCH(qint32, kept);
        MemoryBackend source;
        MemoryBackend destination;
        enableModes(&source);
        enableModes(&destination);
        source.addFile(QStringLiteral("f"), "new", 0600);
        destination.addFile(QStringLiteral("g"), "old", mode);
        destination.intercept = [refused](const QString &op, const QString &) {
            return refused && op == QLatin1String("setAttributes") ? Result(Error::PermissionDenied) : Result::success();
        };
        CopyAcrossOptions options;
        options.preserveMode = true;
        options.checkTarget = true;
        options.mode = RenameMode::Replace;
        QVERIFY(copyAcross(&source, QStringLiteral("f"), &destination, QStringLiteral("g"), options).ok());
        QCOMPARE(destination.fileData(QStringLiteral("g")), QByteArray("new"));
        QCOMPARE(destination.node(QStringLiteral("g")).mode, kept);
    }

    void copyAcrossLooksAtTheTargetBeforeItSends()
    {
        MemoryBackend source;
        MemoryBackend destination;
        source.addFile(QStringLiteral("f"), "data");
        destination.addFile(QStringLiteral("taken"), "old");
        destination.addDir(QStringLiteral("folder"));
        CopyAcrossOptions options;
        options.checkTarget = true;
        QCOMPARE(copyAcross(&source, QStringLiteral("f"), &destination, QStringLiteral("taken"), options).error(),
                 Error::AlreadyExists);
        options.mode = RenameMode::Replace;
        QCOMPARE(copyAcross(&source, QStringLiteral("f"), &destination, QStringLiteral("folder"), options).error(),
                 Error::AlreadyExists);
        destination.intercept = [](const QString &op, const QString &path) {
            return op == QLatin1String("stat") && path == QLatin1String("unknown") ? Result(Error::ConnectionLost)
                                                                                   : Result::success();
        };
        QCOMPARE(copyAcross(&source, QStringLiteral("f"), &destination, QStringLiteral("unknown"), options).error(),
                 Error::ConnectionLost);
        QCOMPARE(destination.log.filter(QStringLiteral("upload ")), QStringList());
        QVERIFY(copyAcross(&source, QStringLiteral("f"), &destination, QStringLiteral("taken"), options).ok());
        QCOMPARE(destination.fileData(QStringLiteral("taken")), QByteArray("data"));
    }

    void copyAcrossRecursiveGoesOnAndNamesWhatFailed()
    {
        MemoryBackend source;
        MemoryBackend destination;
        makeCopyTree(&source);
        source.addDir(QStringLiteral("src/a"));
        source.addFile(QStringLiteral("src/a/below"), "b");
        source.addDir(QStringLiteral("src/b"));
        source.addSpecial(QStringLiteral("src/0-fifo"));
        source.intercept = [](const QString &op, const QString &path) {
            if (op == QLatin1String("download") && path == QLatin1String("src/d1/b.bin"))
                return Result(Error::PermissionDenied, QStringLiteral("denied"));
            return op == QLatin1String("list") && path == QLatin1String("src/b") ? Result(Error::NotFound)
                                                                                 : Result::success();
        };
        destination.intercept = [](const QString &op, const QString &path) {
            return op == QLatin1String("makeDir") && path == QLatin1String("copy/a") ? Result(Error::InvalidName)
                                                                                     : Result::success();
        };
        QStringList failed;
        CopyAcrossOptions options;
        options.recursive = true;
        options.entryFailed = [&failed](const QString &path, const Result &result) {
            failed << path + QLatin1Char(' ') + errorName(result.error());
        };
        const Result r = copyAcross(&source, QStringLiteral("src"), &destination, QStringLiteral("copy"), options);
        QCOMPARE(r.message(),
                 QStringLiteral("3 items could not be fully copied; 1 item was skipped: a special file or a link that does "
                                "not lead to a file"));
        failed.sort();
        QCOMPARE(failed, QStringList({ QStringLiteral("src/a InvalidName"), QStringLiteral("src/b NotFound"),
                                       QStringLiteral("src/d1/b.bin PermissionDenied") }));
        QCOMPARE(errorName(r.error()), QStringLiteral("InvalidName"));
        QCOMPARE(destination.paths(), QStringList({ QStringLiteral("copy"), QStringLiteral("copy/b"),
                                                    QStringLiteral("copy/d1"), QStringLiteral("copy/d1/a.txt"),
                                                    QStringLiteral("copy/e"), QStringLiteral("copy/lnk"),
                                                    QStringLiteral("copy/top.txt") }));
    }

    void copyAcrossRecursiveReportsASingleFailure()
    {
        MemoryBackend source;
        MemoryBackend destination;
        makeCopyTree(&source);
        source.intercept = [](const QString &op, const QString &path) {
            return op == QLatin1String("stat") && path == QLatin1String("src/top.txt") ? Result(Error::NotFound)
                                                                                       : Result::success();
        };
        CopyAcrossOptions options;
        options.recursive = true;
        options.entryFailed = [](const QString &, const Result &) {};
        const Result r = copyAcross(&source, QStringLiteral("src"), &destination, QStringLiteral("copy"), options);
        QCOMPARE(r.error(), Error::NotFound);
        QCOMPARE(r.message(), QStringLiteral("1 item could not be fully copied"));
        QVERIFY(destination.exists(QStringLiteral("copy/d1/b.bin")));
    }

    void copyAcrossRecursiveStillEndsWhenNothingMoreCanWork_data()
    {
        QTest::addColumn<int>("error");
        QTest::addColumn<int>("told");
        QTest::newRow("canceled") << int(Error::Canceled) << 0;
        QTest::newRow("connection") << int(Error::ConnectionLost) << 1;
        QTest::newRow("network") << int(Error::NetworkUnreachable) << 1;
        QTest::newRow("timeout") << int(Error::Timeout) << 1;
        QTest::newRow("sign-in") << int(Error::AuthFailed) << 1;
        QTest::newRow("identity unknown") << int(Error::ServerIdentityUnknown) << 1;
        QTest::newRow("identity changed") << int(Error::ServerIdentityChanged) << 1;
        QTest::newRow("full") << int(Error::NoSpace) << 1;
        QTest::newRow("connections") << int(Error::TooManyConnections) << 1;
        QTest::newRow("rate") << int(Error::RateLimited) << 1;
    }

    void copyAcrossRecursiveStillEndsWhenNothingMoreCanWork()
    {
        QFETCH(int, error);
        QFETCH(int, told);
        MemoryBackend source;
        MemoryBackend destination;
        makeCopyTree(&source);
        source.intercept = [error](const QString &op, const QString &path) {
            return op == QLatin1String("download") && path == QLatin1String("src/d1/a.txt") ? Result(Error(error))
                                                                                            : Result::success();
        };
        int failures = 0;
        CopyAcrossOptions options;
        options.recursive = true;
        options.entryFailed = [&failures](const QString &, const Result &) { ++failures; };
        QCOMPARE(int(copyAcross(&source, QStringLiteral("src"), &destination, QStringLiteral("copy"), options).error()),
                 error);
        QCOMPARE(failures, told);
        QVERIFY(!destination.exists(QStringLiteral("copy/d1/b.bin")));
    }

    void copyAcrossRecursiveCopiesAFileThatChangedAfterTheListing()
    {
        MemoryBackend source;
        MemoryBackend destination;
        makeCopyTree(&source);
        source.intercept = [&source](const QString &op, const QString &path) {
            if (op == QLatin1String("download") && path == QLatin1String("src/d1/a.txt"))
                source.addFile(QStringLiteral("src/top.txt"), "one line more");
            return Result::success();
        };
        CopyAcrossOptions options;
        options.recursive = true;
        QVERIFY(copyAcross(&source, QStringLiteral("src"), &destination, QStringLiteral("copy"), options).ok());
        QCOMPARE(destination.fileData(QStringLiteral("copy/top.txt")), QByteArray("one line more"));
    }

    void copyAcrossRecursiveKeepsTheFailureOfALinkLookup_data()
    {
        QTest::addColumn<int>("error");
        QTest::addColumn<int>("result");
        QTest::newRow("connection") << int(Error::ConnectionLost) << int(Error::ConnectionLost);
        QTest::newRow("canceled") << int(Error::Canceled) << int(Error::Canceled);
        QTest::newRow("no access") << int(Error::PermissionDenied) << int(Error::Unsupported);
    }

    void copyAcrossRecursiveKeepsTheFailureOfALinkLookup()
    {
        QFETCH(int, error);
        QFETCH(int, result);
        MemoryBackend source;
        MemoryBackend destination;
        source.addDir(QStringLiteral("d"));
        source.addFile(QStringLiteral("f"), "contents");
        source.addSymlink(QStringLiteral("d/link"), QStringLiteral("../f"));
        source.intercept = [error](const QString &op, const QString &path) {
            return op == QLatin1String("stat") && path == QLatin1String("d/link") ? Result(Error(error))
                                                                                  : Result::success();
        };
        CopyAcrossOptions options;
        options.recursive = true;
        QCOMPARE(int(copyAcross(&source, QStringLiteral("d"), &destination, QStringLiteral("out"), options).error()),
                 result);
    }
};

QTEST_GUILESS_MAIN(TstOps)
#include "tst_ops.moc"
