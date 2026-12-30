// SPDX-License-Identifier: LGPL-2.1-or-later
#include "fakebackend.h"
#include "identity.h"
#include "transfer.h"
#include "waituntil.h"

#include <QtCore/QBuffer>
#include <QtCore/QTemporaryDir>
#include <QtConcurrent/QtConcurrentRun>
#include <QtTest/QtTest>

#include <algorithm>

#include <cerrno>
#include <cstring>
#include <functional>

#include <sys/inotify.h>
#include <unistd.h>

using namespace NetVfs;
using NetVfs::Test::FakeBackend;
using NetVfs::Test::FakeServer;

namespace {
class RecordingProgress : public Progress
{
public:
    void update(qint64 done, qint64) override { last = done; ++calls; }
    qint64 last = 0;
    int calls = 0;
};

class SequentialSource : public QIODevice
{
public:
    explicit SequentialSource(const QByteArray &data) : m_data(data) { open(QIODevice::ReadOnly); }
    bool isSequential() const override { return true; }

protected:
    qint64 readData(char *data, qint64 maxSize) override
    {
        const qint64 n = qMin<qint64>(maxSize, m_data.size() - m_pos);
        std::copy_n(m_data.constData() + m_pos, n, data);
        m_pos += n;
        return n;
    }
    qint64 writeData(const char *, qint64) override { return -1; }

private:
    QByteArray m_data;
    qint64 m_pos = 0;
};

class CancelingProgress : public Progress
{
public:
    void update(qint64 done, qint64) override { stop = stop || (stopsItself && done > 0); }
    bool canceled() const override { return stop; }
    bool stop = false;
    bool stopsItself = true;
};

class PipeCanceledWhileWaiting : public SequentialSource
{
public:
    PipeCanceledWhileWaiting(Backend *backend, CancelingProgress *progress)
        : SequentialSource("ne"), m_backend(backend), m_progress(progress) {}

protected:
    qint64 readData(char *data, qint64 maxSize) override
    {
        if (const qint64 n = SequentialSource::readData(data, maxSize); n > 0)
            return n;
        m_progress->stop = true;
        m_backend->cancel();
        return -1;
    }

private:
    Backend *m_backend;
    CancelingProgress *m_progress;
};

class CanceledWhileRemoving : public FakeBackend
{
public:
    Result removeFile(const QString &path) override
    {
        if (!m_done)
            cancel();
        m_done = true;
        return FakeBackend::removeFile(path);
    }

private:
    bool m_done = false;
};

class InterferingProgress : public Progress
{
public:
    explicit InterferingProgress(std::function<void()> act) : m_act(std::move(act)) {}
    void update(qint64, qint64) override
    {
        if (m_act)
            m_act();
        m_act = nullptr;
    }

private:
    std::function<void()> m_act;
};

class HalfMovingBackend : public FakeBackend
{
public:
    Result rename(const QString &, const QString &to, RenameMode) override
    {
        FakeServer::instance()->nodes.remove(to);
        return Result(Error::ProtocolError);
    }
};

const QDateTime OldTime = QDateTime::fromMSecsSinceEpoch(1700000000000, Qt::UTC);
const QDateTime NewTime = QDateTime::fromMSecsSinceEpoch(1700000500000, Qt::UTC);

QByteArray pattern(int size)
{
    QByteArray data(size, Qt::Uninitialized);
    for (int i = 0; i < size; ++i)
        data[i] = static_cast<char>(i * 31 + 7);
    return data;
}
}

class TestTransfer : public QObject
{
    Q_OBJECT

private:
    FakeServer *server = FakeServer::instance();
    QScopedPointer<FakeBackend> backend;

    void connectBackend()
    {
        backend.reset(new FakeBackend);
        QVERIFY(establish(backend.data(), ConnectionParams(), Credentials(QStringLiteral("user"), "secret")).ok());
        server->log.clear();
    }

    void addKnown(bool serverChecks, const QByteArray &data = "old")
    {
        if (serverChecks)
            server->capabilities.flags.insert(Capability::ConditionalReplace);
        server->capabilities.flags.insert(Capability::ETags);
        server->addFile(QStringLiteral("dir/f"), data, OldTime, 0640);
        server->nodes[QStringLiteral("dir/f")].etag = "\"old\"";
        server->log.clear();
    }

    Result replaceKnown(const QByteArray &data, Entry *written, Progress *progress = nullptr,
                        const Transfer::FileVersion &known = Transfer::FileVersion { QByteArray(), OldTime, 3 })
    {
        Transfer::TransferPolicy policy;
        policy.modified = NewTime;
        policy.onlyIf = known;
        policy.written = written;
        SequentialSource source(data);
        return Transfer::upload(backend.data(), &source, data.size(), QStringLiteral("dir/f"), progress, policy);
    }

    void addServerChecks()
    {
        QTest::addColumn<bool>("serverChecks");
        QTest::newRow("bridge looks") << false;
        QTest::newRow("server checks") << true;
    }

    QStringList inDir() const { return server->children(QStringLiteral("dir")); }

private slots:
    void init()
    {
        server->reset();
        connectBackend();
        server->addDir(QStringLiteral("dir"));
    }

    void partName() { QCOMPARE(Transfer::partName(QStringLiteral("a/b.tar")), QStringLiteral("a/b.tar.partial")); }

    void versionsMatchByEveryPartGiven_data()
    {
        QTest::addColumn<QByteArray>("etag");
        QTest::addColumn<QDateTime>("modified");
        QTest::addColumn<qint64>("size");
        QTest::addColumn<bool>("matches");
        QTest::newRow("all") << QByteArray("\"a\"") << OldTime << qint64(3) << true;
        QTest::newRow("etag") << QByteArray("\"a\"") << QDateTime() << qint64(-1) << true;
        QTest::newRow("weak etag") << QByteArray("W/\"a\"") << QDateTime() << qint64(-1) << true;
        QTest::newRow("date and size") << QByteArray() << OldTime << qint64(3) << true;
        QTest::newRow("another etag") << QByteArray("\"b\"") << OldTime << qint64(3) << false;
        QTest::newRow("another date") << QByteArray("\"a\"") << NewTime << qint64(3) << false;
        QTest::newRow("another size") << QByteArray("\"a\"") << OldTime << qint64(0) << false;
    }

    void versionsMatchByEveryPartGiven()
    {
        QFETCH(QByteArray, etag);
        QFETCH(QDateTime, modified);
        QFETCH(qint64, size);
        Entry entry;
        entry.modified = OldTime;
        entry.size = 3;
        const Transfer::FileVersion version { etag, modified, size };
        QVERIFY(!version.isEmpty());
        for (const QByteArray &now : { QByteArray("\"a\""), QByteArray("W/\"a\"") }) {
            entry.etag = now;
            QTEST(version.matches(entry), "matches");
        }
    }

    void aKnownVersionIsReplaced_data() { addServerChecks(); }

    void aKnownVersionIsReplaced()
    {
        QFETCH(bool, serverChecks);
        addKnown(serverChecks);
        Entry written;
        QVERIFY(replaceKnown("newer", &written, nullptr, { "\"old\"", OldTime, 3 }).ok());
        const FakeServer::Node now = server->node(QStringLiteral("dir/f"));
        QCOMPARE(now.data, QByteArray("newer"));
        QCOMPARE(now.mode, 0640);
        QCOMPARE(now.modified, NewTime);
        QCOMPARE(inDir(), QStringList({ QStringLiteral("f") }));
        QCOMPARE(written.size, qint64(5));
        QCOMPARE(written.modified, NewTime);
        QCOMPARE(written.etag, now.etag);
        QCOMPARE(server->log.filter(QStringLiteral("rename:")).size(), serverChecks ? 0 : 1);
        QCOMPARE(server->log.filter(QStringLiteral("replace:")).size(), serverChecks ? 1 : 0);
    }

    void aVersionWrittenWithoutADateHasWholeSeconds()
    {
        addKnown(true);
        SequentialSource source("newer");
        Transfer::TransferPolicy policy;
        policy.onlyIf.etag = "\"old\"";
        Entry written;
        policy.written = &written;
        QVERIFY(Transfer::upload(backend.data(), &source, 5, QStringLiteral("dir/f"), nullptr, policy).ok());
        QVERIFY(written.modified.isValid());
        QCOMPARE(written.modified.toMSecsSinceEpoch() % 1000, qint64(0));
        QCOMPARE(written.modified, server->node(QStringLiteral("dir/f")).modified);
    }

    void nothingIsSentForAnotherVersion_data()
    {
        QTest::addColumn<bool>("serverChecks");
        QTest::addColumn<QString>("now");
        QTest::addColumn<QString>("detail");
        for (const bool checks : { false, true }) {
            const QByteArray who = checks ? "server checks, " : "bridge looks, ";
            QTest::newRow((who + "changed").constData()) << checks << "file" << "changed";
            QTest::newRow((who + "folder").constData()) << checks << "folder" << "changed";
            QTest::newRow((who + "deleted").constData()) << checks << "nothing" << "deleted";
        }
    }

    void nothingIsSentForAnotherVersion()
    {
        QFETCH(bool, serverChecks);
        QFETCH(QString, now);
        addKnown(serverChecks, "changed");
        if (now != QLatin1String("file"))
            server->nodes.remove(QStringLiteral("dir/f"));
        if (now == QLatin1String("folder"))
            server->addDir(QStringLiteral("dir/f"));
        const QStringList before = inDir();
        Entry written;
        const Result r = replaceKnown("newer", &written);
        QCOMPARE(r.error(), Error::TargetChanged);
        QTEST(r.detail(), "detail");
        QCOMPARE(server->log, QStringList({ QStringLiteral("lstat:dir/f") }));
        QCOMPARE(inDir(), before);
        QCOMPARE(written.type, EntryType::Unknown);
    }

    void aLinkIsNotReplaced()
    {
        addKnown(false);
        server->capabilities.flags.remove(Capability::Symlinks);
        server->addSymlink(QStringLiteral("dir/link"), QStringLiteral("f"));
        SequentialSource source("newer");
        Transfer::TransferPolicy policy;
        policy.onlyIf.size = 3;
        QCOMPARE(Transfer::upload(backend.data(), &source, 5, QStringLiteral("dir/link"), nullptr, policy).error(),
                 Error::Unsupported);
        QCOMPARE(server->fileData(QStringLiteral("dir/f")), QByteArray("old"));
        QCOMPARE(server->node(QStringLiteral("dir/link")).type, EntryType::Symlink);
    }

    void theNewContentIsKeptWhenTheServerLosesTheOldInAFailedReplacement()
    {
        addKnown(false);
        backend.reset(new HalfMovingBackend);
        QVERIFY(establish(backend.data(), ConnectionParams(), Credentials(QStringLiteral("user"), "secret")).ok());
        Entry written;
        QCOMPARE(replaceKnown("newer", &written).error(), Error::ProtocolError);
        QCOMPARE(inDir(), QStringList({ QStringLiteral("f.partial") }));
        QCOMPARE(server->fileData(QStringLiteral("dir/f.partial")), QByteArray("newer"));
        QCOMPARE(written.size, qint64(5));
    }

    void nothingIsSentWhereAFileCannotBeReplacedInOneStep()
    {
        addKnown(false);
        server->capabilities.flags.remove(Capability::AtomicReplace);
        Entry written;
        QCOMPARE(replaceKnown("newer", &written).error(), Error::Unsupported);
        QCOMPARE(server->log, QStringList({ QStringLiteral("lstat:dir/f") }));
        QCOMPARE(server->fileData(QStringLiteral("dir/f")), QByteArray("old"));
        QCOMPARE(inDir(), QStringList({ QStringLiteral("f") }));
        QCOMPARE(written.type, EntryType::Unknown);
    }

    void aServerThatChecksItselfNeedsNoRenameInOneStep()
    {
        addKnown(true);
        server->capabilities.flags.remove(Capability::AtomicReplace);
        QVERIFY(replaceKnown("newer", nullptr).ok());
        QCOMPARE(server->fileData(QStringLiteral("dir/f")), QByteArray("newer"));
    }

    void aFileThatChangesDuringTheUploadStaysAsItIs_data()
    {
        QTest::addColumn<bool>("serverChecks");
        QTest::addColumn<bool>("deleted");
        QTest::newRow("bridge looks, changed") << false << false;
        QTest::newRow("bridge looks, deleted") << false << true;
        QTest::newRow("server checks, changed") << true << false;
        QTest::newRow("server checks, deleted") << true << true;
    }

    void aFileThatChangesDuringTheUploadStaysAsItIs()
    {
        QFETCH(bool, serverChecks);
        QFETCH(bool, deleted);
        addKnown(serverChecks);
        InterferingProgress progress([this, deleted]() {
            FakeServer::Node node = server->nodes.take(QStringLiteral("dir/f"));
            node.data = "theirs";
            node.etag = "\"theirs\"";
            if (!deleted)
                server->nodes.insert(QStringLiteral("dir/f"), node);
        });
        Entry written;
        const Result r = replaceKnown("newer", &written, &progress);
        QCOMPARE(r.error(), Error::TargetChanged);
        QCOMPARE(r.detail(), deleted ? QStringLiteral("deleted") : QStringLiteral("changed"));
        QCOMPARE(inDir(), deleted ? QStringList() : QStringList({ QStringLiteral("f") }));
        QCOMPARE(server->fileData(QStringLiteral("dir/f")), deleted ? QByteArray() : QByteArray("theirs"));
        QCOMPARE(written.type, EntryType::Unknown);
    }

    void aCutUploadLeavesTheOldVersion_data()
    {
        QTest::addColumn<bool>("serverChecks");
        QTest::addColumn<bool>("canceled");
        QTest::newRow("bridge looks, connection lost") << false << false;
        QTest::newRow("bridge looks, canceled") << false << true;
        QTest::newRow("server checks, connection lost") << true << false;
        QTest::newRow("server checks, canceled") << true << true;
    }

    void aCutUploadLeavesTheOldVersion()
    {
        QFETCH(bool, serverChecks);
        QFETCH(bool, canceled);
        addKnown(serverChecks);
        CancelingProgress stop;
        if (!canceled)
            server->failUploadAfterBytes = 1;
        Entry written;
        const Result r = replaceKnown(pattern(300 * 1024), &written, canceled ? &stop : nullptr);
        QCOMPARE(r.error(), canceled ? Error::Canceled : Error::ConnectionLost);
        QCOMPARE(server->fileData(QStringLiteral("dir/f")), QByteArray("old"));
        QCOMPARE(inDir(), QStringList({ QStringLiteral("f") }));
        QVERIFY(server->log.filter(QStringLiteral("rename:")).isEmpty());
        QCOMPARE(written.type, EntryType::Unknown);
    }

    void aCancelWhileThePipeIsEmptyLeavesNoPartialFile()
    {
        addKnown(false);
        CancelingProgress progress;
        progress.stopsItself = false;
        PipeCanceledWhileWaiting source(backend.data(), &progress);
        Transfer::TransferPolicy policy;
        policy.onlyIf.size = 3;
        QVERIFY(!Transfer::upload(backend.data(), &source, 5, QStringLiteral("dir/f"), &progress, policy).ok());
        QCOMPARE(server->fileData(QStringLiteral("dir/f")), QByteArray("old"));
        QCOMPARE(inDir(), QStringList({ QStringLiteral("f") }));
    }

    void aCancelDuringTheCleanUpLeavesNoPartialFile()
    {
        addKnown(false);
        CanceledWhileRemoving late;
        QVERIFY(establish(&late, ConnectionParams(), Credentials(QStringLiteral("user"), "secret")).ok());
        SequentialSource source("ne");
        Transfer::TransferPolicy policy;
        policy.onlyIf.size = 3;
        QCOMPARE(Transfer::upload(&late, &source, 5, QStringLiteral("dir/f"), nullptr, policy).error(),
                 Error::Internal);
        QCOMPARE(server->fileData(QStringLiteral("dir/f")), QByteArray("old"));
        QCOMPARE(inDir(), QStringList({ QStringLiteral("f") }));
    }

    void aLostAnswerStillTellsTheVersionWritten_data() { addServerChecks(); }

    void aLostAnswerStillTellsTheVersionWritten()
    {
        QFETCH(bool, serverChecks);
        addKnown(serverChecks);
        server->loseReplaceAnswer = true;
        Entry written;
        QCOMPARE(replaceKnown("newer", &written).error(), Error::ConnectionLost);
        QCOMPARE(server->fileData(QStringLiteral("dir/f")), QByteArray("newer"));
        QCOMPARE(written.type, EntryType::File);
        QCOMPARE(written.size, qint64(5));
        QCOMPARE(written.modified, NewTime);
        QCOMPARE(written.etag, QByteArray());
    }

    void aRefusedRenameLeavesTheOldVersion()
    {
        addKnown(false);
        server->failOps.insert(QStringLiteral("rename"), Result(Error::PermissionDenied));
        Entry written;
        QCOMPARE(replaceKnown("newer", &written).error(), Error::PermissionDenied);
        QCOMPARE(server->fileData(QStringLiteral("dir/f")), QByteArray("old"));
        QCOMPARE(inDir(), QStringList({ QStringLiteral("f") }));
        QCOMPARE(written.size, qint64(5));
    }

    void theEtagOfAVersionWrittenIsLeftOutWhenItMayBeSomeoneElses_data()
    {
        QTest::addColumn<bool>("serverChecks");
        QTest::addColumn<QByteArray>("theirs");
        QTest::newRow("bridge looks, unknown") << false << QByteArray();
        QTest::newRow("bridge looks, another size") << false << QByteArray("theirs");
        QTest::newRow("bridge looks, another date") << false << QByteArray("their");
        QTest::newRow("server checks, unknown") << true << QByteArray();
        QTest::newRow("server checks, another size") << true << QByteArray("theirs");
        QTest::newRow("server checks, another date") << true << QByteArray("their");
    }

    void theEtagOfAVersionWrittenIsLeftOutWhenItMayBeSomeoneElses()
    {
        QFETCH(bool, serverChecks);
        QFETCH(QByteArray, theirs);
        addKnown(serverChecks);
        if (theirs.isEmpty()) {
            server->failOps.insert(QStringLiteral("stat:dir/f"), Result(Error::Timeout));
        } else {
            server->afterReplace = [this, theirs] {
                FakeServer::Node &node = server->nodes[QStringLiteral("dir/f")];
                node.data = theirs;
                node.modified = theirs.size() == 5 ? OldTime : NewTime;
                node.etag = "\"theirs\"";
            };
        }
        Entry written;
        QVERIFY(replaceKnown("newer", &written).ok());
        QCOMPARE(written.etag, QByteArray());
        QCOMPARE(written.size, qint64(5));
        QCOMPARE(written.modified, NewTime);
    }

    void uploadViaPartAndRename()
    {
        QByteArray data = pattern(300 * 1024);
        QBuffer buffer(&data);
        buffer.open(QIODevice::ReadOnly);
        RecordingProgress progress;
        QVERIFY(Transfer::upload(backend.data(), &buffer, data.size(), QStringLiteral("dir/b.tar"), &progress).ok());
        QCOMPARE(server->fileData(QStringLiteral("dir/b.tar")), data);
        QVERIFY(!server->exists(QStringLiteral("dir/b.tar.partial")));
        QCOMPARE(progress.last, qint64(data.size()));
        QVERIFY(progress.calls > 1);
        const QStringList expected = {
            QStringLiteral("spaceInfo:dir"), QStringLiteral("upload:dir/b.tar.partial"),
            QStringLiteral("stat:dir/b.tar.partial"), QStringLiteral("rename:dir/b.tar.partial->dir/b.tar:replace"),
        };
        QCOMPARE(server->log, expected);
    }

    void uploadLeavesAnExistingPartialFileAlone()
    {
        server->addFile(QStringLiteral("dir/b.tar.partial"), "someone else's");
        QByteArray data = pattern(1000);
        QBuffer buffer(&data);
        buffer.open(QIODevice::ReadOnly);
        QVERIFY(Transfer::upload(backend.data(), &buffer, data.size(), QStringLiteral("dir/b.tar")).ok());
        QCOMPARE(server->fileData(QStringLiteral("dir/b.tar")), data);
        QCOMPARE(server->fileData(QStringLiteral("dir/b.tar.partial")), QByteArray("someone else's"));
        const QStringList uploads = server->log.filter(QStringLiteral("upload:"));
        QCOMPARE(uploads.size(), 2);
        QCOMPARE(uploads.at(0), QStringLiteral("upload:dir/b.tar.partial"));
        QVERIFY2(QRegularExpression(QStringLiteral("^upload:dir/b\\.tar\\.[0-9a-f]{8}\\.partial$")).match(uploads.at(1)).hasMatch(),
                 qPrintable(uploads.at(1)));
        const QString unique = uploads.at(1).mid(int(sizeof("upload:") - 1));
        QVERIFY(!server->exists(unique));

        server->failUploadAfterBytes = 10;
        buffer.seek(0);
        QCOMPARE(Transfer::upload(backend.data(), &buffer, data.size(), QStringLiteral("dir/c.tar")).error(),
                 Error::ConnectionLost);
        server->addFile(QStringLiteral("dir/c.tar.partial"), "kept");
        server->failUploadAfterBytes = 10;
        buffer.seek(0);
        QCOMPARE(Transfer::upload(backend.data(), &buffer, data.size(), QStringLiteral("dir/c.tar")).error(),
                 Error::ConnectionLost);
        QCOMPARE(server->fileData(QStringLiteral("dir/c.tar.partial")), QByteArray("kept"));
        QCOMPARE(server->log.filter(QRegularExpression(QStringLiteral("^removeFile:dir/c\\.tar\\.[0-9a-f]{8}\\.partial$"))).size(), 1);

        server->log.clear();
        server->failOps.insert(QStringLiteral("upload:dir/c.tar.partial"), Result(Error::AlreadyExists));
        server->failOps.insert(QStringLiteral("upload"), Result(Error::AlreadyExists));
        buffer.seek(0);
        QCOMPARE(Transfer::upload(backend.data(), &buffer, data.size(), QStringLiteral("dir/c.tar")).error(),
                 Error::AlreadyExists);
        QCOMPARE(server->log.filter(QStringLiteral("upload:")).size(), 2);
        QVERIFY(server->log.filter(QStringLiteral("removeFile:")).isEmpty());
    }

    void canceledBeforeOpenLeavesExistingPartAlone()
    {
        server->addFile(QStringLiteral("dir/b.partial"), "keep");
        server->failOps.insert(QStringLiteral("upload:dir/b.partial"), Result(Error::Canceled));
        QBuffer source;
        QVERIFY(source.open(QIODevice::ReadOnly));
        QCOMPARE(Transfer::upload(backend.data(), &source, 0, QStringLiteral("dir/b")).error(), Error::Canceled);
        QCOMPARE(server->fileData(QStringLiteral("dir/b.partial")), QByteArray("keep"));
        QVERIFY(server->log.filter(QStringLiteral("removeFile:")).isEmpty());
    }

    void partTakenBySomeoneElseDuringTheUploadIsKept()
    {
        server->failUploadAfterBytes = 1;
        server->uploadFailure = Error::AlreadyExists;
        QByteArray data = pattern(1000);
        QBuffer buffer(&data);
        QVERIFY(buffer.open(QIODevice::ReadOnly));
        QCOMPARE(Transfer::upload(backend.data(), &buffer, data.size(), QStringLiteral("dir/b")).error(),
                 Error::AlreadyExists);
        QVERIFY(server->exists(QStringLiteral("dir/b.partial")));
        QVERIFY(server->log.filter(QStringLiteral("removeFile:")).isEmpty());
    }

    void longNamesUseShortTemporaryFiles()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        const QString name(125, QChar(0x00e4));
        const QString remote = QStringLiteral("dir/") + name;
        QByteArray data("payload");
        QBuffer source(&data);
        QVERIFY(source.open(QIODevice::ReadOnly));
        QVERIFY(Transfer::upload(backend.data(), &source, data.size(), remote).ok());
        QCOMPARE(server->fileData(remote), data);
        const QString part = server->log.filter(QStringLiteral("upload:dir/")).value(0).mid(11);
        QVERIFY(part.endsWith(QStringLiteral(".partial")));
        QVERIFY(part.toUtf8().size() <= 255);
        const QString local = dir.filePath(name);
        QVERIFY(Transfer::downloadFile(backend.data(), remote, local).ok());
        QFile result(local);
        QVERIFY(result.open(QIODevice::ReadOnly));
        QCOMPARE(result.readAll(), data);
    }

    void noSpaceBeforeTransfer()
    {
        server->freeBytes = 10;
        QByteArray data = pattern(11);
        QBuffer buffer(&data);
        buffer.open(QIODevice::ReadOnly);
        const Result r = Transfer::upload(backend.data(), &buffer, data.size(), QStringLiteral("dir/b"));
        QCOMPARE(r.error(), Error::NoSpace);
        QCOMPARE(server->log, QStringList({ QStringLiteral("spaceInfo:dir") }));
    }

    void freeSpaceUnsupportedOrFailingIsNotFatal_data()
    {
        QTest::addColumn<int>("error");
        QTest::newRow("unsupported") << static_cast<int>(Error::Unsupported);
        QTest::newRow("protocol") << static_cast<int>(Error::ProtocolError);
    }

    void freeSpaceUnsupportedOrFailingIsNotFatal()
    {
        QFETCH(int, error);
        server->failOps.insert(QStringLiteral("spaceInfo"), Result(static_cast<Error>(error)));
        QByteArray data = pattern(10);
        QBuffer buffer(&data);
        buffer.open(QIODevice::ReadOnly);
        QVERIFY(Transfer::upload(backend.data(), &buffer, data.size(), QStringLiteral("dir/b")).ok());
        QCOMPARE(server->fileData(QStringLiteral("dir/b")), data);
    }

    void unknownSizeSkipsFreeSpace()
    {
        QByteArray data = pattern(10);
        QBuffer buffer(&data);
        buffer.open(QIODevice::ReadOnly);
        QVERIFY(Transfer::upload(backend.data(), &buffer, -1, QStringLiteral("dir/b")).ok());
        QVERIFY(!server->log.contains(QStringLiteral("spaceInfo:dir")));
    }

    void canceledFreeSpaceStops()
    {
        server->failOps.insert(QStringLiteral("spaceInfo"), Result(Error::Canceled));
        QByteArray data = pattern(10);
        QBuffer buffer(&data);
        buffer.open(QIODevice::ReadOnly);
        QCOMPARE(Transfer::upload(backend.data(), &buffer, 10, QStringLiteral("dir/b")).error(), Error::Canceled);
        QCOMPARE(server->log.size(), 1);
    }

    void failedUploadRemovesPart()
    {
        server->failUploadAfterBytes = 64 * 1024;
        QByteArray data = pattern(200 * 1024);
        QBuffer buffer(&data);
        buffer.open(QIODevice::ReadOnly);
        QCOMPARE(Transfer::upload(backend.data(), &buffer, data.size(), QStringLiteral("dir/b")).error(),
                 Error::ConnectionLost);
        QVERIFY(!server->exists(QStringLiteral("dir/b")));
        QVERIFY(!server->exists(QStringLiteral("dir/b.partial")));
        QVERIFY(server->log.contains(QStringLiteral("removeFile:dir/b.partial")));
    }

    void sizeMismatchFails()
    {
        server->reportSizeMismatch = true;
        QByteArray data = pattern(100);
        QBuffer buffer(&data);
        buffer.open(QIODevice::ReadOnly);
        QCOMPARE(Transfer::upload(backend.data(), &buffer, data.size(), QStringLiteral("dir/b")).error(),
                 Error::ProtocolError);
        QVERIFY(!server->exists(QStringLiteral("dir/b")));
        QVERIFY(!server->exists(QStringLiteral("dir/b.partial")));
    }

    void shortSourceFails()
    {
        QByteArray data = pattern(100);
        QBuffer buffer(&data);
        buffer.open(QIODevice::ReadOnly);
        QCOMPARE(Transfer::upload(backend.data(), &buffer, 200, QStringLiteral("dir/b")).error(), Error::Internal);
        QVERIFY(!server->exists(QStringLiteral("dir/b.partial")));
    }

    void renameFailureRemovesPart()
    {
        server->failOps.insert(QStringLiteral("rename"), Result(Error::PermissionDenied));
        QByteArray data = pattern(100);
        QBuffer buffer(&data);
        buffer.open(QIODevice::ReadOnly);
        QCOMPARE(Transfer::upload(backend.data(), &buffer, data.size(), QStringLiteral("dir/b")).error(),
                 Error::PermissionDenied);
        QVERIFY(!server->exists(QStringLiteral("dir/b.partial")));
    }

    void cleanupFailureIsTolerated()
    {
        server->failOps.insert(QStringLiteral("rename"), Result(Error::PermissionDenied));
        server->failOps.insert(QStringLiteral("removeFile"), Result(Error::PermissionDenied, QStringLiteral("dir/b.partial")));
        QByteArray data = pattern(100);
        QBuffer buffer(&data);
        buffer.open(QIODevice::ReadOnly);
        QTest::ignoreMessage(QtWarningMsg, QRegularExpression(QStringLiteral("^Could not remove partial file \"PermissionDenied\"$")));
        QCOMPARE(Transfer::upload(backend.data(), &buffer, data.size(), QStringLiteral("dir/b")).error(),
                 Error::PermissionDenied);
    }

    void rejectsBadTargets()
    {
        QBuffer buffer;
        buffer.open(QIODevice::ReadOnly);
        QVERIFY(!Transfer::upload(backend.data(), &buffer, 0, QStringLiteral("../b")).ok());
        QCOMPARE(Transfer::upload(backend.data(), &buffer, 0, QString()).error(), Error::Internal);
        QVERIFY(server->log.isEmpty());
    }

    void cancelFromOtherThread()
    {
        server->chunkDelayMs = 20;
        QByteArray data = pattern(4 * 1024 * 1024);
        QBuffer buffer(&data);
        buffer.open(QIODevice::ReadOnly);
        QElapsedTimer timer;
        timer.start();
        QFuture<Result> future = QtConcurrent::run([&]() {
            return Transfer::upload(backend.data(), &buffer, data.size(), QStringLiteral("dir/b"));
        });
        QVERIFY(TestWait::waitUntil([this]() {
            QMutexLocker lock(&server->mutex);
            return std::any_of(server->log.cbegin(), server->log.cend(),
                               [](const QString &entry) { return entry.startsWith(QStringLiteral("upload:")); });
        }));
        backend->cancel();
        future.waitForFinished();
        QCOMPARE(future.result().error(), Error::Canceled);
        QVERIFY(timer.elapsed() < 2000);
        QVERIFY(!server->exists(QStringLiteral("dir/b")));
        QVERIFY(!server->exists(QStringLiteral("dir/b.partial")));
    }

    void uploadFile()
    {
        QTemporaryDir dir;
        const QString local = dir.filePath(QStringLiteral("x.tar"));
        QFile file(local);
        QVERIFY(file.open(QIODevice::WriteOnly));
        file.write(pattern(1000));
        file.close();
        QVERIFY(Transfer::uploadFile(backend.data(), local, QStringLiteral("dir/x.tar")).ok());
        QCOMPARE(server->fileData(QStringLiteral("dir/x.tar")), pattern(1000));
        QCOMPARE(Transfer::uploadFile(backend.data(), dir.filePath(QStringLiteral("missing")), QStringLiteral("dir/y")).error(),
                 Error::NotFound);
    }

    void downloadFile()
    {
        QTemporaryDir dir;
        const QString local = dir.filePath(QStringLiteral("restore.tar"));
        QFile old(local);
        QVERIFY(old.open(QIODevice::WriteOnly));
        old.write("old content");
        old.close();
        server->addFile(QStringLiteral("dir/b.tar"), pattern(500 * 1024));
        RecordingProgress progress;
        QVERIFY(Transfer::downloadFile(backend.data(), QStringLiteral("dir/b.tar"), local, &progress).ok());
        QFile file(local);
        QVERIFY(file.open(QIODevice::ReadOnly));
        QCOMPARE(file.readAll(), pattern(500 * 1024));
        QVERIFY(!QFile::exists(local + QStringLiteral(".partial")));
        QCOMPARE(progress.last, qint64(500 * 1024));
    }

    void downloadReplacesAnExistingFileWithoutDeletingItFirst()
    {
        QTemporaryDir dir;
        const QString local = dir.filePath(QStringLiteral("restore.tar"));
        QFile old(local);
        QVERIFY(old.open(QIODevice::WriteOnly));
        old.write("old content");
        old.close();
        server->addFile(QStringLiteral("dir/b.tar"), pattern(10));
        const int watch = ::inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
        QVERIFY(watch >= 0);
        QVERIFY(::inotify_add_watch(watch, QFile::encodeName(dir.path()).constData(), IN_DELETE | IN_MOVED_TO) >= 0);

        QVERIFY(Transfer::downloadFile(backend.data(), QStringLiteral("dir/b.tar"), local).ok());

        QStringList events;
        alignas(inotify_event) char buffer[4096];
        const ssize_t got = ::read(watch, buffer, sizeof buffer);
        ::close(watch);
        for (ssize_t at = 0; at < got;) {
            const auto *event = reinterpret_cast<const inotify_event *>(buffer + at);
            events << QStringLiteral("%1 %2").arg(event->mask & IN_DELETE ? "delete" : "moved-to",
                                                  QFile::decodeName(event->name));
            at += ssize_t(sizeof(inotify_event)) + event->len;
        }
        QCOMPARE(events, QStringList() << QStringLiteral("moved-to restore.tar"));
        QFile file(local);
        QVERIFY(file.open(QIODevice::ReadOnly));
        QCOMPARE(file.readAll(), pattern(10));
    }

    void downloadNamesTheFinalFileOnlyWhenComplete()
    {
        QTemporaryDir dir;
        const QString local = dir.filePath(QStringLiteral("restore.tar"));
        server->addFile(QStringLiteral("dir/b.tar"), pattern(10));
        const int watch = ::inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
        QVERIFY(watch >= 0);
        QVERIFY(::inotify_add_watch(watch, QFile::encodeName(dir.path()).constData(), IN_CREATE | IN_MOVED_TO) >= 0);

        QVERIFY(Transfer::downloadFile(backend.data(), QStringLiteral("dir/b.tar"), local).ok());

        QStringList events;
        alignas(inotify_event) char buffer[4096];
        const ssize_t got = ::read(watch, buffer, sizeof buffer);
        ::close(watch);
        for (ssize_t at = 0; at < got;) {
            const auto *event = reinterpret_cast<const inotify_event *>(buffer + at);
            events << QStringLiteral("%1 %2").arg(event->mask & IN_CREATE ? "create" : "moved-to",
                                                  QFile::decodeName(event->name));
            at += ssize_t(sizeof(inotify_event)) + event->len;
        }
        QCOMPARE(events, QStringList({ QStringLiteral("create restore.tar.partial"),
                                       QStringLiteral("moved-to restore.tar") }));
    }

    void downloadLeavesAnExistingPartialFileAlone()
    {
        QTemporaryDir dir;
        const QString local = dir.filePath(QStringLiteral("restore.tar"));
        QFile mine(Transfer::partName(local));
        QVERIFY(mine.open(QIODevice::WriteOnly));
        mine.write("mine");
        mine.close();
        server->addFile(QStringLiteral("dir/b.tar"), pattern(10));
        QVERIFY(Transfer::downloadFile(backend.data(), QStringLiteral("dir/b.tar"), local).ok());
        QFile file(local);
        QVERIFY(file.open(QIODevice::ReadOnly));
        QCOMPARE(file.readAll(), pattern(10));
        file.close();

        server->failOps.insert(QStringLiteral("download"), Result(Error::Timeout));
        QCOMPARE(Transfer::downloadFile(backend.data(), QStringLiteral("dir/b.tar"), local).error(), Error::Timeout);
        QVERIFY(mine.open(QIODevice::ReadOnly));
        QCOMPARE(mine.readAll(), QByteArray("mine"));
        QCOMPARE(QDir(dir.path()).entryList(QDir::Files | QDir::Hidden),
                 QStringList({ QStringLiteral("restore.tar"), QStringLiteral("restore.tar.partial") }));
    }

    void downloadNeverWritesThroughALinkNamedLikeItsPartialFile()
    {
        QTemporaryDir dir;
        const QString local = dir.filePath(QStringLiteral("restore.tar"));
        const QString elsewhere = dir.filePath(QStringLiteral("elsewhere"));
        QFile kept(elsewhere);
        QVERIFY(kept.open(QIODevice::WriteOnly));
        kept.write("kept");
        kept.close();
        QVERIFY(QFile::link(elsewhere, Transfer::partName(local)));
        server->addFile(QStringLiteral("dir/b.tar"), pattern(10));
        QVERIFY(Transfer::downloadFile(backend.data(), QStringLiteral("dir/b.tar"), local).ok());
        QVERIFY(kept.open(QIODevice::ReadOnly));
        QCOMPARE(kept.readAll(), QByteArray("kept"));
        QVERIFY(QFileInfo(Transfer::partName(local)).isSymLink());
        QFile file(local);
        QVERIFY(file.open(QIODevice::ReadOnly));
        QCOMPARE(file.readAll(), pattern(10));
    }

    void downloadFailures()
    {
        QTemporaryDir dir;
        const QString local = dir.filePath(QStringLiteral("r.tar"));
        QCOMPARE(Transfer::downloadFile(backend.data(), QStringLiteral("dir/missing"), local).error(), Error::NotFound);
        QCOMPARE(Transfer::downloadFile(backend.data(), QStringLiteral("dir"), local).error(), Error::IsADirectory);
        QVERIFY(!Transfer::downloadFile(backend.data(), QStringLiteral("../x"), local).ok());

        server->addFile(QStringLiteral("dir/b.tar"), pattern(10));
        QCOMPARE(Transfer::downloadFile(backend.data(), QStringLiteral("dir/b.tar"),
                                        dir.filePath(QStringLiteral("no/such/dir/r.tar"))).error(),
                 Error::PermissionDenied);

        const QString folder = dir.filePath(QStringLiteral("taken"));
        QVERIFY(QDir().mkpath(folder + QStringLiteral("/inside")));
        const Result renameFailed = Transfer::downloadFile(backend.data(), QStringLiteral("dir/b.tar"), folder);
        QCOMPARE(renameFailed.error(), Error::PermissionDenied);
        QVERIFY2(renameFailed.message().endsWith(QString::fromLocal8Bit(std::strerror(EISDIR))),
                 qPrintable(renameFailed.message()));
        QVERIFY(QFileInfo(folder + QStringLiteral("/inside")).isDir());
        QVERIFY(!QFile::exists(folder + QStringLiteral(".partial")));

        server->failOps.insert(QStringLiteral("download"), Result(Error::Timeout));
        QCOMPARE(Transfer::downloadFile(backend.data(), QStringLiteral("dir/b.tar"), local).error(), Error::Timeout);
        QVERIFY(!QFile::exists(local));
        QVERIFY(!QFile::exists(local + QStringLiteral(".partial")));
    }

    void removeStaleParts()
    {
        const QDateTime now = QDateTime::currentDateTimeUtc();
        server->addFile(QStringLiteral("dir/old.tar.partial"), "x", now.addSecs(-25 * 3600));
        server->addFile(QStringLiteral("dir/new.tar.partial"), "x", now.addSecs(-3600));
        server->addFile(QStringLiteral("dir/old.tar"), "x", now.addSecs(-48 * 3600));
        server->addFile(QStringLiteral("dir/undated.partial"), "x", QDateTime());
        server->addDir(QStringLiteral("dir/sub.partial"));
        QVERIFY(Transfer::removeStaleParts(backend.data(), QStringLiteral("dir"), now).ok());
        QVERIFY(!server->exists(QStringLiteral("dir/old.tar.partial")));
        QVERIFY(server->exists(QStringLiteral("dir/new.tar.partial")));
        QVERIFY(server->exists(QStringLiteral("dir/old.tar")));
        QVERIFY(server->exists(QStringLiteral("dir/undated.partial")));
        QVERIFY(server->exists(QStringLiteral("dir/sub.partial")));

        QVERIFY(Transfer::removeStaleParts(backend.data(), QStringLiteral("missing"), now).ok());
        server->failOps.insert(QStringLiteral("list"), Result(Error::PermissionDenied));
        QCOMPARE(Transfer::removeStaleParts(backend.data(), QStringLiteral("dir"), now).error(), Error::PermissionDenied);

        server->addFile(QStringLiteral("dir/a.partial"), "x", now.addSecs(-30 * 3600));
        server->failOps.insert(QStringLiteral("removeFile"), Result(Error::PermissionDenied, QStringLiteral("dir/a.partial")));
        QTest::ignoreMessage(QtWarningMsg,
                             QRegularExpression(QStringLiteral("^Could not remove stale partial file \"PermissionDenied\"$")));
        QVERIFY(Transfer::removeStaleParts(backend.data(), QStringLiteral("dir"), now).ok());
        server->failOps.insert(QStringLiteral("removeFile"), Result(Error::Canceled));
        QCOMPARE(Transfer::removeStaleParts(backend.data(), QStringLiteral("dir"), now).error(), Error::Canceled);
    }


    void defaultPolicyCreatesPrivateFiles()
    {
        QCOMPARE(Transfer::TransferPolicy().createMode, 0600);
        QCOMPARE(Transfer::TransferPolicy().commitMode, RenameMode::Replace);
        QVERIFY(Transfer::TransferPolicy().useTempName);
        QVERIFY(Transfer::TransferPolicy().verifySize);
        QVERIFY(!Transfer::TransferPolicy().resume);
        QByteArray data = pattern(10);
        QBuffer buffer(&data);
        buffer.open(QIODevice::ReadOnly);
        QVERIFY(Transfer::upload(backend.data(), &buffer, data.size(), QStringLiteral("dir/b")).ok());
        QCOMPARE(server->node(QStringLiteral("dir/b")).mode, 0600);
    }

    void createModes_data()
    {
        QTest::addColumn<int>("createMode");
        QTest::addColumn<int>("expected");
        QTest::newRow("backend default") << -1 << static_cast<int>(FakeServer::DefaultFileMode);
        QTest::newRow("explicit") << 0640 << 0640;
    }

    void createModes()
    {
        QFETCH(int, createMode);
        QFETCH(int, expected);
        Transfer::TransferPolicy policy;
        policy.createMode = createMode;
        QByteArray data = pattern(10);
        QBuffer buffer(&data);
        buffer.open(QIODevice::ReadOnly);
        QVERIFY(Transfer::upload(backend.data(), &buffer, data.size(), QStringLiteral("dir/b"), nullptr, policy).ok());
        QCOMPARE(server->node(QStringLiteral("dir/b")).mode, expected);
    }

    void noTempName()
    {
        server->addFile(QStringLiteral("dir/b"), "old");
        Transfer::TransferPolicy policy;
        policy.useTempName = false;
        QByteArray data = pattern(100);
        QBuffer buffer(&data);
        buffer.open(QIODevice::ReadOnly);
        QVERIFY(Transfer::upload(backend.data(), &buffer, data.size(), QStringLiteral("dir/b"), nullptr, policy).ok());
        QCOMPARE(server->fileData(QStringLiteral("dir/b")), data);
        QCOMPARE(server->log, QStringList({ QStringLiteral("spaceInfo:dir"), QStringLiteral("upload:dir/b"),
                                            QStringLiteral("stat:dir/b") }));
    }

    void noTempNameNoReplaceCreatesNew()
    {
        server->addFile(QStringLiteral("dir/b"), "old");
        Transfer::TransferPolicy policy;
        policy.useTempName = false;
        policy.commitMode = RenameMode::NoReplace;
        QByteArray data = pattern(100);
        QBuffer buffer(&data);
        buffer.open(QIODevice::ReadOnly);
        QCOMPARE(Transfer::upload(backend.data(), &buffer, data.size(), QStringLiteral("dir/b"), nullptr, policy).error(),
                 Error::AlreadyExists);
        QCOMPARE(server->fileData(QStringLiteral("dir/b")), QByteArray("old"));
        buffer.seek(0);
        QVERIFY(Transfer::upload(backend.data(), &buffer, data.size(), QStringLiteral("dir/c"), nullptr, policy).ok());
        QCOMPARE(server->fileData(QStringLiteral("dir/c")), data);
    }

    void noReplaceCommit()
    {
        server->addFile(QStringLiteral("dir/b"), "old");
        Transfer::TransferPolicy policy;
        policy.commitMode = RenameMode::NoReplace;
        QByteArray data = pattern(100);
        QBuffer buffer(&data);
        buffer.open(QIODevice::ReadOnly);
        QCOMPARE(Transfer::upload(backend.data(), &buffer, data.size(), QStringLiteral("dir/b"), nullptr, policy).error(),
                 Error::AlreadyExists);
        QCOMPARE(server->fileData(QStringLiteral("dir/b")), QByteArray("old"));
        QVERIFY(!server->exists(QStringLiteral("dir/b.partial")));
        QVERIFY(server->log.contains(QStringLiteral("rename:dir/b.partial->dir/b")));

        buffer.seek(0);
        server->log.clear();
        QVERIFY(Transfer::upload(backend.data(), &buffer, data.size(), QStringLiteral("dir/new"), nullptr, policy).ok());
        QCOMPARE(server->fileData(QStringLiteral("dir/new")), data);
        QVERIFY(server->log.contains(QStringLiteral("rename:dir/new.partial->dir/new")));
    }

    void replaceCommitReplaces()
    {
        server->addFile(QStringLiteral("dir/b"), "old");
        QByteArray data = pattern(100);
        QBuffer buffer(&data);
        buffer.open(QIODevice::ReadOnly);
        QVERIFY(Transfer::upload(backend.data(), &buffer, data.size(), QStringLiteral("dir/b")).ok());
        QCOMPARE(server->fileData(QStringLiteral("dir/b")), data);
    }

    void customTempNameAndOptions()
    {
        Transfer::TransferPolicy policy;
        policy.tempName = QStringLiteral(".b.uploading");
        policy.verifySize = false;
        policy.modified = QDateTime(QDate(2020, 5, 6), QTime(7, 8, 9), Qt::UTC);
        QByteArray data = pattern(100);
        QBuffer buffer(&data);
        buffer.open(QIODevice::ReadOnly);
        QVERIFY(Transfer::upload(backend.data(), &buffer, data.size(), QStringLiteral("dir/b"), nullptr, policy).ok());
        QCOMPARE(server->log, QStringList({ QStringLiteral("spaceInfo:dir"), QStringLiteral("upload:dir/.b.uploading"),
                                            QStringLiteral("rename:dir/.b.uploading->dir/b:replace") }));
        QCOMPARE(server->node(QStringLiteral("dir/b")).modified, policy.modified);
    }

    void progressCancelStopsUpload()
    {
        QByteArray data = pattern(300 * 1024);
        QBuffer buffer(&data);
        buffer.open(QIODevice::ReadOnly);
        CancelingProgress progress;
        QCOMPARE(Transfer::upload(backend.data(), &buffer, data.size(), QStringLiteral("dir/b"), &progress).error(),
                 Error::Canceled);
        QVERIFY(!server->exists(QStringLiteral("dir/b")));
        QVERIFY(!server->exists(QStringLiteral("dir/b.partial")));
    }

    void resumeAtCorrectOffset_data()
    {
        QTest::addColumn<bool>("sequential");
        QTest::newRow("seekable") << false;
        QTest::newRow("sequential") << true;
    }

    void resumeAtCorrectOffset()
    {
        QFETCH(bool, sequential);
        const QByteArray data = pattern(300 * 1024);
        const int done = 100 * 1024 + 17;
        server->addFile(QStringLiteral("dir/b.partial"), data.left(done));
        Transfer::TransferPolicy policy;
        policy.resume = true;
        policy.resumeOffset = done;
        QByteArray copy = data;
        QBuffer buffer(&copy);
        buffer.open(QIODevice::ReadOnly);
        SequentialSource stream(data);
        QIODevice *source = sequential ? static_cast<QIODevice *>(&stream) : &buffer;
        RecordingProgress progress;
        const Result r = Transfer::upload(backend.data(), source, data.size(), QStringLiteral("dir/b"), &progress, policy);
        QVERIFY2(r.ok(), qPrintable(r.toString()));
        QCOMPARE(server->fileData(QStringLiteral("dir/b")), data);
        QVERIFY(!server->exists(QStringLiteral("dir/b.partial")));
        QCOMPARE(progress.last, qint64(data.size()));
        QVERIFY(server->log.contains(QStringLiteral("openWrite:dir/b.partial")));
        QVERIFY(!server->log.contains(QStringLiteral("upload:dir/b.partial")));
        QVERIFY(server->log.contains(QStringLiteral("rename:dir/b.partial->dir/b:replace")));
    }

    void resumeAtWrongOffset()
    {
        const QByteArray data = pattern(1000);
        server->addFile(QStringLiteral("dir/b.partial"), data.left(400));
        Transfer::TransferPolicy policy;
        policy.resume = true;
        policy.resumeOffset = 500;
        QByteArray copy = data;
        QBuffer buffer(&copy);
        buffer.open(QIODevice::ReadOnly);
        const Result r = Transfer::upload(backend.data(), &buffer, data.size(), QStringLiteral("dir/b"), nullptr, policy);
        QCOMPARE(r.error(), Error::ProtocolError);
        QVERIFY(r.message().contains(QStringLiteral("400")));
        QCOMPARE(server->fileData(QStringLiteral("dir/b.partial")), data.left(400));
        QVERIFY(!server->exists(QStringLiteral("dir/b")));
        QVERIFY(!server->log.contains(QStringLiteral("openWrite:dir/b.partial")));

        policy.resumeOffset = 300;
        QCOMPARE(Transfer::upload(backend.data(), &buffer, data.size(), QStringLiteral("dir/b"), nullptr, policy).error(),
                 Error::ProtocolError);
        QCOMPARE(server->fileData(QStringLiteral("dir/b.partial")), data.left(400));
    }

    void resumeKeepsTempOnFailure()
    {
        const QByteArray data = pattern(300 * 1024);
        server->addFile(QStringLiteral("dir/b.partial"), data.left(1000));
        server->failOps.insert(QStringLiteral("write"), Result(Error::ConnectionLost));
        Transfer::TransferPolicy policy;
        policy.resume = true;
        policy.resumeOffset = 1000;
        QByteArray copy = data;
        QBuffer buffer(&copy);
        buffer.open(QIODevice::ReadOnly);
        QCOMPARE(Transfer::upload(backend.data(), &buffer, data.size(), QStringLiteral("dir/b"), nullptr, policy).error(),
                 Error::ConnectionLost);
        QVERIFY(server->exists(QStringLiteral("dir/b.partial")));
        QVERIFY(!server->exists(QStringLiteral("dir/b")));
        QVERIFY(server->log.contains(QStringLiteral("abort:dir/b.partial")));
        QVERIFY(!server->log.contains(QStringLiteral("removeFile:dir/b.partial")));

        buffer.seek(0);
        CancelingProgress progress;
        QCOMPARE(Transfer::upload(backend.data(), &buffer, data.size(), QStringLiteral("dir/b"), &progress, policy).error(),
                 Error::Canceled);
        QVERIFY(server->exists(QStringLiteral("dir/b.partial")));
        QVERIFY(server->fileData(QStringLiteral("dir/b.partial")).startsWith(data.left(1000)));

        server->addFile(QStringLiteral("dir/b.partial"), data.left(1000));
        server->failOps.insert(QStringLiteral("rename"), Result(Error::ConnectionLost));
        buffer.seek(0);
        QCOMPARE(Transfer::upload(backend.data(), &buffer, data.size(), QStringLiteral("dir/b"), nullptr, policy).error(),
                 Error::ConnectionLost);
        QCOMPARE(server->fileData(QStringLiteral("dir/b.partial")), data);
    }

    void resumePreconditions()
    {
        QByteArray data = pattern(100);
        QBuffer buffer(&data);
        buffer.open(QIODevice::ReadOnly);
        Transfer::TransferPolicy policy;
        policy.resume = true;
        policy.useTempName = false;
        QCOMPARE(Transfer::upload(backend.data(), &buffer, data.size(), QStringLiteral("dir/b"), nullptr, policy).error(),
                 Error::Internal);
        policy.useTempName = true;
        policy.resumeOffset = -1;
        QCOMPARE(Transfer::upload(backend.data(), &buffer, data.size(), QStringLiteral("dir/b"), nullptr, policy).error(),
                 Error::Internal);
        QVERIFY(server->log.isEmpty());

        policy.resumeOffset = 10;
        QCOMPARE(Transfer::upload(backend.data(), &buffer, data.size(), QStringLiteral("dir/b"), nullptr, policy).error(),
                 Error::NotFound);

        server->addFile(QStringLiteral("dir/b.partial"), data.left(10));
        server->capabilities.flags.remove(Capability::WriteResume);
        QCOMPARE(Transfer::upload(backend.data(), &buffer, data.size(), QStringLiteral("dir/b"), nullptr, policy).error(),
                 Error::Unsupported);
        QCOMPARE(server->fileData(QStringLiteral("dir/b.partial")), data.left(10));

        server->capabilities = FakeServer::fullCapabilities();
        policy.resumeOffset = 10;
        SequentialSource shortSource(data.left(5));
        QCOMPARE(Transfer::upload(backend.data(), &shortSource, data.size(), QStringLiteral("dir/b"), nullptr, policy).error(),
                 Error::Internal);
    }

    void removeStalePartsCustomPattern()
    {
        const QDateTime now = QDateTime::currentDateTimeUtc();
        const QDateTime old = now.addSecs(-25 * 3600);
        server->addFile(QStringLiteral("dir/.a.uploading"), "x", old);
        server->addFile(QStringLiteral("dir/b.partial"), "x", old);
        server->addFile(QStringLiteral("dir/c.uploading.keep"), "x", old);
        server->addSymlink(QStringLiteral("dir/.d.uploading"), QStringLiteral("b.partial"));
        QVERIFY(Transfer::removeStaleParts(backend.data(), QStringLiteral("dir"), now, 24 * 3600,
                                           QStringLiteral(".*.uploading")).ok());
        QVERIFY(!server->exists(QStringLiteral("dir/.a.uploading")));
        QVERIFY(server->exists(QStringLiteral("dir/b.partial")));
        QVERIFY(server->exists(QStringLiteral("dir/c.uploading.keep")));
        QVERIFY(server->exists(QStringLiteral("dir/.d.uploading")));

        QVERIFY(Transfer::removeStaleParts(backend.data(), QStringLiteral("dir"), now, 10 * 24 * 3600).ok());
        QVERIFY(server->exists(QStringLiteral("dir/b.partial")));
    }
};

QTEST_GUILESS_MAIN(TestTransfer)
#include "tst_transfer.moc"
