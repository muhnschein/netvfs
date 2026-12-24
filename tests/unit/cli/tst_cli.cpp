// SPDX-License-Identifier: LGPL-2.1-or-later
#include "cli.h"
#include "cliformat.h"
#include "cliprompt.h"
#include "clisignals.h"
#include "fakebackend.h"
#include "names.h"
#include "waituntil.h"

#include <QtCore/QBuffer>
#include <QtCore/QCryptographicHash>
#include <QtCore/QDir>
#include <QtCore/QFileInfo>
#include <QtCore/QJsonArray>
#include <QtCore/QJsonDocument>
#include <QtCore/QJsonObject>
#include <QtCore/QProcess>
#include <QtCore/QRegularExpression>
#include <QtCore/QTemporaryDir>
#include <QtCore/QTextStream>
#include <QtTest/QtTest>

#include <atomic>
#include <csignal>

#include <fcntl.h>
#include <sys/stat.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

using namespace NetVfs;
using NetVfs::Test::FakeServer;

namespace {

volatile sig_atomic_t &interruptsSeen()
{
    static volatile sig_atomic_t seen = 0;
    return seen;
}

bool mainThreadSleeps()
{
    QFile stat(QStringLiteral("/proc/self/stat"));
    return stat.open(QIODevice::ReadOnly) && stat.readAll().contains(") S ");
}

class SlowlyCanceledBackend : public NetVfs::Test::FakeBackend
{
public:
    void cancel() override { canceled = TestWait::waitUntil(mainThreadSleeps); }
    std::atomic<bool> canceled { false };
};

void countInterrupt(int)
{
    interruptsSeen() = interruptsSeen() + 1;
}

int code(Error error)
{
    return 10 + static_cast<int>(error);
}

QString S(const char *text)
{
    return QString::fromLatin1(text);
}

QDateTime utc(const char *iso)
{
    return QDateTime::fromString(QString::fromLatin1(iso), Qt::ISODate).toUTC();
}

class FakeAsSftp
{
public:
    FakeAsSftp()
    {
        qputenv("NETVFS_FAKE_PROVIDER", "sftp");
        const QString plugin = QStringLiteral(NETVFS_TEST_FAKE_BACKEND_DIR "/libnetvfs-fake.so");
        QFile::copy(plugin, m_dir.filePath(QStringLiteral("libnetvfs-sftp.so")));
        qputenv("NETVFS_BACKEND_PATH", QFile::encodeName(m_dir.path()) + ':' + m_before);
    }
    ~FakeAsSftp()
    {
        qputenv("NETVFS_BACKEND_PATH", m_before);
        qunsetenv("NETVFS_FAKE_PROVIDER");
    }

private:
    QByteArray m_before = qgetenv("NETVFS_BACKEND_PATH");
    QTemporaryDir m_dir;
};

class EchoRecorder : public Cli::EchoControl
{
public:
    bool setEcho(bool on) override
    {
        calls << on;
        return result;
    }
    QVector<bool> calls;
    bool result = true;
};

}

class TestCli : public QObject
{
    Q_OBJECT

private:
    QString out;
    QString err;

    int runArgs(const QStringList &args, QIODevice *prompt = nullptr)
    {
        out.clear();
        err.clear();
        QTextStream o(&out);
        QTextStream e(&err);
        return Cli::run(args, o, e, prompt);
    }

    int run(const QStringList &command)
    {
        const QStringList args = { S("--provider"), S("fake"), S("--host"), S("h"), S("--port"), S("22"),
                                   S("--user"), S("user") };
        return runArgs(args + command);
    }

    int runLocal(const QString &root, const QStringList &command)
    {
        return runArgs(QStringList({ S("--provider"), S("local"), S("--option"), S("root=") + root }) + command);
    }

    QJsonDocument json() const { return QJsonDocument::fromJson(out.toUtf8()); }

    static bool localPluginAvailable()
    {
        return QFileInfo::exists(QStringLiteral(NETVFS_TEST_BACKEND_DIR "/libnetvfs-local.so"));
    }

private slots:
    void initTestCase()
    {
        qputenv("NETVFS_BACKEND_PATH",
                QByteArray(NETVFS_TEST_FAKE_BACKEND_DIR ":" NETVFS_TEST_BACKEND_DIR));
        qputenv("NETVFS_SECRET", "secret");
        qputenv("TZ", "Pacific/Auckland");
        ::tzset();
        for (int signal : { SIGINT, SIGTERM, SIGHUP })
            ::signal(signal, SIG_DFL);
    }

    void init() { FakeServer::instance()->reset(); }


    void usage()
    {
        QTextStream o(&out);
        QTextStream e(&err);
        QCOMPARE(Cli::run(QStringList(), o, e), 2);
        QVERIFY(err.contains(S("usage:")));
        QCOMPARE(run({ S("bogus") }), 2);
        QCOMPARE(run({ S("ls") }), 2);
        QCOMPARE(run({ S("ls"), S("a"), S("b") }), 2);
        QCOMPARE(run({ S("ls"), S("--nosuchflag"), S("a") }), 2);
        QCOMPARE(runArgs({ S("--port") }), 2);
        QCOMPARE(run({ S("--port"), S("x"), S("identify") }), 2);
        QCOMPARE(runArgs({ S("--provider"), S("fake"), S("--host"), S("h"), S("--port"), S("0"), S("identify") }), 2);
        QCOMPARE(runArgs({ S("--provider"), S("fake"), S("--host"), S("h"), S("--port"), S("65536"), S("identify") }), 2);
        QCOMPARE(run({ S("--option"), S("novalue"), S("identify") }), 2);
        QCOMPARE(run({ S("--frobnicate"), S("1"), S("identify") }), 2);
        QCOMPARE(runArgs({ S("--provider"), S("fake"), S("identify") }), 2);
        QCOMPARE(runArgs({ S("--provider"), S("fake"), S("--host"), S("h") }), 2);
        QCOMPARE(runArgs({ S("--provider"), S("nosuch"), S("--host"), S("h"), S("identify") }),
                 code(Error::Unsupported));
    }

    void help()
    {
        QCOMPARE(runArgs({ S("--help") }), 0);
        QVERIFY(out.startsWith(S("usage:")));
        for (const char *command : { "identify", "verify", "ls", "stat", "lstat", "cat", "put", "get", "mkdir", "rm",
                                     "rmdir", "mv", "cp", "chmod", "touch", "ln", "readlink", "df", "sum", "caps",
                                     "shares", "discover" }) {
            QVERIFY2(out.contains(S("\n  ") + S(command) + QLatin1Char(' ')), command);
        }
        QVERIFY(err.isEmpty());
    }

    void secretNeverFromArgv()
    {
        QCOMPARE(run({ S("--secret"), S("secret"), S("ls"), QString() }), 2);
        QCOMPARE(run({ S("--password"), S("secret"), S("ls"), QString() }), 2);
        QCOMPARE(run({ S("--secret-env"), S("secret"), S("ls"), QString() }), code(Error::AuthFailed));
        qputenv("NETVFS_CLI_TEST_SECRET", "secret");
        QCOMPARE(run({ S("--secret-env"), S("NETVFS_CLI_TEST_SECRET"), S("ls"), QString() }), 0);
        qunsetenv("NETVFS_CLI_TEST_SECRET");
    }

    void wrongSecret()
    {
        QCOMPARE(run({ S("--secret-env"), S("NETVFS_NO_SUCH_VAR"), S("ls"), QString() }), code(Error::AuthFailed));
    }

    void profileAndHostKeyOptions()
    {
        QCOMPARE(run({ S("--profile"), S("signed"), S("ls"), QString() }), 0);
        QCOMPARE(FakeServer::instance()->lastParams.option(S("security_profile")), S("signed"));
        QCOMPARE(run({ S("--profile"), S("bogus"), S("ls"), QString() }), 2);
        QCOMPARE(run({ S("--host-key"), S("garbage"), S("ls"), QString() }), 2);

        ServerIdentity ssh;
        ssh.kind = ServerIdentity::Kind::SshHostKey;
        ssh.algorithm = S("ssh-ed25519");
        ssh.publicKey = "KEYBLOB";
        ssh.fingerprint = S("SHA256:fp");
        FakeServer::instance()->identity = ssh;
        QCOMPARE(run({ S("--host-key"), ssh.toPin(), S("ls"), QString() }), 0);
        QCOMPARE(FakeServer::instance()->lastParams.option(S("host_key")), ssh.toPin());
        ServerIdentity other = ssh;
        other.publicKey = "OTHERBLOB";
        FakeServer::instance()->identity = other;
        QCOMPARE(run({ S("--host-key"), ssh.toPin(), S("ls"), QString() }), code(Error::ServerIdentityChanged));
    }


    void urlRejectsPassword()
    {
        QCOMPARE(runArgs({ S("--url"), S("sftp://alice:hunter2@example.org/home"), S("ls"), QString() }),
                 code(Error::SecurityPolicy));
        QVERIFY(err.contains(S("passwords in URLs are not accepted")));
        QVERIFY(!err.contains(S("hunter2")));
        QVERIFY(FakeServer::instance()->log.isEmpty());
        QCOMPARE(runArgs({ S("--url"), S("sftp://alice:@example.org/"), S("ls"), QString() }),
                 code(Error::SecurityPolicy));
    }

    void urlErrors()
    {
        QCOMPARE(runArgs({ S("--url"), S("gopher://h/"), S("ls"), QString() }), code(Error::Unsupported));
        QCOMPARE(runArgs({ S("--url"), S("http://h/x"), S("ls"), QString() }), code(Error::SecurityPolicy));
        QVERIFY(err.contains(S("WebDAV needs TLS; use davs:// or https://")));
        QCOMPARE(runArgs({ S("--url"), S("ftp://h/"), S("ls"), QString() }), code(Error::SecurityPolicy));
        QVERIFY(FakeServer::instance()->log.isEmpty());
        QCOMPARE(runArgs({ S("--url"), S("sftp:///nohost"), S("ls"), QString() }), code(Error::InvalidName));
        QCOMPARE(runArgs({ S("--url"), S("sftp://h/"), S("--host"), S("h"), S("ls"), QString() }), 2);
        QCOMPARE(runArgs({ S("--url"), S("sftp://h/"), S("--user"), S("u"), S("ls"), QString() }), 2);
    }

    void urlLocalEndToEnd()
    {
        if (!localPluginAvailable())
            QSKIP("libnetvfs-local.so is not built");
        QTemporaryDir dir;
        QVERIFY(QDir(dir.path()).mkpath(S("sub/inner")));
        QFile file(dir.filePath(S("sub/inner/f")));
        QVERIFY(file.open(QIODevice::WriteOnly));
        file.write("12345");
        file.close();
        const QString url = S("file://") + dir.path() + S("/sub");
        QCOMPARE(runArgs({ S("--url"), url, S("ls"), S("inner") }), 0);
        QCOMPARE(out, S("- 5 f\n"));
        QCOMPARE(runArgs({ S("--url"), url, S("ls"), S("") }), 0);
        QCOMPARE(out, S("d -1 inner\n"));
        QCOMPARE(runArgs({ S("--url"), url, S("cat"), S("inner/f") }), 0);
        QCOMPARE(out, S("12345"));
        QCOMPARE(runArgs({ S("--url"), url, S("cat"), dir.path() + S("/sub/inner/f") }), 0);
        QCOMPARE(out, S("12345"));
        QCOMPARE(runArgs({ S("--url"), url, S("ls"), S("../x") }), code(Error::InvalidName));
    }


    void linksUseTheUrlFolder()
    {
        QTemporaryDir dir;
        QVERIFY(QDir(dir.path()).mkdir(S("base")));
        QFile root(dir.filePath(S("source")));
        QVERIFY(root.open(QIODevice::WriteOnly));
        QCOMPARE(root.write("root"), qint64(4));
        root.close();
        QFile source(dir.filePath(S("base/source")));
        QVERIFY(source.open(QIODevice::WriteOnly));
        QCOMPARE(source.write("intended"), qint64(8));
        source.close();
        const QStringList args = { S("--url"), S("file://") + dir.path() + S("/base"), S("--option"), S("root=") + dir.path() };
        QCOMPARE(runArgs(args + QStringList { S("ln"), S("source"), S("hard") }), 0);
        QCOMPARE(runArgs(args + QStringList { S("cat"), S("hard") }), 0);
        QCOMPARE(out, S("intended"));
        QCOMPARE(runArgs(args + QStringList { S("ln"), S("-s"), S("../source"), S("link") }), 0);
        QCOMPARE(runArgs(args + QStringList { S("readlink"), S("link") }), 0);
        QCOMPARE(out, S("../source\n"));
    }

    void hardLinkSourceOutsideTheRootIsRefused()
    {
        QTemporaryDir dir;
        QVERIFY(QDir(dir.path()).mkdir(S("base")));
        const QStringList args = { S("--url"), S("file://") + dir.path() + S("/base"), S("--option"), S("root=") + dir.path() };
        QCOMPARE(runArgs(args + QStringList { S("ln"), S("../../source"), S("hard") }), code(Error::InvalidName));
        QVERIFY(!QFileInfo::exists(dir.filePath(S("base/hard"))));
    }

    void outputDeviceThatRefusesWritesIsAnError()
    {
        class Refusing : public QIODevice
        {
        protected:
            qint64 readData(char *, qint64) override { return -1; }
            qint64 writeData(const char *, qint64) override { return -1; }
        } device;
        QVERIFY(device.open(QIODevice::WriteOnly));
        QTextStream o(&device);
        QTextStream e(&err);
        QCOMPARE(Cli::run({ S("--help") }, o, e, nullptr), code(Error::Internal));
        e.flush();
        QVERIFY(err.contains(S("Cannot write to stdout")));
    }

    void failedOutput_data()
    {
        QTest::addColumn<QString>("command");
        QTest::newRow("binary") << S("cat");
        QTest::newRow("text") << S("stat");
    }

    void failedOutput()
    {
        QFETCH(QString, command);
        QTemporaryDir dir;
        QFile source(dir.filePath(S("source")));
        QVERIFY(source.open(QIODevice::WriteOnly));
        QCOMPARE(source.write("payload"), qint64(7));
        source.close();
        QProcess process;
        process.setStandardOutputFile(S("/dev/full"));
        process.start(S(NETVFS_TEST_CLI), { S("--url"), S("file://") + dir.path(), command, S("source") });
        QVERIFY2(process.waitForFinished(), qPrintable(process.errorString()));
        QCOMPARE(process.exitStatus(), QProcess::NormalExit);
        QCOMPARE(process.exitCode(), code(Error::NoSpace));
        QVERIFY(process.readAllStandardError().contains("stdout"));
    }

    void identify()
    {
        QCOMPARE(run({ S("identify") }), 0);
        QCOMPARE(out, S("none\n"));

        ServerIdentity id;
        id.kind = ServerIdentity::Kind::SshHostKey;
        id.algorithm = S("ssh-ed25519");
        id.publicKey = "KEYBLOB";
        id.fingerprint = S("SHA256:fp");
        FakeServer::instance()->identity = id;
        QCOMPARE(run({ S("identify") }), 0);
        QCOMPARE(out, S("SHA256:fp\n") + id.toPin() + QLatin1Char('\n'));
        FakeServer::instance()->log.clear();
        QCOMPARE(run({ S("ls"), QString() }), code(Error::ServerIdentityUnknown));
        QVERIFY(err.contains(S("--host-key")));
        QVERIFY(!FakeServer::instance()->log.contains(S("authenticate")));
        QCOMPARE(run({ S("--option"), S("host_key=") + id.toPin(), S("ls"), QString() }), 0);

        FakeServer::instance()->connectResult = Result(Error::NetworkUnreachable, S("down"));
        QCOMPARE(run({ S("identify") }), code(Error::NetworkUnreachable));
        QVERIFY(err.contains(S("NetworkUnreachable: down")));
    }


    void fileCommands()
    {
        QTemporaryDir dir;
        const QString local = dir.filePath(S("in"));
        QFile file(local);
        QVERIFY(file.open(QIODevice::WriteOnly));
        file.write("payload");
        file.close();
        QVERIFY(file.setPermissions(QFile::ReadOwner | QFile::WriteOwner | QFile::ReadGroup));

        QCOMPARE(run({ S("verify"), S("B") }), 0);
        QVERIFY(out.startsWith(S("ok free=")));
        QCOMPARE(run({ S("mkdir"), S("-p"), S("a/b") }), 0);
        QCOMPARE(run({ S("put"), local, S("a/b/f") }), 0);
        QCOMPARE(run({ S("ls"), S("a") }), 0);
        QCOMPARE(out, S("d -1 b\n"));
        QCOMPARE(run({ S("stat"), S("a/b/f") }), 0);
        QVERIFY2(out.startsWith(S("-rw-r----- - - 7 ")), qPrintable(out));
        QVERIFY(out.endsWith(S(" - a/b/f\n")));
        QCOMPARE(run({ S("mv"), S("a/b/f"), S("a/b/g") }), 0);
        QCOMPARE(run({ S("get"), S("a/b/g"), dir.filePath(S("out")) }), 0);
        QFile back(dir.filePath(S("out")));
        QVERIFY(back.open(QIODevice::ReadOnly));
        QCOMPARE(back.readAll(), QByteArray("payload"));
        QCOMPARE(run({ S("df"), S("a") }), 0);
        QCOMPARE(out.trimmed().toLongLong(), FakeServer::instance()->freeBytes);
        QCOMPARE(run({ S("rm"), S("a/b/g") }), 0);
        QCOMPARE(run({ S("rm"), S("a/b/g") }), code(Error::NotFound));
        QCOMPARE(run({ S("stat"), S("a/b/g") }), code(Error::NotFound));
        FakeServer::instance()->freeBytes = -1;
        QCOMPARE(run({ S("df"), S("a") }), code(Error::Unsupported));
    }

    void listLong()
    {
        FakeServer *server = FakeServer::instance();
        server->addFile(S("d/file"), "abc", utc("2024-05-17T12:30:00Z"), 0640);
        server->addDir(S("d/folder"), 0755);
        server->addSymlink(S("d/link"), S("file"));
        QCOMPARE(run({ S("ls"), S("-l"), S("d") }), 0);
        const QStringList lines = out.split(QLatin1Char('\n'), NETVFS_SKIP_EMPTY_PARTS);
        QCOMPARE(lines.size(), 3);
        QCOMPARE(lines.at(0), S("-rw-r----- - - 3 2024-05-17T12:30:00Z - file"));
        QVERIFY(lines.at(1).startsWith(S("drwxr-xr-x - - ")));
        QVERIFY(lines.at(1).endsWith(S(" folder")));
        QVERIFY(lines.at(2).startsWith(S("l")));
        QVERIFY(lines.at(2).endsWith(S(" link")));
        QCOMPARE(run({ S("ls"), S("d") }), 0);
        QCOMPARE(out.split(QLatin1Char('\n')).at(0), S("- 3 file"));
    }

    void formatting()
    {
        Entry e;
        e.name = S("n");
        e.type = EntryType::File;
        e.mode = 04755;
        e.owner = S("alice");
        e.group = S("users");
        e.size = 12;
        e.modified = utc("2020-01-02T03:04:05Z");
        e.flags = EntryFlag::Hidden | EntryFlag::ReadOnly;
        QCOMPARE(Cli::modeString(e), S("-rwsr-xr-x"));
        QCOMPARE(Cli::longLine(e), S("-rwsr-xr-x alice users 12 2020-01-02T03:04:05Z HR n"));
        e.mode = 01777;
        e.type = EntryType::Directory;
        QCOMPARE(Cli::modeString(e), S("drwxrwxrwt"));
        e.mode = 02640;
        QCOMPARE(Cli::modeString(e), S("drw-r-S---"));
        e.mode = 01000;
        QCOMPARE(Cli::modeString(e), S("d--------T"));
        e.mode = -1;
        e.owner.clear();
        e.group.clear();
        e.uid = 1000;
        e.gid = 100;
        e.size = -1;
        e.modified = QDateTime();
        e.flags = EntryFlags();
        QCOMPARE(Cli::longLine(e), S("d????????? 1000 100 - - - n"));
        e.uid = -1;
        e.gid = -1;
        QCOMPARE(Cli::longLine(e), S("d????????? - - - - - n"));
        QCOMPARE(Cli::flagsString(EntryFlag::System | EntryFlag::NameNotUtf8 | EntryFlag::TargetUnknown), S("SNT"));
        e.type = EntryType::Symlink;
        e.targetType = EntryType::Directory;
        QCOMPARE(Cli::shortLine(e), S("d -1 n"));
        e.targetType = EntryType::Unknown;
        QCOMPARE(Cli::shortLine(e), S("l -1 n"));
        e.name = Names::decode("a\xff" "b");
        QCOMPARE(Cli::shortLine(e), S("l -1 a") + QString(QChar(0xfffd)) + S("b"));
        e.name = S("a\x1b[2Jb");
        QCOMPARE(Cli::shortLine(e), S("l -1 a?[2Jb"));
    }

    void listJson()
    {
        FakeServer *server = FakeServer::instance();
        server->addFile(S("d/file"), "abc", utc("2024-05-17T12:30:00Z"), 0640);
        server->addDir(S("d/folder"));
        server->addSymlink(S("d/link"), S("file"));
        server->addFile(Names::decode("d/bad\xff" "name"), "x");
        QCOMPARE(run({ S("ls"), S("--json"), S("d") }), 0);
        const QJsonArray entries = json().array();
        QCOMPARE(entries.size(), 4);
        QJsonObject file;
        QJsonObject bad;
        QJsonObject link;
        QJsonObject folder;
        for (const QJsonValue &value : entries) {
            const QJsonObject o = value.toObject();
            const QString name = o.value(S("name")).toString();
            if (name == S("file"))
                file = o;
            else if (name == S("link"))
                link = o;
            else if (name == S("folder"))
                folder = o;
            else
                bad = o;
        }
        QCOMPARE(file.value(S("type")).toString(), S("file"));
        QCOMPARE(file.value(S("size")).toInt(), 3);
        QCOMPARE(file.value(S("mode")).toInt(), 0640);
        QCOMPARE(file.value(S("modified")).toString(), S("2024-05-17T12:30:00Z"));
        QVERIFY(file.value(S("uid")).isNull());
        QVERIFY(file.value(S("owner")).isNull());
        QVERIFY(file.value(S("flags")).toArray().isEmpty());
        QVERIFY(!file.contains(S("nameBytes")));
        QVERIFY(!file.contains(S("targetType")));
        QCOMPARE(folder.value(S("type")).toString(), S("directory"));
        QVERIFY(folder.value(S("size")).isNull());
        QCOMPARE(link.value(S("type")).toString(), S("symlink"));
        QVERIFY(link.contains(S("targetType")));
        QCOMPARE(bad.value(S("name")).toString(), S("bad") + QString(QChar(0xfffd)) + S("name"));
        QCOMPARE(QByteArray::fromBase64(bad.value(S("nameBytes")).toString().toLatin1()), QByteArray("bad\xff" "name"));
        QCOMPARE(bad.value(S("flags")).toArray().at(0).toString(), S("nameNotUtf8"));
    }

    void statAndLstat()
    {
        FakeServer *server = FakeServer::instance();
        server->addFile(S("t"), "abcd", utc("2024-05-17T12:30:00Z"));
        server->addSymlink(S("l"), S("t"));
        QCOMPARE(run({ S("stat"), S("l") }), 0);
        QVERIFY2(out.startsWith(S("-")), qPrintable(out));
        QVERIFY(out.contains(S(" 4 ")));
        QCOMPARE(run({ S("lstat"), S("l") }), 0);
        QVERIFY2(out.startsWith(S("l")), qPrintable(out));
        QVERIFY(out.endsWith(S(" l\n")));
        QCOMPARE(run({ S("stat"), S("--json"), S("l") }), 0);
        QCOMPARE(json().object().value(S("type")).toString(), S("file"));
        QCOMPARE(json().object().value(S("name")).toString(), S("l"));
        QCOMPARE(run({ S("lstat"), S("--json"), S("l") }), 0);
        QCOMPARE(json().object().value(S("type")).toString(), S("symlink"));
        QCOMPARE(run({ S("lstat"), S("nothing") }), code(Error::NotFound));
    }

    void mkdirModes()
    {
        FakeServer *server = FakeServer::instance();
        QCOMPARE(run({ S("mkdir"), S("a/b") }), code(Error::NotFound));
        QVERIFY(!server->exists(S("a")));
        QCOMPARE(run({ S("mkdir"), S("a") }), 0);
        QCOMPARE(run({ S("mkdir"), S("a") }), 0);
        QCOMPARE(run({ S("mkdir"), S("--exclusive"), S("a") }), code(Error::AlreadyExists));
        QCOMPARE(run({ S("mkdir"), S("-p"), S("x/y/z") }), 0);
        QVERIFY(server->exists(S("x/y/z")));
        QCOMPARE(run({ S("mkdir"), S("-p"), S("--exclusive"), S("q") }), 2);
    }

    void putReplacesInPlaceWhereUploadsAreAtomic()
    {
        QTemporaryDir dir;
        const QString local = dir.filePath(S("new"));
        QFile file(local);
        QVERIFY(file.open(QIODevice::WriteOnly) && file.write("newer") == 5);
        file.close();
        FakeServer *server = FakeServer::instance();
        const auto renames = [server]() { return server->log.filter(QRegExp(S("^rename:"))).size(); };
        server->addFile(S("shared"), "old");
        QCOMPARE(run({ S("put"), local, S("shared") }), 0);
        QCOMPARE(renames(), 1);
        server->capabilities.flags.insert(Capability::AtomicPut);
        server->addFile(S("shared"), "old");
        QCOMPARE(run({ S("put"), local, S("shared") }), 0);
        QCOMPARE(renames(), 1);
        QCOMPARE(run({ S("cat"), S("shared") }), 0);
        QCOMPARE(out, S("newer"));
    }

    void removal()
    {
        FakeServer *server = FakeServer::instance();
        server->addFile(S("keep/precious"), "p");
        server->addFile(S("tree/sub/f"), "f");
        server->addFile(S("tree/g"), "g");
        server->addSymlink(S("tree/sub/out"), S("/keep"));
        server->addSymlink(S("tree/filelink"), S("/keep/precious"));
        QCOMPARE(run({ S("rm"), S("tree") }), code(Error::IsADirectory));
        QCOMPARE(run({ S("rmdir"), S("tree") }), code(Error::DirectoryNotEmpty));
        QCOMPARE(run({ S("rmdir"), S("tree/g") }), code(Error::NotADirectory));
        QCOMPARE(run({ S("rm"), S("-r"), S("/") }), code(Error::InvalidName));
        QVERIFY(server->exists(S("tree/g")));
        QCOMPARE(run({ S("rm"), S("-r"), S("tree") }), 0);
        QVERIFY(server->log.contains(S("removeTreeNative:tree")));
        QVERIFY(!server->exists(S("tree")));
        QVERIFY(server->exists(S("keep/precious")));
        server->addFile(S("tree/sub/f"), "f");
        server->addSymlink(S("tree/sub/out"), S("/keep"));
        server->capabilities.flags.remove(Capability::RecursiveDelete);
        QCOMPARE(run({ S("rm"), S("-r"), S("tree") }), 0);
        QVERIFY(!server->exists(S("tree")));
        QVERIFY(server->exists(S("keep/precious")));
        QCOMPARE(run({ S("rm"), S("-r"), S("tree") }), code(Error::NotFound));
        QCOMPARE(run({ S("rmdir"), S("keep") }), code(Error::DirectoryNotEmpty));
        QCOMPARE(run({ S("rm"), S("keep/precious") }), 0);
        QCOMPARE(run({ S("rmdir"), S("keep") }), 0);
        QVERIFY(!server->exists(S("keep")));
    }

    void moveDoesNotReplaceByDefault()
    {
        FakeServer *server = FakeServer::instance();
        server->addFile(S("a"), "AAA");
        server->addFile(S("b"), "BBB");
        QCOMPARE(run({ S("mv"), S("a"), S("b") }), code(Error::AlreadyExists));
        QCOMPARE(server->fileData(S("a")), QByteArray("AAA"));
        QCOMPARE(server->fileData(S("b")), QByteArray("BBB"));
        QCOMPARE(run({ S("mv"), S("--replace"), S("a"), S("b") }), 0);
        QVERIFY(!server->exists(S("a")));
        QCOMPARE(server->fileData(S("b")), QByteArray("AAA"));
        QCOMPARE(run({ S("mv"), S("b"), S("c") }), 0);
        QVERIFY(server->exists(S("c")));
    }

    void copyOnServer()
    {
        FakeServer *server = FakeServer::instance();
        server->addFile(S("src/f"), "data");
        server->addFile(S("dst"), "old");
        QCOMPARE(run({ S("cp"), S("src/f"), S("copy") }), 0);
        QVERIFY(server->log.contains(S("copy:src/f->copy")));
        QCOMPARE(server->fileData(S("copy")), QByteArray("data"));
        QCOMPARE(run({ S("cp"), S("src/f"), S("dst") }), code(Error::AlreadyExists));
        QCOMPARE(server->fileData(S("dst")), QByteArray("old"));
        QCOMPARE(run({ S("cp"), S("--replace"), S("src/f"), S("dst") }), 0);
        QCOMPARE(server->fileData(S("dst")), QByteArray("data"));
        QVERIFY(run({ S("cp"), S("src"), S("srccopy") }) != 0);
        server->log.clear();
        QCOMPARE(run({ S("cp"), S("-r"), S("src"), S("srccopy") }), 0);
        QVERIFY(server->log.contains(S("copy:src->srccopy")));
        QCOMPARE(server->fileData(S("srccopy/f")), QByteArray("data"));
    }

    void copyAcrossConnections()
    {
        FakeServer *server = FakeServer::instance();
        server->addFile(S("src/f"), "data");
        server->addFile(S("src/sub/g"), "more");
        server->capabilities.flags.remove(Capability::ServerCopy);
        QCOMPARE(run({ S("cp"), S("src/f"), S("copy") }), 0);
        QVERIFY(!server->log.contains(S("copy:src/f->copy")));
        QCOMPARE(server->fileData(S("copy")), QByteArray("data"));
        QCOMPARE(run({ S("cp"), S("src/f"), S("copy") }), code(Error::AlreadyExists));
        QCOMPARE(run({ S("cp"), S("--replace"), S("src/f"), S("copy") }), 0);
        QCOMPARE(run({ S("cp"), S("-r"), S("src"), S("tree") }), 0);
        QCOMPARE(server->fileData(S("tree/sub/g")), QByteArray("more"));
        server->capabilities.flags.insert(Capability::ServerCopy);
        server->capabilities.flags.remove(Capability::ServerCopyRecursive);
        server->log.clear();
        QCOMPARE(run({ S("cp"), S("-r"), S("src"), S("tree2") }), 0);
        QVERIFY(!server->log.contains(S("copy:src->tree2")));
        QCOMPARE(server->fileData(S("tree2/sub/g")), QByteArray("more"));
        QCOMPARE(run({ S("cp"), S("src/f"), S("single") }), 0);
        QVERIFY(server->log.contains(S("copy:src/f->single")));
    }

    void copyIntoItsOwnSubfolderIsRefused()
    {
        FakeServer *server = FakeServer::instance();
        server->addFile(S("src/sub/g"), "more");
        server->capabilities.flags.remove(Capability::ServerCopy);
        QCOMPARE(run({ S("cp"), S("-r"), S("src"), S("src/sub/inner") }), code(Error::InvalidName));
        QCOMPARE(run({ S("cp"), S("-r"), S("src/"), S("src") }), code(Error::InvalidName));
        QVERIFY(!server->nodes.contains(S("src/sub/inner")));
        server->capabilities.flags.insert(Capability::ServerCopy);
        QCOMPARE(run({ S("cp"), S("-r"), S("src"), S("src/sub/inner") }), code(Error::InvalidName));
        QVERIFY(!server->log.contains(S("copy:src->src/sub/inner")));
        QCOMPARE(run({ S("cp"), S("-r"), S("src"), S("src") }), code(Error::InvalidName));
        QVERIFY(!server->log.contains(S("copy:src->src")));
        QCOMPARE(run({ S("cp"), S("-r"), S("src"), S("src2") }), 0);
        QCOMPARE(server->fileData(S("src2/sub/g")), QByteArray("more"));
    }

    void copyIntoItsOwnSubfolderThroughALinkIsRefused()
    {
        if (!localPluginAvailable())
            QSKIP("libnetvfs-local.so is not built");
        QTemporaryDir dir;
        const QString root = dir.path();
        QVERIFY(QDir(root).mkdir(S("a")));
        QCOMPARE(runLocal(root, { S("touch"), S("a/f") }), 0);
        QVERIFY(QFile::link(S("a"), dir.filePath(S("alias"))));
        QCOMPARE(runLocal(root, { S("cp"), S("-r"), S("alias"), S("a/x") }), code(Error::InvalidName));
        QVERIFY(!QFileInfo::exists(dir.filePath(S("a/x"))));
        QVERIFY(QDir(root).mkdir(S("sub")));
        QVERIFY(QFile::link(S("../a"), dir.filePath(S("sub/up"))));
        QCOMPARE(runLocal(root, { S("cp"), S("-r"), S("sub/up"), S("a/z") }), code(Error::InvalidName));
        QVERIFY(!QFileInfo::exists(dir.filePath(S("a/z"))));
        QVERIFY(QFile::link(S("loop"), dir.filePath(S("loop"))));
        QVERIFY(runLocal(root, { S("cp"), S("-r"), S("a"), S("loop/x") }) != 0);
        QVERIFY(QFileInfo::exists(dir.filePath(S("a/f"))));

        const QString url = S("file://") + root;
        QVERIFY(QFile::link(dir.filePath(S("a")), dir.filePath(S("absolute"))));
        QCOMPARE(runArgs({ S("--url"), url, S("cp"), S("-r"), S("absolute"), S("a/y") }), code(Error::InvalidName));
        QVERIFY(!QFileInfo::exists(dir.filePath(S("a/y"))));
        QCOMPARE(runArgs({ S("--url"), url, S("cp"), S("-r"), S("alias"), S("other") }), 0);
        QVERIFY(QFileInfo::exists(dir.filePath(S("other/f"))));
    }

    void copyIntoItsOwnSubfolderAtTheSameUrlIsRefused()
    {
        if (!localPluginAvailable())
            QSKIP("libnetvfs-local.so is not built");
        QTemporaryDir dir;
        const QString root = dir.path();
        QVERIFY(QDir(root).mkdir(S("a")));
        QVERIFY(QDir(root).mkdir(S("b")));
        const QString url = S("file://") + root;
        QCOMPARE(runArgs({ S("--url"), url, S("touch"), S("a/f") }), 0);
        QCOMPARE(runArgs({ S("--url"), url, S("cp"), S("-r"), S("--to-url"), url, S("a"), S("a/x") }),
                 code(Error::InvalidName));
        QVERIFY(!QFileInfo::exists(dir.filePath(S("a/x"))));
        QVERIFY(QFile::link(S("a"), dir.filePath(S("alias"))));
        QCOMPARE(runArgs({ S("--url"), url, S("cp"), S("-r"), S("--to-url"), url, S("alias"), S("a/x") }),
                 code(Error::InvalidName));
        QVERIFY(!QFileInfo::exists(dir.filePath(S("a/x"))));
        QCOMPARE(runArgs({ S("--url"), url, S("cp"), S("-r"), S("--to-url"), url, S("--to-host-key"), S("k"),
                           S("a"), S("a/x") }),
                 code(Error::InvalidName));
        QVERIFY(!QFileInfo::exists(dir.filePath(S("a/x"))));
        QCOMPARE(runArgs({ S("--url"), url, S("cp"), S("-r"), S("--to-url"), url + S("/b"), S("a"), S("x") }), 0);
        QVERIFY(QFileInfo::exists(dir.filePath(S("b/x/f"))));
    }

    void copyToOtherLocation()
    {
        if (!localPluginAvailable())
            QSKIP("libnetvfs-local.so is not built");
        FakeServer *server = FakeServer::instance();
        server->addFile(S("src/f"), "data");
        server->addFile(S("src/sub/g"), "more");
        QTemporaryDir dir;
        const QString url = S("file://") + dir.path();
        QCOMPARE(run({ S("cp"), S("--to-url"), url, S("src/f"), S("f") }), 0);
        QFile copied(dir.filePath(S("f")));
        QVERIFY(copied.open(QIODevice::ReadOnly));
        QCOMPARE(copied.readAll(), QByteArray("data"));
        QCOMPARE(run({ S("cp"), S("--to-url"), url, S("src/f"), S("f") }), code(Error::AlreadyExists));
        QCOMPARE(run({ S("cp"), S("-r"), S("--to-url"), url, S("src"), S("tree") }), 0);
        QVERIFY(QFileInfo::exists(dir.filePath(S("tree/sub/g"))));
        QCOMPARE(run({ S("cp"), S("--to-option"), S("novalue"), S("--to-url"), url, S("src/f"), S("h") }), 2);
        QCOMPARE(run({ S("cp"), S("--to-secret-env"), S("X"), S("src/f"), S("h") }), 2);
        QCOMPARE(run({ S("cp"), S("--to-url"), S("file://h.example/x"), S("src/f"), S("h") }), code(Error::Unsupported));
        QCOMPARE(run({ S("cp"), S("--to-url"), S("sftp://u:p@h/"), S("src/f"), S("h") }), code(Error::SecurityPolicy));
    }

    void copyToAnotherServerNeedsItsOwnSecret_data()
    {
        QTest::addColumn<QString>("from");
        QTest::addColumn<QString>("to");
        QTest::addColumn<bool>("refused");
        QTest::newRow("other host") << S("sftp://a@one") << S("sftp://a@two") << true;
        QTest::newRow("other user") << S("sftp://a@one") << S("sftp://b@one") << true;
        QTest::newRow("other port") << S("sftp://a@one") << S("sftp://a@one:2222") << true;
        QTest::newRow("other protocol") << S("sftp://a@one") << S("smb://a@one/share") << true;
        QTest::newRow("same server") << S("sftp://a@one/x") << S("sftp://a@ONE/y") << false;
        QTest::newRow("from the phone") << S("file:///tmp") << S("sftp://a@two") << false;
        QTest::newRow("to the phone") << S("sftp://a@one") << S("file:///tmp") << false;
    }

    void copyToAnotherServerNeedsItsOwnSecret()
    {
        QFETCH(QString, from);
        QFETCH(QString, to);
        QFETCH(bool, refused);
        FakeAsSftp fake;
        const QStringList copy = { S("--url"), from, S("cp"), S("--to-url"), to };
        const QStringList paths = { S("nothing"), S("copy") };
        const int plain = runArgs(copy + paths);
        QCOMPARE(plain == 2, refused);
        QCOMPARE(err.contains(S("--to-secret-env")), refused);
        QCOMPARE(FakeServer::instance()->log.isEmpty() && refused, refused);
        QVERIFY(runArgs(copy + QStringList({ S("--to-secret-env"), S("NETVFS_SECRET") }) + paths) != 2);
    }

    void anUnknownTargetServerNamesTheOptionForItsPin()
    {
        FakeAsSftp fake;
        ServerIdentity id;
        id.kind = ServerIdentity::Kind::SshHostKey;
        id.algorithm = S("ssh-ed25519");
        id.publicKey = "KEYBLOB";
        id.fingerprint = S("SHA256:fp");
        FakeServer::instance()->identity = id;
        QTemporaryDir dir;
        const QString from = S("file://") + dir.path();
        QCOMPARE(runArgs({ S("--url"), from, S("cp"), S("--to-url"), S("sftp://user@h"), S("f"), S("g") }),
                 code(Error::ServerIdentityUnknown));
        QVERIFY(err.contains(S("with --to-host-key\n")));
        QCOMPARE(runArgs({ S("--url"), S("sftp://user@h"), S("cp"), S("f"), S("g") }),
                 code(Error::ServerIdentityUnknown));
        QVERIFY(err.contains(S("with --host-key\n")));
    }

    void copyAcrossNamesWhatItCannotCopyAndKeepsModes()
    {
        FakeServer *server = FakeServer::instance();
        server->capabilities.flags.remove(Capability::ServerCopy);
        server->addDir(S("src"), 0700);
        server->addFile(S("src/a"), "a", utc("2020-01-01T00:00:00Z"), 0600);
        server->addFile(S("src/z"), "z", utc("2020-01-01T00:00:00Z"), 0755);
        server->addSpecial(S("src/fifo"));
        server->failOps.insert(S("download:src/a"), Result(Error::PermissionDenied, S("no\x1b[2J")));
        QCOMPARE(run({ S("cp"), S("-r"), S("src"), S("copy") }), code(Error::PermissionDenied));
        QVERIFY2(err.startsWith(S("error: src/a: PermissionDenied: no")), qPrintable(err));
        QVERIFY(!err.contains(QChar(0x1b)));
        QVERIFY(err.contains(S("\nerror: PermissionDenied: 1 item could not be fully copied; 1 item was skipped")));
        QCOMPARE(server->fileData(S("copy/z")), QByteArray("z"));
        QCOMPARE(server->node(S("copy/z")).mode, 0755);
        QCOMPARE(server->node(S("copy")).mode, 0700);
        server->log.clear();
        QCOMPARE(run({ S("cp"), S("src/z"), S("copy/z") }), code(Error::AlreadyExists));
        QCOMPARE(server->log.filter(S("upload")), QStringList());
    }

    void putFollowsTheModeOfTheReplacedOrTheLocalFile()
    {
        FakeServer *server = FakeServer::instance();
        QTemporaryDir dir;
        QFile script(dir.filePath(S("run.sh")));
        QVERIFY(script.open(QIODevice::WriteOnly));
        QCOMPARE(script.write("echo"), qint64(4));
        script.close();
        QVERIFY(script.setPermissions(QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner | QFile::ReadGroup));
        QCOMPARE(run({ S("put"), script.fileName(), S("new") }), 0);
        QCOMPARE(server->node(S("new")).mode, 0740);
        server->addFile(S("page"), "old", utc("2020-01-01T00:00:00Z"), 0644);
        QCOMPARE(run({ S("put"), script.fileName(), S("page") }), 0);
        QCOMPARE(server->node(S("page")).mode, 0644);
        QCOMPARE(server->fileData(S("page")), QByteArray("echo"));
    }

    void aFolderAsTargetGetsTheFileUnderItsOwnName()
    {
        FakeServer *server = FakeServer::instance();
        server->addDir(S("inbox"));
        server->addFile(S("docs/report"), "data");
        QTemporaryDir dir;
        QCOMPARE(run({ S("get"), S("docs/report"), dir.path() }), 0);
        QFile got(dir.filePath(S("report")));
        QVERIFY(got.open(QIODevice::ReadOnly));
        QCOMPARE(got.readAll(), QByteArray("data"));
        QCOMPARE(run({ S("put"), got.fileName(), S("inbox") }), 0);
        QCOMPARE(server->fileData(S("inbox/report")), QByteArray("data"));
    }

    void anSshKeyFileIsNeverSentAsItIs()
    {
        qputenv("NETVFS_CLI_TEST_SECRET", "-----BEGIN OPENSSH PRIVATE KEY-----\nnonsense\n");
        FakeAsSftp fake;
        QVERIFY(runArgs({ S("--url"), S("sftp://user@h"), S("--secret-env"), S("NETVFS_CLI_TEST_SECRET"), S("ls"),
                          S("") }) != 0);
        qunsetenv("NETVFS_CLI_TEST_SECRET");
        QVERIFY(!FakeServer::instance()->log.contains(S("authenticate")));
    }

    void aPasswordThatLooksLikeAKeyIsUsedWhenAskedFor()
    {
        const QByteArray password = "-----BEGIN my long password";
        qputenv("NETVFS_CLI_TEST_SECRET", password);
        FakeAsSftp fake;
        FakeServer::instance()->secret = password;
        const QStringList signIn = { S("--url"), S("sftp://user@h"), S("--secret-env"), S("NETVFS_CLI_TEST_SECRET"),
                                     S("--option") };
        const int asKey = runArgs(signIn + QStringList({ S("auth_mode=publickey"), S("ls"), S("") }));
        const bool sentAsKey = FakeServer::instance()->log.contains(S("authenticate"));
        const int asPassword = runArgs(signIn + QStringList({ S("auth_mode=password"), S("ls"), S("") }));
        qunsetenv("NETVFS_CLI_TEST_SECRET");
        QVERIFY(asKey != 0);
        QVERIFY(!sentAsKey);
        QVERIFY2(asPassword == 0, qPrintable(err));
    }

    static QStringList partsIn(const QTemporaryDir &dir)
    {
        return QDir(dir.path()).entryList({ S("*.partial") });
    }

    static bool hasSignal(qint64 pid, const char *set, int signal)
    {
        QFile status(S("/proc/%1/status").arg(pid));
        if (!status.open(QIODevice::ReadOnly))
            return false;
        const QRegularExpressionMatch found = QRegularExpression(S(set) + S(":\\s*([0-9a-f]+)"))
                                                  .match(QString::fromLatin1(status.readAll()));
        return found.captured(1).toULongLong(nullptr, 16) & (1ULL << (signal - 1));
    }

    void uploadFromAPipe()
    {
        QTemporaryDir dir;
        QProcess process;
        process.start(S(NETVFS_TEST_CLI), { S("--url"), S("file://") + dir.path(), S("put"), S("/dev/stdin"), S("f") });
        QVERIFY2(process.waitForStarted(), qPrintable(process.errorString()));
        QCOMPARE(process.write(QByteArray(100000, 'x')), qint64(100000));
        process.closeWriteChannel();
        QVERIFY(process.waitForFinished());
        QCOMPARE(process.readAllStandardError(), QByteArray());
        QCOMPARE(process.exitCode(), 0);
        QCOMPARE(QFileInfo(dir.filePath(S("f"))).size(), qint64(100000));
        QCOMPARE(partsIn(dir), QStringList());
    }

    void anEndingSignalRemovesTheUnfinishedFile_data()
    {
        QTest::addColumn<int>("signal");
        QTest::newRow("SIGINT") << SIGINT;
        QTest::newRow("SIGTERM") << SIGTERM;
        QTest::newRow("SIGHUP") << SIGHUP;
    }

    void anEndingSignalRemovesTheUnfinishedFile()
    {
        QFETCH(int, signal);
        QTemporaryDir dir;
        QProcess process;
        process.start(S(NETVFS_TEST_CLI), { S("--url"), S("file://") + dir.path(), S("put"), S("/dev/stdin"), S("f") });
        QVERIFY2(process.waitForStarted(), qPrintable(process.errorString()));
        QVERIFY(TestWait::waitUntil([&dir] { return !partsIn(dir).isEmpty(); }));
        QVERIFY(hasSignal(process.processId(), "SigIgn", SIGPIPE));
        const auto pid = static_cast<pid_t>(process.processId());
        QCOMPARE(::kill(pid, SIGSTOP), 0);
        QCOMPARE(::kill(pid, signal), 0);
        process.closeWriteChannel();
        QCOMPARE(::kill(pid, SIGCONT), 0);
        QVERIFY(process.waitForFinished());
        QCOMPARE(process.exitStatus(), QProcess::CrashExit);
        QCOMPARE(process.exitCode(), signal);
        QCOMPARE(QDir(dir.path()).entryList(QDir::Files), QStringList());
    }

    void aSourceReadAfterASignalWaitsForTheBackendsToBeCanceled()
    {
        QTemporaryDir dir;
        QFile content(dir.filePath(S("f")));
        QVERIFY(content.open(QIODevice::WriteOnly));
        QCOMPARE(content.write("content"), qint64(7));
        content.close();
        struct sigaction counting = {};
        counting.sa_handler = countInterrupt;
        ::sigemptyset(&counting.sa_mask);
        struct sigaction original = {};
        QCOMPARE(::sigaction(SIGTERM, &counting, &original), 0);
        interruptsSeen() = 0;
        SlowlyCanceledBackend backend;
        bool canceledBefore = true;
        bool canceled = false;
        {
            Cli::SignalCancel ending({ &backend });
            Cli::CancelableFile file(content.fileName(), &ending);
            if (file.open(QIODevice::ReadOnly | QIODevice::Unbuffered)) {
                char byte = 0;
                file.read(&byte, 1);
                canceledBefore = backend.canceled;
                ::raise(SIGTERM);
                file.read(&byte, 1);
                canceled = backend.canceled;
            }
        }
        ::sigaction(SIGTERM, &original, nullptr);
        QVERIFY(!canceledBefore);
        QVERIFY(canceled);
        QCOMPARE(int(interruptsSeen()), 1);
    }

    void aSignalIgnoredFromTheStartStaysIgnored()
    {
        QTemporaryDir dir;
        QProcess process;
        ::signal(SIGHUP, SIG_IGN);
        process.start(S(NETVFS_TEST_CLI), { S("--url"), S("file://") + dir.path(), S("put"), S("/dev/stdin"), S("f") });
        const bool started = process.waitForStarted();
        ::signal(SIGHUP, SIG_DFL);
        QVERIFY2(started, qPrintable(process.errorString()));
        QVERIFY(TestWait::waitUntil([&dir] { return !partsIn(dir).isEmpty(); }));
        QVERIFY(hasSignal(process.processId(), "SigIgn", SIGHUP));
        QVERIFY(hasSignal(process.processId(), "SigCgt", SIGTERM));
        process.closeWriteChannel();
        QVERIFY(process.waitForFinished());
        QCOMPARE(process.exitCode(), 0);
    }

    void aSecondSignalEndsAtOnce()
    {
        QTemporaryDir dir;
        const QString pipe = dir.filePath(S("pipe"));
        QCOMPARE(::mkfifo(QFile::encodeName(pipe).constData(), 0600), 0);
        QProcess process;
        process.start(S(NETVFS_TEST_CLI), { S("--url"), S("file://") + dir.path(), S("put"), pipe, S("f") });
        QVERIFY2(process.waitForStarted(), qPrintable(process.errorString()));
        const auto pid = static_cast<pid_t>(process.processId());
        QVERIFY(TestWait::waitUntil([pid] { return hasSignal(pid, "SigCgt", SIGHUP); }));
        QCOMPARE(::kill(pid, SIGINT), 0);
        QVERIFY(TestWait::waitUntil([pid] { return !hasSignal(pid, "SigCgt", SIGTERM); }));
        QCOMPARE(::kill(pid, SIGTERM), 0);
        QVERIFY(process.waitForFinished());
        QCOMPARE(process.exitStatus(), QProcess::CrashExit);
        QCOMPARE(process.exitCode(), SIGTERM);
    }

    void aSourceThatStaysSilentLeavesNoUnfinishedFile()
    {
        QTemporaryDir dir;
        QProcess process;
        process.start(S(NETVFS_TEST_CLI), { S("--url"), S("file://") + dir.path(), S("put"), S("/dev/stdin"), S("f") });
        QVERIFY2(process.waitForStarted(), qPrintable(process.errorString()));
        QCOMPARE(process.write("first piece"), qint64(11));
        QVERIFY(process.waitForBytesWritten());
        QVERIFY(TestWait::waitUntil([&dir] {
            const QStringList parts = partsIn(dir);
            return !parts.isEmpty() && QFileInfo(dir.filePath(parts.first())).size() == 11;
        }));
        QCOMPARE(::kill(static_cast<pid_t>(process.processId()), SIGTERM), 0);
        QVERIFY(process.waitForFinished());
        QCOMPARE(process.exitStatus(), QProcess::CrashExit);
        QCOMPARE(process.exitCode(), SIGTERM);
        QCOMPARE(QDir(dir.path()).entryList(QDir::Files), QStringList());
    }

    void aSourceThatNeverOpensCannotHoldTheEnd()
    {
        QTemporaryDir dir;
        const QString pipe = dir.filePath(S("pipe"));
        QCOMPARE(::mkfifo(QFile::encodeName(pipe).constData(), 0600), 0);
        QProcess process;
        process.start(S(NETVFS_TEST_CLI), { S("--url"), S("file://") + dir.path(), S("put"), pipe, S("f") });
        QVERIFY2(process.waitForStarted(), qPrintable(process.errorString()));
        const auto pid = static_cast<pid_t>(process.processId());
        QVERIFY(TestWait::waitUntil([pid] { return hasSignal(pid, "SigCgt", SIGHUP); }));
        QCOMPARE(::kill(pid, SIGTERM), 0);
        QVERIFY(process.waitForFinished());
        QCOMPARE(process.exitStatus(), QProcess::CrashExit);
        QCOMPARE(process.exitCode(), SIGTERM);
    }

    void aSourceThatCannotBeReadSaysWhy()
    {
        QTemporaryDir dir;
        Cli::SignalCancel ending({});
        Cli::CancelableFile file(dir.filePath(S("pipe")), &ending);
        QCOMPARE(::mkfifo(QFile::encodeName(file.fileName()).constData(), 0600), 0);
        QVERIFY(file.open(QIODevice::ReadWrite | QIODevice::Unbuffered));
        QCOMPARE(file.write("x"), qint64(1));
        const int other = ::open(QFile::encodeName(dir.path()).constData(), O_RDONLY | O_CLOEXEC);
        QVERIFY(other >= 0);
        QVERIFY(::dup2(other, file.handle()) >= 0);
        ::close(other);
        char byte = 0;
        QCOMPARE(file.read(&byte, 1), qint64(-1));
        QCOMPARE(file.errorString(), qt_error_string(EISDIR));
    }

    void aReaderThatWentAwayEndsItQuietly()
    {
        QTemporaryDir dir;
        QFile source(dir.filePath(S("source")));
        QVERIFY(source.open(QIODevice::WriteOnly));
        QVERIFY(source.resize(1 << 20));
        source.close();
        QProcess shell;
        shell.start(S("/bin/sh"), { S("-c"), S("{ \"$1\" --url \"file://$2\" cat source; echo \"code $?\" >&2; } | :"),
                                    S("sh"), S(NETVFS_TEST_CLI), dir.path() });
        QVERIFY2(shell.waitForFinished(), qPrintable(shell.errorString()));
        QCOMPARE(shell.readAllStandardError(), QByteArray("code 141\n"));
    }

    void catRanges()
    {
        QByteArray data;
        for (int i = 0; i < 256; ++i)
            data.append(static_cast<char>(i));
        FakeServer::instance()->addFile(S("bin"), data);
        QCOMPARE(run({ S("cat"), S("bin") }), 0);
        QCOMPARE(out.toLatin1(), data);
        QCOMPARE(run({ S("cat"), S("--offset"), S("10"), S("bin") }), 0);
        QCOMPARE(out.toLatin1(), data.mid(10));
        QCOMPARE(run({ S("cat"), S("--length"), S("5"), S("bin") }), 0);
        QCOMPARE(out.toLatin1(), data.left(5));
        QCOMPARE(run({ S("cat"), S("--offset"), S("100"), S("--length"), S("7"), S("bin") }), 0);
        QCOMPARE(out.toLatin1(), data.mid(100, 7));
        QCOMPARE(run({ S("cat"), S("--offset"), S("-1"), S("bin") }), 2);
        QCOMPARE(run({ S("cat"), S("--length"), S("x"), S("bin") }), 2);
        QCOMPARE(run({ S("cat"), S("--offset"), S("1") }), 2);
        QCOMPARE(run({ S("cat"), S("nothing") }), code(Error::NotFound));
    }

    void catToDevice()
    {
        FakeServer::instance()->addFile(S("bin"), QByteArray("\x00\xffraw\n", 6));
        QByteArray collected;
        QBuffer device(&collected);
        QVERIFY(device.open(QIODevice::WriteOnly));
        QTextStream o(&device);
        QTextStream e(&err);
        QCOMPARE(Cli::run({ S("--provider"), S("fake"), S("--host"), S("h"), S("--user"), S("user"), S("cat"), S("bin") },
                          o, e),
                 0);
        QCOMPARE(collected, QByteArray("\x00\xffraw\n", 6));
    }

    void attributes()
    {
        FakeServer *server = FakeServer::instance();
        server->addFile(S("f"), "x", utc("2000-01-01T00:00:00Z"), 0644);
        QCOMPARE(run({ S("chmod"), S("600"), S("f") }), 0);
        QCOMPARE(server->node(S("f")).mode, 0600);
        QCOMPARE(run({ S("chmod"), S("4755"), S("f") }), 0);
        QCOMPARE(server->node(S("f")).mode, 04755);
        QCOMPARE(run({ S("chmod"), S("0644"), S("f") }), 0);
        QCOMPARE(server->node(S("f")).mode, 0644);
        QCOMPARE(run({ S("chmod"), S("rw"), S("f") }), 2);
        QCOMPARE(run({ S("chmod"), S("789"), S("f") }), 2);
        QCOMPARE(run({ S("chmod"), S("77777"), S("f") }), 2);
        QCOMPARE(run({ S("chmod"), S("644"), S("nothing") }), code(Error::NotFound));

        QCOMPARE(run({ S("touch"), S("--mtime"), S("2021-03-04T05:06:07Z"), S("f") }), 0);
        QCOMPARE(server->node(S("f")).modified.toUTC(), utc("2021-03-04T05:06:07Z"));
        QCOMPARE(run({ S("touch"), S("--mtime"), S("2022-03-04T05:06:07"), S("f") }), 0);
        QCOMPARE(server->node(S("f")).modified.toUTC(), utc("2022-03-04T05:06:07Z"));
        QCOMPARE(run({ S("touch"), S("--mtime"), S("yesterday"), S("f") }), 2);
        QVERIFY(!server->exists(S("new")));
        QCOMPARE(run({ S("touch"), S("--mtime"), S("2019-01-02T03:04:05Z"), S("new") }), 0);
        QVERIFY(server->exists(S("new")));
        QCOMPARE(server->fileData(S("new")), QByteArray());
        QCOMPARE(server->node(S("new")).modified.toUTC(), utc("2019-01-02T03:04:05Z"));
        const QDateTime before = QDateTime::currentDateTimeUtc().addSecs(-2);
        QCOMPARE(run({ S("touch"), S("f") }), 0);
        QVERIFY(server->node(S("f")).modified >= before);
        QCOMPARE(run({ S("touch"), S("nodir/new") }), code(Error::NotFound));
        server->capabilities.flags.remove(Capability::SetModified);
        QCOMPARE(run({ S("touch"), S("f") }), code(Error::Unsupported));
    }

    void links()
    {
        FakeServer *server = FakeServer::instance();
        server->addFile(S("t"), "x");
        QCOMPARE(run({ S("ln"), S("-s"), S("t"), S("l") }), 0);
        QCOMPARE(server->node(S("l")).target, S("t"));
        QCOMPARE(run({ S("readlink"), S("l") }), 0);
        QCOMPARE(out, S("t\n"));
        QCOMPARE(run({ S("ln"), S("-s"), S("../x/y"), S("l2") }), 0);
        QCOMPARE(run({ S("readlink"), S("l2") }), 0);
        QCOMPARE(out, S("../x/y\n"));
        QVERIFY(run({ S("readlink"), S("t") }) != 0);
        QCOMPARE(run({ S("ln"), S("t"), S("hard") }), 0);
        QCOMPARE(server->fileData(S("hard")), QByteArray("x"));
        QCOMPARE(run({ S("ln"), S("-s"), S("t"), S("l") }), code(Error::AlreadyExists));
        server->capabilities.flags.remove(Capability::Symlinks);
        QCOMPARE(run({ S("ln"), S("-s"), S("t"), S("l3") }), code(Error::Unsupported));
    }

    void spaceAndSums()
    {
        FakeServer *server = FakeServer::instance();
        server->addFile(S("f"), "hello");
        QCOMPARE(run({ S("df"), S("--all"), S("") }), 0);
        QCOMPARE(out, S("free=%1 total=%2 used=%3\n").arg(server->freeBytes).arg(server->totalBytes)
                                  .arg(server->totalBytes - server->freeBytes));
        QCOMPARE(run({ S("sum"), S("f") }), 0);
        QVERIFY2(out.endsWith(S("  f\n")), qPrintable(out));
        const QString hex = out.left(out.indexOf(QLatin1Char(' ')));
        QCOMPARE(hex.size(), 64);
        QCOMPARE(run({ S("sum"), S("--algo"), S("md5"), S("f") }), 0);
        QCOMPARE(out.left(out.indexOf(QLatin1Char(' '))).size(), 32);
        QCOMPARE(run({ S("sum"), S("--algo"), S("crc99"), S("f") }), code(Error::Unsupported));
        QCOMPARE(run({ S("sum"), S("--algo"), QString(), S("f") }), 2);
        QCOMPARE(run({ S("sum"), S("nothing") }), code(Error::NotFound));
    }

    void capabilities()
    {
        FakeServer *server = FakeServer::instance();
        server->capabilities.maxNameBytes = 255;
        QCOMPARE(run({ S("caps") }), 0);
        const QStringList lines = out.split(QLatin1Char('\n'));
        QVERIFY(lines.at(0).startsWith(S("capabilities: ")));
        QVERIFY(lines.at(0).contains(S("Symlinks")));
        QVERIFY(lines.at(0).contains(S("ServerCopy")));
        QVERIFY(lines.contains(S("checksums: sha256 md5")));
        QVERIFY(lines.contains(S("maxNameBytes: 255")));
        QCOMPARE(run({ S("caps"), S("--json") }), 0);
        const QJsonObject object = json().object();
        QVERIFY(object.value(S("capabilities")).toArray().contains(QJsonValue(S("Symlinks"))));
        QCOMPARE(object.value(S("checksums")).toArray().size(), 2);
        QCOMPARE(object.value(S("maxNameBytes")).toInt(), 255);
        server->capabilities.maxNameBytes = -1;
        QCOMPARE(run({ S("caps") }), 0);
        QVERIFY(out.contains(S("maxNameBytes: unknown")));
        QCOMPARE(run({ S("caps"), S("extra") }), 2);
    }

    void shares()
    {
        QCOMPARE(run({ S("shares") }), 2);
        QCOMPARE(runArgs({ S("shares"), S("extra") }), 2);
        if (!QFileInfo::exists(QStringLiteral(NETVFS_TEST_BACKEND_DIR "/libnetvfs-smb.so")))
            QSKIP("libnetvfs-smb.so is not built");
        const int result = runArgs({ S("--url"), S("smb://alice@localhost:1/share"), S("shares") });
        QVERIFY2(result != 0 && result != 2, qPrintable(err));
    }


    void discoverCommand()
    {
        QCOMPARE(runArgs({ S("discover"), S("--seconds"), S("x") }), 2);
        QCOMPARE(runArgs({ S("discover"), S("--seconds"), S("-1") }), 2);
        QCOMPARE(runArgs({ S("discover"), S("--seconds"), S("99999") }), 2);
        QCOMPARE(runArgs({ S("discover"), S("stray") }), 2);
        const int result = runArgs({ S("discover"), S("--seconds"), S("0") });
        QVERIFY2(result == 0 || result == code(Error::NetworkUnreachable), qPrintable(err));
    }

    void discoverMerging()
    {
        DiscoveredService ssh;
        ssh.instanceName = S("My NAS");
        ssh.serviceType = S("_ssh._tcp");
        ssh.provider = S("sftp");
        ssh.host = S("nas.local");
        ssh.port = 22;
        const QHostAddress lan(0xC0A80105u);
        ssh.addresses << lan;
        DiscoveredService sftp = ssh;
        sftp.serviceType = S("_sftp-ssh._tcp");
        DiscoveredService smb;
        smb.instanceName = S("My\tNAS");
        smb.serviceType = S("_smb._tcp");
        smb.provider = S("smb");
        smb.host = S("nas.local");
        smb.port = 445;

        const QVector<Cli::ServiceView> views = Cli::mergeServices({ ssh, smb, sftp });
        QCOMPARE(views.size(), 2);
        QMap<QString, Cli::ServiceView> byProvider;
        for (const Cli::ServiceView &view : views)
            byProvider.insert(view.service.provider, view);
        QCOMPARE(byProvider.value(S("sftp")).serviceTypes, QStringList({ S("_sftp-ssh._tcp"), S("_ssh._tcp") }));
        QCOMPARE(byProvider.value(S("sftp")).url, S("sftp://nas.local:22/"));
        QCOMPARE(byProvider.value(S("smb")).url, S("smb://nas.local:445"));
        QCOMPARE(Cli::serviceLine(byProvider.value(S("sftp"))),
                 S("sftp://nas.local:22/\tMy NAS\t_sftp-ssh._tcp,_ssh._tcp\t") + lan.toString());
        QCOMPARE(Cli::serviceLine(byProvider.value(S("smb"))), S("smb://nas.local:445\tMy NAS\t_smb._tcp\t"));
        DiscoveredService other = ssh;
        other.port = 2222;
        QCOMPARE(Cli::mergeServices({ ssh, other }).size(), 2);
    }


    void promptAuthentication()
    {
        FakeServer::instance()->otp = "123456";
        QCOMPARE(run({ S("ls"), QString() }), code(Error::AuthFailed));
        QBuffer input;
        input.setData("123456\n");
        QVERIFY(input.open(QIODevice::ReadOnly));
        QCOMPARE(runArgs({ S("--provider"), S("fake"), S("--host"), S("h"), S("--user"), S("user"), S("--prompt"),
                           S("ls"), QString() }, &input),
                 0);
        QVERIFY(err.contains(S("Verification code: ")));
        QVERIFY(!out.contains(S("Verification")));
        QBuffer wrong;
        wrong.setData("000000\n");
        QVERIFY(wrong.open(QIODevice::ReadOnly));
        QCOMPARE(runArgs({ S("--provider"), S("fake"), S("--host"), S("h"), S("--user"), S("user"), S("--prompt"),
                           S("ls"), QString() }, &wrong),
                 code(Error::AuthFailed));
    }

    void errorTextFromTheServerIsSanitised()
    {
        QVERIFY(run({ S("ls"), S("no\x1b]0;x\x07such") }) > 2);
        QVERIFY(err.startsWith(S("error: ")));
        QVERIFY(err.contains(S("no?]0;x?such")));
        QVERIFY(!err.contains(QChar(0x1b)));
        QVERIFY(!err.contains(QChar(0x07)));
    }

    void ctrlCAtAHiddenPromptRestoresEchoAndPassesTheSignalOn()
    {
        const int master = ::posix_openpt(O_RDWR | O_NOCTTY);
        QVERIFY(master >= 0);
        QVERIFY(::grantpt(master) == 0 && ::unlockpt(master) == 0);
        const int slave = ::open(::ptsname(master), O_RDWR | O_NOCTTY);
        QVERIFY(slave >= 0);
        struct sigaction counting = {};
        counting.sa_handler = countInterrupt;
        ::sigemptyset(&counting.sa_mask);
        struct sigaction original = {};
        QCOMPARE(::sigaction(SIGINT, &counting, &original), 0);
        interruptsSeen() = 0;
        Cli::Terminal terminal;
        const bool adopted = terminal.adopt(slave);
        const bool hidden = adopted && terminal.setEcho(false);
        termios whileHidden = {};
        const int hiddenRead = ::tcgetattr(master, &whileHidden);
        ::raise(SIGINT);
        termios afterSignal = {};
        const int shownRead = ::tcgetattr(master, &afterSignal);
        struct sigaction left = {};
        ::sigaction(SIGINT, &original, &left);
        ::close(master);
        QVERIFY(hidden);
        QCOMPARE(hiddenRead, 0);
        QVERIFY(!(whileHidden.c_lflag & ECHO));
        QCOMPARE(shownRead, 0);
        QVERIFY(afterSignal.c_lflag & ECHO);
        QCOMPARE(int(interruptsSeen()), 1);
        QVERIFY(left.sa_handler == countInterrupt);
    }

    void echoOnGivesTheSignalsBack()
    {
        const int master = ::posix_openpt(O_RDWR | O_NOCTTY);
        QVERIFY(master >= 0);
        QVERIFY(::grantpt(master) == 0 && ::unlockpt(master) == 0);
        const int slave = ::open(::ptsname(master), O_RDWR | O_NOCTTY);
        QVERIFY(slave >= 0);
        struct sigaction counting = {};
        counting.sa_handler = countInterrupt;
        ::sigemptyset(&counting.sa_mask);
        struct sigaction original = {};
        QCOMPARE(::sigaction(SIGTERM, &counting, &original), 0);
        Cli::Terminal terminal;
        const bool adopted = terminal.adopt(slave);
        const bool hidden = adopted && terminal.setEcho(false);
        struct sigaction whileHidden = {};
        ::sigaction(SIGTERM, nullptr, &whileHidden);
        const bool shown = terminal.setEcho(true);
        struct sigaction left = {};
        ::sigaction(SIGTERM, &original, &left);
        termios settings = {};
        const int read = ::tcgetattr(master, &settings);
        ::close(master);
        QVERIFY(hidden);
        QVERIFY(whileHidden.sa_handler != countInterrupt);
        QVERIFY(shown);
        QVERIFY(left.sa_handler == countInterrupt);
        QCOMPARE(read, 0);
        QVERIFY(settings.c_lflag & ECHO);
    }

    void promptHidesSecrets()
    {
        QBuffer input;
        input.setData("first\nsecond\r\n");
        QVERIFY(input.open(QIODevice::ReadOnly));
        QString shown;
        QTextStream prompts(&shown);
        EchoRecorder echo;
        Cli::TerminalPrompter prompter(&input, &prompts, &echo);
        AuthPrompt visible;
        visible.text = S("User: ");
        visible.echo = true;
        AuthPrompt hidden;
        hidden.text = S("Password: ");
        hidden.echo = false;
        QVector<QByteArray> answers;
        QVERIFY(prompter.answer(S("name"), S("instruction"), { hidden, visible }, &answers));
        QCOMPARE(answers, QVector<QByteArray>({ "first", "second" }));
        QCOMPARE(echo.calls, QVector<bool>({ false, true }));
        QVERIFY(shown.startsWith(S("name\ninstruction\nPassword: ")));
        QVERIFY(shown.contains(S("User: ")));
    }

    void promptRefusesWhenEchoCannotBeDisabled()
    {
        QBuffer input;
        input.setData("secret\n");
        QVERIFY(input.open(QIODevice::ReadOnly));
        QString shown;
        QTextStream prompts(&shown);
        EchoRecorder echo;
        echo.result = false;
        Cli::TerminalPrompter prompter(&input, &prompts, &echo);
        AuthPrompt hidden;
        hidden.text = S("Password: ");
        QVector<QByteArray> answers;
        QVERIFY(!prompter.answer(QString(), QString(), { hidden }, &answers));
        QVERIFY(answers.isEmpty());
        QCOMPARE(input.pos(), qint64(0));
    }

    void promptSanitisesServerText()
    {
        QBuffer input;
        input.setData("x\n");
        QVERIFY(input.open(QIODevice::ReadOnly));
        QString shown;
        QTextStream prompts(&shown);
        Cli::TerminalPrompter prompter(&input, &prompts, nullptr);
        AuthPrompt prompt;
        prompt.text = S("Code\x1b[2J: ");
        prompt.echo = true;
        QVector<QByteArray> answers;
        QVERIFY(prompter.answer(S("a\x07"), S("b\x1b]0;x"), { prompt }, &answers));
        QVERIFY(!shown.contains(QChar(0x1b)));
        QVERIFY(!shown.contains(QChar(0x07)));
        QVERIFY(shown.contains(S("Code?[2J: ")));
    }

    void promptEndOfInputDeclines()
    {
        QBuffer input;
        input.setData("one\n");
        QVERIFY(input.open(QIODevice::ReadOnly));
        QString shown;
        QTextStream prompts(&shown);
        Cli::TerminalPrompter prompter(&input, &prompts, nullptr);
        AuthPrompt prompt;
        prompt.text = S("? ");
        prompt.echo = true;
        QVector<QByteArray> answers;
        QVERIFY(!prompter.answer(QString(), QString(), { prompt, prompt }, &answers));
        QVERIFY(answers.isEmpty());
    }


    void moveOntoTheSameFileThroughALinkedFolderKeepsIt()
    {
        if (!localPluginAvailable())
            QSKIP("libnetvfs-local.so is not built");
        QTemporaryDir dir;
        const QString root = dir.path();
        QVERIFY(QDir(root).mkdir(S("real")));
        QVERIFY(QFile::link(dir.filePath(S("real")), dir.filePath(S("alias"))));
        QFile only(dir.filePath(S("real/f")));
        QVERIFY(only.open(QIODevice::WriteOnly));
        only.write("only copy");
        only.close();
        QCOMPARE(runLocal(root, { S("mv"), S("--replace"), S("real/f"), S("alias/f") }), 0);
        QVERIFY(only.open(QIODevice::ReadOnly));
        QCOMPARE(only.readAll(), QByteArray("only copy"));
        only.close();
        QCOMPARE(runLocal(root, { S("mv"), S("real/f"), S("alias/f") }), 0);
        QVERIFY(QFileInfo::exists(dir.filePath(S("real/f"))));

        QVERIFY(::link(QFile::encodeName(dir.filePath(S("real/f"))).constData(),
                       QFile::encodeName(dir.filePath(S("real/g"))).constData())
                == 0);
        QCOMPARE(runLocal(root, { S("mv"), S("real/g"), S("alias/f") }), code(Error::AlreadyExists));
        QCOMPARE(runLocal(root, { S("mv"), S("--replace"), S("real/g"), S("alias/f") }), 0);
        QVERIFY(!QFileInfo::exists(dir.filePath(S("real/g"))));
        QVERIFY(QFileInfo::exists(dir.filePath(S("real/f"))));

        QVERIFY(QDir(root).mkdir(S("other")));
        QVERIFY(::link(QFile::encodeName(dir.filePath(S("real/f"))).constData(),
                       QFile::encodeName(dir.filePath(S("other/f"))).constData())
                == 0);
        QCOMPARE(runLocal(root, { S("mv"), S("--replace"), S("other/f"), S("alias/f") }), 0);
        QVERIFY(!QFileInfo::exists(dir.filePath(S("other/f"))));
        QVERIFY(QFileInfo::exists(dir.filePath(S("real/f"))));
    }

    void localEndToEnd()
    {
        if (!localPluginAvailable())
            QSKIP("libnetvfs-local.so is not built");
        QTemporaryDir dir;
        QTemporaryDir outside;
        QVERIFY(QFile::link(outside.path(), dir.filePath(S("escape"))));
        QFile source(dir.filePath(S("source")));
        QVERIFY(source.open(QIODevice::WriteOnly));
        source.write("0123456789");
        source.close();
        QVERIFY(source.setPermissions(QFile::ReadOwner | QFile::WriteOwner));
        QFile keep(outside.filePath(S("keep")));
        QVERIFY(keep.open(QIODevice::WriteOnly));
        keep.write("k");
        keep.close();

        const QString root = dir.path();
        QCOMPARE(runLocal(root, { S("mkdir"), S("-p"), S("a/b") }), 0);
        QCOMPARE(runLocal(root, { S("put"), root + S("/source"), S("a/b/f") }), 0);
        QCOMPARE(runLocal(root, { S("ls"), S("-l"), S("a/b") }), 0);
        QVERIFY2(out.contains(QRegExp(S("^-rw------- \\S+ \\S+ 10 \\d{4}-\\d\\d-\\d\\dT\\d\\d:\\d\\d:\\d\\dZ - f\n$"))),
                 qPrintable(out));
        QCOMPARE(runLocal(root, { S("cat"), S("--offset"), S("3"), S("--length"), S("4"), S("a/b/f") }), 0);
        QCOMPARE(out, S("3456"));
        QCOMPARE(runLocal(root, { S("chmod"), S("640"), S("a/b/f") }), 0);
        QCOMPARE(runLocal(root, { S("stat"), S("a/b/f") }), 0);
        QVERIFY(out.startsWith(S("-rw-r-----")));
        QCOMPARE(runLocal(root, { S("touch"), S("--mtime"), S("2020-01-02T03:04:05Z"), S("a/b/f") }), 0);
        QCOMPARE(runLocal(root, { S("stat"), S("--json"), S("a/b/f") }), 0);
        QCOMPARE(json().object().value(S("modified")).toString(), S("2020-01-02T03:04:05Z"));
        QCOMPARE(runLocal(root, { S("touch"), S("a/created") }), 0);
        QCOMPARE(QFileInfo(dir.filePath(S("a/created"))).size(), qint64(0));

        QCOMPARE(runLocal(root, { S("sum"), S("a/b/f") }), 0);
        QCOMPARE(out.left(64).toLatin1(), QCryptographicHash::hash("0123456789", QCryptographicHash::Sha256).toHex());
        QCOMPARE(runLocal(root, { S("ln"), S("-s"), S("b/f"), S("a/link") }), 0);
        QCOMPARE(runLocal(root, { S("readlink"), S("a/link") }), 0);
        QCOMPARE(out, S("b/f\n"));
        QCOMPARE(runLocal(root, { S("lstat"), S("a/link") }), 0);
        QVERIFY(out.startsWith(S("l")));
        QCOMPARE(runLocal(root, { S("df"), S("") }), 0);
        QVERIFY(out.trimmed().toLongLong() > 0);
        QCOMPARE(runLocal(root, { S("caps") }), 0);
        QVERIFY(out.contains(S("Symlinks")));

        QCOMPARE(runLocal(root, { S("cp"), S("a/b/f"), S("a/copy") }), 0);
        QCOMPARE(runLocal(root, { S("cp"), S("a/b/f"), S("a/copy") }), code(Error::AlreadyExists));
        QCOMPARE(runLocal(root, { S("cp"), S("-r"), S("a"), S("a2") }), 0);
        QVERIFY(QFileInfo::exists(dir.filePath(S("a2/b/f"))));
        QCOMPARE(runLocal(root, { S("mv"), S("a2"), S("a3") }), 0);
        QCOMPARE(runLocal(root, { S("mv"), S("a3"), S("a") }), code(Error::AlreadyExists));
        QVERIFY(QFileInfo::exists(dir.filePath(S("a3/b/f"))));

        QCOMPARE(runLocal(root, { S("ln"), S("-s"), outside.path(), S("a3/out") }), 0);
        QCOMPARE(runLocal(root, { S("rm"), S("-r"), S("a3") }), 0);
        QVERIFY(!QFileInfo::exists(dir.filePath(S("a3"))));
        QVERIFY(QFileInfo::exists(outside.filePath(S("keep"))));
        QCOMPARE(runLocal(root, { S("rm"), S("a/b/f") }), 0);
        QCOMPARE(runLocal(root, { S("rmdir"), S("a/b") }), 0);
        QCOMPARE(runLocal(root, { S("rmdir"), S("a") }), code(Error::DirectoryNotEmpty));
    }
};

QTEST_GUILESS_MAIN(TestCli)
#include "tst_cli.moc"
