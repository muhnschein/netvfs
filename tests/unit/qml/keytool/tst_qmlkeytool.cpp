// SPDX-License-Identifier: LGPL-2.1-or-later
#include "fakebackend.h"
#include "netvfshelpers.h"
#include "sshkeys.h"
#include "sshkeytool.h"
#include "waituntil.h"
#include "../qmltestutil.h"

#include <QtCore/QDir>
#include <QtCore/QFileInfo>
#include <QtCore/QMutexLocker>
#include <QtCore/QSemaphore>
#include <QtCore/QTemporaryDir>
#include <QtCore/QUrl>
#include <QtTest/QtTest>

using namespace NetVfs;
using NetVfs::Test::FakeServer;
using NetVfsUi::SshKeyTool;

namespace {
const QByteArray PrivateKey("-----BEGIN OPENSSH PRIVATE KEY-----\nAAAAfake\n-----END OPENSSH PRIVATE KEY-----\n");
const QString PublicLine = QStringLiteral("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFake sailfish-backup");

class FakeKeyTools : public SshKeyTools
{
public:
    QSemaphore *gate = nullptr;

    Result generate(SshKeyMaterial *out) override
    {
        if (gate)
            gate->acquire();
        fill(out, QStringLiteral("ssh-ed25519"));
        return Result();
    }

    Result importKey(const QByteArray &contents, const QByteArray &passphrase, SshKeyMaterial *out) override
    {
        if (contents.contains("DSA"))
            return Result(Error::Unsupported, QStringLiteral("DSA keys are not supported"));
        if (contents.contains("COSTLY"))
            return Result(Error::Unsupported, QStringLiteral("Opening this key would take too long"),
                          QString::fromLatin1(KeyTooCostlyDetail));
        if (contents.startsWith("ssh-"))
            return Result(Error::Unsupported, QStringLiteral("This is a public key"), QString::fromLatin1(KeyPublicDetail));
        if (contents.startsWith("PuTTY"))
            return Result(Error::Unsupported, QStringLiteral("PuTTY"), QString::fromLatin1(KeyPuttyDetail));
        if (contents.startsWith("%PDF"))
            return Result(Error::Unsupported, QStringLiteral("The file is not"), QString::fromLatin1(KeyNoneDetail));
        if (contents.contains("ENCRYPTED") && passphrase != "open sesame")
            return Result(Error::AuthFailed);
        if (!contents.contains("PRIVATE KEY"))
            return Result(Error::Internal, QStringLiteral("not a key"));
        fill(out, QStringLiteral("ecdsa-sha2-nistp256"));
        return Result();
    }

    Result describe(const QByteArray &privateKey, SshKeyMaterial *out) override
    {
        Q_UNUSED(privateKey)
        Q_UNUSED(out)
        return Result(Error::Unsupported);
    }

private:
    static void fill(SshKeyMaterial *out, const QString &algorithm)
    {
        out->privateKey = QByteArray(PrivateKey.constData(), PrivateKey.size());
        out->algorithm = algorithm;
        out->publicLine = PublicLine;
        out->fingerprint = QStringLiteral("SHA256:fake");
    }
};

QVariantMap sftpParams(const QString &pin, const QString &provider = QStringLiteral("fake"))
{
    QVariantMap options;
    options.insert(QStringLiteral("auth_mode"), QStringLiteral("publickey"));
    if (!pin.isEmpty())
        options.insert(QStringLiteral("host_key"), pin);
    QVariantMap params;
    params.insert(QStringLiteral("provider"), provider);
    params.insert(QStringLiteral("host"), QStringLiteral("server.example"));
    params.insert(QStringLiteral("username"), QStringLiteral("user"));
    params.insert(QStringLiteral("options"), options);
    return params;
}

ServerIdentity serverIdentity()
{
    ServerIdentity identity;
    identity.algorithm = QStringLiteral("ssh-ed25519");
    identity.publicKey = QByteArray("\x00\x00\x00\x0bssh-ed25519 host", 20);
    return identity;
}

bool logHas(const QString &entry)
{
    FakeServer *server = FakeServer::instance();
    QMutexLocker lock(&server->mutex);
    return server->log.contains(entry);
}
}

class TestQmlKeyTool : public QObject
{
    Q_OBJECT

private:
    FakeKeyTools tools;
    QTemporaryDir dir;

    QString writeFile(const QString &name, const QByteArray &contents)
    {
        QFile file(dir.filePath(name));
        if (!file.open(QIODevice::WriteOnly))
            return QString();
        file.write(contents);
        return file.fileName();
    }

    void makeReady(SshKeyTool *tool)
    {
        QSignalSpy changed(tool, &SshKeyTool::stateChanged);
        tool->generate();
        QTRY_COMPARE(tool->state(), SshKeyTool::State::Ready);
    }

private slots:
    void initTestCase()
    {
        QVERIFY(dir.isValid());
        QVERIFY(Test::installEngineeringEnglish(this));
        qputenv("NETVFS_BACKEND_PATH", NETVFS_TEST_FAKE_BACKEND_DIR);
        qputenv("NETVFS_RS_LIB", NETVFS_TEST_RS_RELEASE_LIB);
    }

    void init()
    {
        FakeServer::instance()->reset();
        tools.gate = nullptr;
    }

    void generate()
    {
        SshKeyTool tool(&tools, nullptr);
        QVERIFY(tool.available());
        QCOMPARE(tool.state(), SshKeyTool::State::Empty);
        QVERIFY(tool.secret().isEmpty());
        tool.generate();
        QCOMPARE(tool.state(), SshKeyTool::State::Working);
        QTRY_COMPARE(tool.state(), SshKeyTool::State::Ready);
        QVERIFY(tool.hasKey());
        QCOMPARE(tool.algorithm(), QStringLiteral("ssh-ed25519"));
        QCOMPARE(tool.publicKey(), PublicLine);
        QCOMPARE(tool.fingerprint(), QStringLiteral("SHA256:fake"));
        QVERIFY(tool.errorText().isEmpty());

        const QString secret = tool.secret();
        QCOMPARE(secret, QStringLiteral("netvfs-key-v1:") + QString::fromLatin1(PrivateKey.toBase64()));
        QByteArray decoded;
        QVERIFY(decodeKeySecret(secret.toLatin1(), &decoded));
        QCOMPARE(decoded, PrivateKey);

        tool.clear();
        QCOMPARE(tool.state(), SshKeyTool::State::Empty);
        QVERIFY(!tool.hasKey());
        QVERIFY(tool.secret().isEmpty());
        QVERIFY(tool.publicKey().isEmpty());
    }

    void importPlain()
    {
        SshKeyTool tool(&tools, nullptr);
        tool.importFile(writeFile(QStringLiteral("id_ecdsa"), PrivateKey));
        QTRY_COMPARE(tool.state(), SshKeyTool::State::Ready);
        QCOMPARE(tool.algorithm(), QStringLiteral("ecdsa-sha2-nistp256"));
        QVERIFY(!tool.secret().isEmpty());
    }

    void importFileUrl()
    {
        SshKeyTool tool(&tools, nullptr);
        const QString path = writeFile(QStringLiteral("id url"), PrivateKey);
        tool.importFile(QUrl::fromLocalFile(path).toString());
        QTRY_COMPARE(tool.state(), SshKeyTool::State::Ready);
    }

    void importEncrypted()
    {
        const QString path = writeFile(QStringLiteral("id_encrypted"), "ENCRYPTED " + PrivateKey);
        SshKeyTool tool(&tools, nullptr);
        tool.importFile(path);
        QTRY_COMPARE(tool.state(), SshKeyTool::State::NeedsPassphrase);
        QVERIFY(tool.errorText().isEmpty());
        QVERIFY(!tool.hasKey());
        tool.importFile(path, QStringLiteral("wrong"));
        QTRY_VERIFY(tool.state() != SshKeyTool::State::Working);
        QCOMPARE(tool.state(), SshKeyTool::State::NeedsPassphrase);
        QCOMPARE(tool.errorText(), QStringLiteral("Incorrect passphrase"));
        tool.importFile(path, QStringLiteral("open sesame"));
        QTRY_COMPARE(tool.state(), SshKeyTool::State::Ready);
        QVERIFY(tool.errorText().isEmpty());
    }

    void importRejected_data()
    {
        QTest::addColumn<QString>("name");
        QTest::addColumn<QByteArray>("contents");
        QTest::addColumn<QString>("text");
        QTest::addColumn<QString>("detail");
        QTest::newRow("dsa") << "id_dsa" << QByteArray("DSA PRIVATE KEY")
                             << "This key type is not supported. Use an Ed25519 or ECDSA key, or create a new one." << "DSA keys are not supported";
        QTest::newRow("too costly") << "id_ed25519" << QByteArray("COSTLY OPENSSH PRIVATE KEY")
                                    << "This key takes too long to unlock on this device. Create a new key." << "";
        QTest::newRow("public key") << "id_ed25519.pub" << QByteArray("ssh-ed25519 AAAA")
                                    << "This is a public key. Choose the private key file." << "";
        QTest::newRow("putty") << "id.ppk" << QByteArray("PuTTY-User-Key-File-3")
                               << "PuTTY keys are not supported. Export the key in OpenSSH format." << "";
        QTest::newRow("another file") << "a.pdf" << QByteArray("%PDF")
                                      << "This file is not a valid private key" << "";
        QTest::newRow("not a key") << "notes.txt" << QByteArray("hello")
                                   << "This file is not a valid private key" << "not a key";
        QTest::newRow("too large") << "huge" << QByteArray(70 * 1024, 'x')
                                   << "This file is not a valid private key"
                                   << "The file is too large to be a private key";
    }

    void importRejected()
    {
        QFETCH(QString, name);
        QFETCH(QByteArray, contents);
        QFETCH(QString, text);
        QFETCH(QString, detail);
        SshKeyTool tool(&tools, nullptr);
        QTest::ignoreMessage(QtWarningMsg, qPrintable(QStringLiteral("SSH key action failed: \"%1\"").arg(detail)));
        tool.importFile(writeFile(name, contents));
        QTRY_COMPARE(tool.state(), SshKeyTool::State::Failed);
        QCOMPARE(tool.errorText(), text);
        QCOMPARE(tool.errorDetail(), detail);
        QVERIFY(tool.secret().isEmpty());
    }

    void importMissingFile()
    {
        SshKeyTool tool(&tools, nullptr);
        tool.importFile(dir.filePath(QStringLiteral("does-not-exist")));
        QTRY_COMPARE(tool.state(), SshKeyTool::State::Failed);
        QCOMPARE(tool.errorText(), QStringLiteral("This file is not a valid private key"));
    }

    void failedImportForgetsOldKey()
    {
        SshKeyTool tool(&tools, nullptr);
        makeReady(&tool);
        tool.importFile(writeFile(QStringLiteral("bad"), "hello"));
        QTRY_COMPARE(tool.state(), SshKeyTool::State::Failed);
        QVERIFY(tool.secret().isEmpty());
        QVERIFY(tool.publicKey().isEmpty());
    }

    void unavailable()
    {
        SshKeyTool tool(nullptr, nullptr);
        QVERIFY(!tool.available());
        tool.generate();
        QCOMPARE(tool.state(), SshKeyTool::State::Failed);
        QCOMPARE(tool.errorText(), QStringLiteral("Support for this server type is not installed"));
        tool.importFile(writeFile(QStringLiteral("k"), PrivateKey));
        QCOMPARE(tool.state(), SshKeyTool::State::Failed);
    }

    void defaultToolsWithoutPlugin()
    {
        const QByteArray saved = qgetenv("NETVFS_BACKEND_PATH");
        qputenv("NETVFS_BACKEND_PATH", dir.path().toLocal8Bit());
        SshKeyTool tool;
        qputenv("NETVFS_BACKEND_PATH", saved);
        if (tool.available())
            QSKIP("An SFTP backend is installed on this host");
        tool.generate();
        QCOMPARE(tool.state(), SshKeyTool::State::Failed);
    }

    void realSftpPlugin()
    {
        if (!QFileInfo::exists(QStringLiteral(NETVFS_TEST_BACKEND_DIR "/libnetvfs-sftp.so")))
            QSKIP("SFTP backend not built");
        const QByteArray saved = qgetenv("NETVFS_BACKEND_PATH");
        qputenv("NETVFS_BACKEND_PATH", NETVFS_TEST_BACKEND_DIR);
        qputenv("NETVFS_RS_LIB", NETVFS_TEST_RS_RELEASE_LIB);
        SshKeyTool tool;
        qputenv("NETVFS_BACKEND_PATH", saved);
        QVERIFY(tool.available());
        tool.generate();
        QTRY_COMPARE(tool.state(), SshKeyTool::State::Ready);
        QVERIFY(tool.publicKey().startsWith(QStringLiteral("ssh-ed25519 ")));
        QVERIFY(tool.fingerprint().startsWith(QStringLiteral("SHA256:")));
        QVERIFY(tool.secret().startsWith(QStringLiteral("netvfs-key-v1:")));
    }

    void cancelGeneration()
    {
        QSemaphore gate;
        tools.gate = &gate;
        SshKeyTool tool(&tools, nullptr);
        tool.generate();
        QCOMPARE(tool.state(), SshKeyTool::State::Working);
        tool.cancel();
        QCOMPARE(tool.state(), SshKeyTool::State::Empty);
        gate.release();
        QVERIFY(TestWait::stillAfter(100, [&tool]() { return tool.state() == SshKeyTool::State::Empty; }));
        QVERIFY(tool.secret().isEmpty());
        tool.cancel();
        QCOMPARE(tool.state(), SshKeyTool::State::Empty);
    }

    void installWithPassword()
    {
        FakeServer *server = FakeServer::instance();
        server->identity = serverIdentity();
        SshKeyTool tool(&tools, nullptr);
        makeReady(&tool);
        QSignalSpy changed(&tool, &SshKeyTool::installStateChanged);
        tool.installWithPassword(sftpParams(serverIdentity().toPin()), QStringLiteral("secret"));
        QCOMPARE(tool.installState(), SshKeyTool::InstallState::Installing);
        QTRY_COMPARE(tool.installState(), SshKeyTool::InstallState::Installed);
        QVERIFY(tool.installErrorText().isEmpty());
        QCOMPARE(server->fileData(QStringLiteral(".ssh/authorized_keys")), PublicLine.toUtf8() + '\n');
        QVERIFY(logHas(QStringLiteral("authenticate")));
        QVERIFY(changed.count() >= 2);
        QCOMPARE(tool.state(), SshKeyTool::State::Ready);
    }

    void installWrongPassword()
    {
        SshKeyTool tool(&tools, nullptr);
        makeReady(&tool);
        tool.installWithPassword(sftpParams(QString()), QStringLiteral("wrong"));
        QTRY_COMPARE(tool.installState(), SshKeyTool::InstallState::InstallFailed);
        QCOMPARE(tool.installErrorText(),
                 QStringLiteral("Incorrect password. The key was not installed."));
        QVERIFY(!tool.installErrorDetail().isEmpty());
        QVERIFY(!FakeServer::instance()->exists(QStringLiteral(".ssh/authorized_keys")));
    }

    void installAKeyInTheFormTheServerTakes()
    {
        FakeServer *server = FakeServer::instance();
        server->identity = serverIdentity();
        server->acceptedKeyText = "BEGIN SSH2 PUBLIC KEY";
        SshKeyTool tool(&tools, nullptr);
        makeReady(&tool);
        tool.installWithPassword(sftpParams(serverIdentity().toPin()), QStringLiteral("secret"));
        QTRY_COMPARE(tool.installState(), SshKeyTool::InstallState::Installed);
        QCOMPARE(server->liveBackends, 0);
        QCOMPARE(server->lastParams.option(QStringLiteral("auth_mode")), QStringLiteral("publickey"));
    }

    void installAKeyTheServerDoesNotAccept()
    {
        FakeServer *server = FakeServer::instance();
        server->identity = serverIdentity();
        server->acceptedKeyText = "none of these";
        SshKeyTool tool(&tools, nullptr);
        makeReady(&tool);
        tool.installWithPassword(sftpParams(serverIdentity().toPin()), QStringLiteral("secret"));
        QTRY_COMPARE(tool.installState(), SshKeyTool::InstallState::InstallFailed);
        QCOMPARE(tool.installErrorText(),
                 QStringLiteral("The key was saved, but the server does not accept it. "
                                "Check the SSH settings on the server."));
        QVERIFY(tool.installErrorDetail().isEmpty());
        QCOMPARE(server->fileData(QStringLiteral(".ssh/authorized_keys")), PublicLine.toUtf8() + '\n');
    }

    void installWhereTheKeyCannotBeSaved_data()
    {
        QTest::addColumn<int>("error");
        QTest::addColumn<QString>("text");
        const QString byHand = QStringLiteral("Could not save the key on the server. Add it there yourself.");
        QTest::newRow("no permission") << int(Error::PermissionDenied) << byHand;
        QTest::newRow("no such folder") << int(Error::NotFound) << byHand;
        QTest::newRow("server error") << int(Error::ProtocolError) << byHand;
        QTest::newRow("full") << int(Error::NoSpace) << "Not enough space on the server";
        QTest::newRow("read-only") << int(Error::ReadOnlyFilesystem) << "Server storage is read-only";
        QTest::newRow("lost") << int(Error::ConnectionLost) << "Connection lost";
        QTest::newRow("silent") << int(Error::Timeout) << "Server did not respond. Try again later.";
        QTest::newRow("unreachable") << int(Error::NetworkUnreachable)
                                     << "Could not connect to server. Check the server address, port and network connection.";
        QTest::newRow("canceled") << int(Error::Canceled) << "Canceled";
    }

    void installWhereTheKeyCannotBeSaved()
    {
        QFETCH(int, error);
        QFETCH(QString, text);
        FakeServer::instance()->identity = serverIdentity();
        FakeServer::instance()->failOps.insert(QStringLiteral("makeDir"), Result(Error(error)));
        SshKeyTool tool(&tools, nullptr);
        makeReady(&tool);
        tool.installWithPassword(sftpParams(serverIdentity().toPin()), QStringLiteral("secret"));
        QTRY_COMPARE(tool.installState(), SshKeyTool::InstallState::InstallFailed);
        QCOMPARE(tool.installErrorText(), text);
    }

    void installChecksPin()
    {
        FakeServer::instance()->identity = serverIdentity();
        SshKeyTool tool(&tools, nullptr);
        makeReady(&tool);
        tool.installWithPassword(sftpParams(QStringLiteral("ssh-ed25519 AAAAother")), QStringLiteral("secret"));
        QTRY_COMPARE(tool.installState(), SshKeyTool::InstallState::InstallFailed);
        QVERIFY(!logHas(QStringLiteral("authenticate")));
    }

    void installPreconditions()
    {
        SshKeyTool tool(&tools, nullptr);
        tool.installWithPassword(sftpParams(QString()), QStringLiteral("secret"));
        QCOMPARE(tool.installState(), SshKeyTool::InstallState::InstallFailed);
        QCOMPARE(tool.installErrorText(), QStringLiteral("An error has occurred"));

        makeReady(&tool);
        tool.installWithPassword(sftpParams(QString(), QStringLiteral("nope")), QStringLiteral("secret"));
        QCOMPARE(tool.installState(), SshKeyTool::InstallState::InstallFailed);
        QCOMPARE(tool.installErrorText(), QStringLiteral("Support for this server type is not installed"));
    }

    void cancelInstall()
    {
        FakeServer::instance()->chunkDelayMs = 400;
        SshKeyTool tool(&tools, nullptr);
        makeReady(&tool);
        tool.installWithPassword(sftpParams(QString()), QStringLiteral("secret"));
        QTRY_VERIFY(logHas(QStringLiteral("authenticate")));
        tool.cancel();
        QCOMPARE(tool.installState(), SshKeyTool::InstallState::InstallIdle);
        QVERIFY(TestWait::stillAfter(600, [&tool]() {
            return tool.installState() == SshKeyTool::InstallState::InstallIdle;
        }));
        tool.clear();
        QCOMPARE(tool.installState(), SshKeyTool::InstallState::InstallIdle);
    }
};

QTEST_GUILESS_MAIN(TestQmlKeyTool)
#include "tst_qmlkeytool.moc"
