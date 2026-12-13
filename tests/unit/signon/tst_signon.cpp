// SPDX-License-Identifier: LGPL-2.1-or-later
#include "secretsource.h"

#include <SignOn/Identity>
#include <SignOn/IdentityInfo>

#include <QtCore/QProcess>
#include <QtCore/QTemporaryDir>
#include <QtDBus/QDBusConnection>
#include <QtDBus/QDBusConnectionInterface>
#include <QtTest/QtTest>

#include <csignal>

using namespace NetVfs;

namespace {
const char SignondService[] = "com.google.code.AccountsSSO.SingleSignOn";

QAtomicInt stalledAttempts;
QtMessageHandler testHandler = nullptr;

void countStalls(QtMsgType type, const QMessageLogContext &context, const QString &message)
{
    if (message.startsWith(QLatin1String("Credentials lookup got no answer")))
        stalledAttempts.fetchAndAddOrdered(1);
    testHandler(type, context, message);
}
}

class TestSignon : public QObject
{
    Q_OBJECT

private Q_SLOTS:
    void initTestCase()
    {
        if (QStandardPaths::findExecutable(QStringLiteral("signond")).isEmpty())
            QSKIP("signond is not installed");
        if (QStandardPaths::findExecutable(QStringLiteral("dbus-daemon")).isEmpty())
            QSKIP("dbus-daemon is not installed");
        QVERIFY(m_dir.isValid());
        const QString runtime = m_dir.filePath(QStringLiteral("runtime"));
        const QString config = m_dir.filePath(QStringLiteral("config"));
        QVERIFY(QDir().mkpath(runtime));
        QVERIFY(QFile::setPermissions(runtime, QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner));
        QVERIFY(QDir().mkpath(config));
        QFile busConfig(m_dir.filePath(QStringLiteral("bus.conf")));
        QVERIFY(busConfig.open(QIODevice::WriteOnly));
        busConfig.write(QStringLiteral(
            "<!DOCTYPE busconfig PUBLIC \"-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN\" "
            "\"http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd\">"
            "<busconfig><type>session</type><listen>unix:dir=%1</listen><standard_session_servicedirs/>"
            "<policy context=\"default\"><allow send_destination=\"*\" eavesdrop=\"true\"/>"
            "<allow eavesdrop=\"true\"/><allow own=\"*\"/></policy></busconfig>")
                           .arg(m_dir.path())
                           .toUtf8());
        busConfig.close();
        QProcessEnvironment env = QProcessEnvironment::systemEnvironment();
        env.insert(QStringLiteral("XDG_RUNTIME_DIR"), runtime);
        env.insert(QStringLiteral("XDG_CONFIG_HOME"), config);
        env.insert(QStringLiteral("SSO_DAEMON_TIMEOUT"), QStringLiteral("0"));
        m_bus.setProcessEnvironment(env);
        m_bus.start(QStringLiteral("dbus-daemon"),
                    { QStringLiteral("--nofork"), QStringLiteral("--print-address=1"),
                      QStringLiteral("--config-file=") + busConfig.fileName() });
        QVERIFY(m_bus.waitForReadyRead(10000));
        const QByteArray address = m_bus.readLine().trimmed();
        QVERIFY(!address.isEmpty());
        qputenv("DBUS_SESSION_BUS_ADDRESS", address);
        qputenv("XDG_RUNTIME_DIR", QFile::encodeName(runtime));
        testHandler = qInstallMessageHandler(countStalls);

        SignOn::IdentityInfo info;
        info.setUserName(QStringLiteral("alice"));
        info.setSecret(QStringLiteral("s3cret pass"), true);
        info.setMethod(QStringLiteral("password"), QStringList() << QStringLiteral("password"));
        info.setAccessControlList(QStringList() << QStringLiteral("*"));
        SignOn::Identity *identity = SignOn::Identity::newIdentity(info, this);
        QSignalSpy stored(identity, &SignOn::Identity::credentialsStored);
        identity->storeCredentials();
        QVERIFY(stored.wait(15000));
        m_credentialsId = stored.at(0).at(0).toUInt();
        delete identity;
    }

    void init()
    {
        stalledAttempts.storeRelease(0);
    }

    void cleanupTestCase()
    {
        if (testHandler)
            qInstallMessageHandler(testHandler);
        if (m_bus.state() != QProcess::NotRunning) {
            const uint pid = signondPid();
            if (pid)
                ::kill(pid_t(pid), SIGKILL);
            m_bus.kill();
            m_bus.waitForFinished(10000);
        }
    }

    void lookupLostWhileSignondDiesIsRetried()
    {
        const uint dying = signondPid();
        QVERIFY(dying != 0);
        QCOMPARE(::kill(pid_t(dying), SIGSTOP), 0);
        SignonSecretSource source;
        source.setAttemptTimeout(3000);
        QSignalSpy fetched(&source, &SecretSource::fetched);
        QSignalSpy failed(&source, &SecretSource::failed);
        source.fetch(m_credentialsId);
        QCOMPARE(::kill(pid_t(dying), SIGKILL), 0);
        QVERIFY(fetched.wait(15000));
        QCOMPARE(fetched.at(0).at(0).value<Credentials>().secret, QByteArray("s3cret pass"));
        QVERIFY(failed.isEmpty());
        QVERIFY(stalledAttempts.loadAcquire() >= 1);
        QVERIFY(signondPid() != dying);
    }

    void answeredLookupStartsNoFurtherAttemptWithinTwoTimeouts()
    {
        SignonSecretSource source;
        source.setAttemptTimeout(1000);
        QSignalSpy fetched(&source, &SecretSource::fetched);
        QSignalSpy failed(&source, &SecretSource::failed);
        source.fetch(m_credentialsId);
        QVERIFY(fetched.wait(15000));
        QTest::qWait(2000);
        QCOMPARE(fetched.count(), 1);
        QVERIFY(failed.isEmpty());
    }

    void lookupWithoutAnswerFailsAfterItsAttempts()
    {
        const uint pid = signondPid();
        QVERIFY(pid != 0);
        QCOMPARE(::kill(pid_t(pid), SIGSTOP), 0);
        SignonSecretSource source;
        source.setAttemptTimeout(300);
        QSignalSpy fetched(&source, &SecretSource::fetched);
        QSignalSpy failed(&source, &SecretSource::failed);
        source.fetch(m_credentialsId);
        const bool answered = failed.wait(15000);
        ::kill(pid_t(pid), SIGCONT);
        QVERIFY(answered);
        QCOMPARE(failed.count(), 1);
        QCOMPARE(failed.at(0).at(0).value<Result>().error(), Error::Timeout);
        QVERIFY(fetched.isEmpty());
        QCOMPARE(stalledAttempts.loadAcquire(), 3);
    }

private:
    static uint signondPid()
    {
        QDBusConnectionInterface *bus = QDBusConnection::sessionBus().interface();
        if (!bus || !bus->isServiceRegistered(QLatin1String(SignondService)))
            return 0;
        return bus->servicePid(QLatin1String(SignondService));
    }

    QTemporaryDir m_dir;
    quint32 m_credentialsId = 0;
    QProcess m_bus;
};

QTEST_GUILESS_MAIN(TestSignon)
#include "tst_signon.moc"
