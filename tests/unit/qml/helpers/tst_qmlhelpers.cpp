// SPDX-License-Identifier: LGPL-2.1-or-later
#include "errortexts.h"
#include "netvfshelpers.h"
#include "../qmltestutil.h"

#include <QtCore/QSet>
#include <QtCore/QTemporaryDir>
#include <QtTest/QtTest>

using namespace NetVfs;
using NetVfsUi::Helpers;

namespace {
QVariantMap sftpParams()
{
    QVariantMap options;
    options.insert(QStringLiteral("auth_mode"), QStringLiteral("publickey"));
    options.insert(QStringLiteral("host_key"), QStringLiteral("ssh-ed25519 AAAA"));
    options.insert(QStringLiteral("public_key"), QStringLiteral("ssh-ed25519 BBBB sailfish-backup"));
    options.insert(QStringLiteral("host_key_seen"), QStringLiteral("ssh-ed25519 CCCC"));
    QVariantMap params;
    params.insert(QStringLiteral("provider"), QStringLiteral("sftp"));
    params.insert(QStringLiteral("host"), QStringLiteral(" nas.example "));
    params.insert(QStringLiteral("port"), 2222);
    params.insert(QStringLiteral("username"), QStringLiteral("alice "));
    params.insert(QStringLiteral("options"), options);
    return params;
}

QVariantMap smbParams(const QString &profile = QString())
{
    QVariantMap options;
    options.insert(QStringLiteral("share"), QStringLiteral("backup"));
    if (!profile.isEmpty())
        options.insert(QStringLiteral("security_profile"), profile);
    QVariantMap params;
    params.insert(QStringLiteral("provider"), QStringLiteral("smb"));
    params.insert(QStringLiteral("host"), QStringLiteral("nas"));
    params.insert(QStringLiteral("username"), QStringLiteral("bob"));
    params.insert(QStringLiteral("options"), options);
    return params;
}
}

class TestQmlHelpers : public QObject
{
    Q_OBJECT

private:
    Helpers helpers;
    NetVfsUi::InputRules input;
    QTemporaryDir accountsDir;

private slots:
    void initTestCase()
    {
        QVERIFY(accountsDir.isValid());
        qputenv("ACCOUNTS", accountsDir.path().toLocal8Bit());
        qputenv("AG_SERVICES", accountsDir.path().toLocal8Bit());
        qputenv("AG_PROVIDERS", accountsDir.path().toLocal8Bit());
        QVERIFY2(Test::installEngineeringEnglish(this), "netvfs_eng_en.qm missing from the build tree");
    }

    void constants()
    {
        QCOMPARE(helpers.defaultBackupsPath(), QStringLiteral("Sailfish OS/Backups"));
        QCOMPARE(helpers.credentialsApplication(), QStringLiteral("netvfs"));
        QCOMPARE(helpers.credentialsName(), QStringLiteral("default"));
        QCOMPARE(helpers.backupsPathKey(), QStringLiteral("backups_path"));
        QCOMPARE(input.defaultPort(QStringLiteral("sftp")), 22);
        QCOMPARE(input.defaultPort(QStringLiteral("smb")), 445);
        QCOMPARE(input.defaultPort(QStringLiteral("webdav")), 443);
        QCOMPARE(input.defaultPort(QStringLiteral("ftps")), 21);
        QCOMPARE(input.defaultPort(QStringLiteral("fake")), 0);
        QCOMPARE(helpers.backupServiceName(QStringLiteral("smb")), QStringLiteral("smb-backup"));
    }

    void providerInstalled()
    {
        qputenv("NETVFS_BACKEND_PATH", NETVFS_TEST_FAKE_BACKEND_DIR);
        QVERIFY(helpers.isProviderInstalled(QStringLiteral("fake")));
        QVERIFY(!helpers.isProviderInstalled(QStringLiteral("nope")));
    }

    void host_data()
    {
        QTest::addColumn<QString>("host");
        QTest::addColumn<QString>("problem");
        const QString invalid = QStringLiteral("Server address is not valid");
        const QString notOnlyHost = QStringLiteral("Enter only the server address, without https:// or a path");
        const QString port = QStringLiteral("Enter the port under Advanced");
        QTest::newRow("empty") << "  " << "Server address is required";
        QTest::newRow("url") << "sftp://nas" << notOnlyHost;
        QTest::newRow("https url") << "https://alice@cloud.example.com" << notOnlyHost;
        QTest::newRow("windows path") << "\\\\nas\\backup" << notOnlyHost;
        QTest::newRow("user") << "bob@nas" << "Enter the username in its own field";
        QTest::newRow("name") << "nas.example.org" << "";
        QTest::newRow("trailing dot") << "nas.example.org." << "";
        QTest::newRow("short") << "nas" << "";
        QTest::newRow("mdns") << "nas.local" << "";
        QTest::newRow("underscore") << "my_nas" << "";
        QTest::newRow("ipv4") << "192.168.1.10" << "";
        QTest::newRow("ipv6") << "fe80::1" << "";
        QTest::newRow("ipv6 brackets") << "[2001:db8::2]" << "";
        QTest::newRow("ipv6 zone") << "fe80::1%wlan0" << "";
        QTest::newRow("idn") << QStringLiteral("bücher.example") << "";
        QTest::newRow("space") << "my nas" << invalid;
        QTest::newRow("leading hyphen") << "-nas.example" << invalid;
        QTest::newRow("trailing hyphen") << "nas-.example" << invalid;
        QTest::newRow("empty label") << "nas..example" << invalid;
        QTest::newRow("label 63") << QString(63, QLatin1Char('a')) + QStringLiteral(".example") << "";
        QTest::newRow("label 64") << QString(64, QLatin1Char('a')) + QStringLiteral(".example") << invalid;
        QTest::newRow("path") << "nas/share" << notOnlyHost;
        QTest::newRow("one colon") << "nas:22" << port;
        QTest::newRow("ipv4 with port") << "192.168.1.10:5006" << port;
        QTest::newRow("ipv6 with port") << "[2001:db8::2]:445" << port;
        QTest::newRow("colon without port") << "nas:" << invalid;
        QTest::newRow("not a port") << "nas:smb" << invalid;
        QTest::newRow("hex with port") << "ab:12" << port;
    }

    void host()
    {
        QFETCH(QString, host);
        QFETCH(QString, problem);
        QCOMPARE(input.hostProblem(host), problem);
    }

    void port_data()
    {
        QTest::addColumn<QString>("port");
        QTest::addColumn<bool>("ok");
        QTest::addColumn<int>("value");
        QTest::newRow("empty") << "" << true << 0;
        QTest::newRow("default") << "22" << true << 22;
        QTest::newRow("spaces") << " 2222 " << true << 2222;
        QTest::newRow("min") << "1" << true << 1;
        QTest::newRow("max") << "65535" << true << 65535;
        QTest::newRow("zero") << "0" << false << 0;
        QTest::newRow("too big") << "65536" << false << 0;
        QTest::newRow("letters") << "22a" << false << 0;
        QTest::newRow("negative") << "-1" << false << 0;
        QTest::newRow("six digits") << "000022" << false << 0;
    }

    void port()
    {
        QFETCH(QString, port);
        QFETCH(bool, ok);
        QFETCH(int, value);
        QCOMPARE(input.portProblem(port).isEmpty(), ok);
        if (!ok)
            QCOMPARE(input.portProblem(port), QStringLiteral("Port must be between 1 and 65535"));
        QCOMPARE(input.portValue(port), value);
    }

    void userName()
    {
        QCOMPARE(input.userNameProblem(QStringLiteral(" ")), QStringLiteral("Username is required"));
        QCOMPARE(input.userNameProblem(QStringLiteral("alice")), QString());
        QCOMPARE(input.userNameProblem(QStringLiteral("WORKGROUP\\alice")), QString());
        QCOMPARE(input.userNameProblem(QStringLiteral("ali\tce")),
                 QStringLiteral("Username contains invalid characters"));
    }

    void share_data()
    {
        QTest::addColumn<QString>("share");
        QTest::addColumn<QString>("problem");
        const QString invalid = QStringLiteral("Share name is not valid");
        const QString path = QStringLiteral("Enter only the share name, without folders");
        QTest::newRow("empty") << "" << "Share is required";
        QTest::newRow("ok") << "backup" << "";
        QTest::newRow("dollar") << "backup$" << "";
        QTest::newRow("slash") << "backup/sub" << path;
        QTest::newRow("backslash") << "\\\\nas\\backup" << path;
        QTest::newRow("colon") << "back:up" << invalid;
        QTest::newRow("dot") << "backup." << invalid;
        QTest::newRow("80") << QString(80, QLatin1Char('s')) << "";
        QTest::newRow("81") << QString(81, QLatin1Char('s')) << invalid;
    }

    void share()
    {
        QFETCH(QString, share);
        QFETCH(QString, problem);
        QCOMPARE(input.shareProblem(share), problem);
    }

    void backupsPath_data()
    {
        QTest::addColumn<QString>("provider");
        QTest::addColumn<QString>("path");
        QTest::addColumn<QString>("problem");
        QTest::addColumn<QString>("clean");
        const QString dots = QStringLiteral("\".\" and \"..\" cannot be used as folder names");
        QTest::newRow("empty") << "sftp" << " " << "Backup folder is required" << "";
        QTest::newRow("default") << "sftp" << "Sailfish OS/Backups" << "" << "Sailfish OS/Backups";
        QTest::newRow("absolute sftp") << "sftp" << "/srv//backup/" << "" << "/srv/backup";
        QTest::newRow("absolute smb") << "smb" << "/srv//backup/" << "" << "srv/backup";
        QTest::newRow("trimmed") << "smb" << "  a/b  " << "" << "a/b";
        QTest::newRow("dotdot") << "sftp" << "a/../b" << dots << "";
        QTest::newRow("dot") << "smb" << "./b" << dots << "";
        QTest::newRow("colon sftp") << "sftp" << "a:b" << "" << "a:b";
        QTest::newRow("colon smb") << "smb" << "x/a:b"
                                   << "\"a:b\" is not a valid folder name. Names cannot contain \\ : * ? \" < > | "
                                      "or end in a space or dot." << "x/a:b";
        QTest::newRow("trailing space smb") << "smb" << "a /b"
                                            << "\"a \" is not a valid folder name. Names cannot contain \\ : * ? \" < > | "
                                               "or end in a space or dot." << "a /b";
        QTest::newRow("trailing dot smb") << "smb" << "a./b"
                                          << "\"a.\" is not a valid folder name. Names cannot contain \\ : * ? \" < > | "
                                             "or end in a space or dot." << "a./b";
        QTest::newRow("question smb") << "smb" << "why?" << "\"why?\" is not a valid folder name. Names cannot "
                                                            "contain \\ : * ? \" < > | or end in a space or dot." << "why?";
    }

    void backupsPath()
    {
        QFETCH(QString, provider);
        QFETCH(QString, path);
        QFETCH(QString, problem);
        QFETCH(QString, clean);
        QCOMPARE(input.backupsPathProblem(provider, path), problem);
        QCOMPARE(input.cleanBackupsPath(provider, path), clean);
    }

    void accountLabel()
    {
        QCOMPARE(helpers.accountLabel(sftpParams()), QStringLiteral("alice@nas.example"));
        QCOMPARE(helpers.accountLabel(smbParams()), QStringLiteral("bob@nas/backup"));
        QVariantMap guest = smbParams();
        guest.insert(QStringLiteral("host"), QStringLiteral("[2001:db8::2]"));
        guest.remove(QStringLiteral("username"));
        QCOMPARE(helpers.accountLabel(guest), QStringLiteral("2001:db8::2/backup"));
        guest.remove(QStringLiteral("options"));
        QCOMPARE(helpers.accountLabel(guest), QStringLiteral("2001:db8::2"));
    }

    void makeParams()
    {
        QVariantMap options;
        options.insert(QStringLiteral("share"), QStringLiteral("backup"));
        const QVariantMap params = helpers.makeParams(QStringLiteral("smb"), QStringLiteral(" [fe80::1] "),
                                                      QStringLiteral("4445"), QStringLiteral(" bob "), options);
        QCOMPARE(params.value(QStringLiteral("provider")).toString(), QStringLiteral("smb"));
        QCOMPARE(params.value(QStringLiteral("host")).toString(), QStringLiteral("fe80::1"));
        QCOMPARE(params.value(QStringLiteral("port")).toInt(), 4445);
        QCOMPARE(params.value(QStringLiteral("username")).toString(), QStringLiteral("bob"));
        QCOMPARE(params.value(QStringLiteral("options")).toMap(), options);

        const ConnectionParams converted = NetVfsUi::paramsFromVariant(params);
        QCOMPARE(converted.host, QStringLiteral("fe80::1"));
        QCOMPARE(converted.option(QStringLiteral("share")), QStringLiteral("backup"));
        QCOMPARE(NetVfsUi::paramsToVariant(converted), params);
        QCOMPARE(helpers.makeParams(QStringLiteral("sftp"), QStringLiteral("h"), QString(), QStringLiteral("u"),
                                    QVariantMap()).value(QStringLiteral("port")).toInt(), 0);
    }

    void paramsFromConfiguration()
    {
        QVariantMap configuration;
        configuration.insert(QStringLiteral("netvfs/host"), QStringLiteral("nas"));
        configuration.insert(QStringLiteral("netvfs/port"), 2222);
        configuration.insert(QStringLiteral("netvfs/username"), QStringLiteral("alice"));
        configuration.insert(QStringLiteral("netvfs/sftp/host_key"), QStringLiteral("ssh-ed25519 AAAA"));
        configuration.insert(QStringLiteral("netvfs/smb/share"), QStringLiteral("other provider"));
        configuration.insert(QStringLiteral("default_credentials_username"), QStringLiteral("alice@nas"));
        const QVariantMap params = helpers.paramsFromConfiguration(QStringLiteral("sftp"), configuration);
        QCOMPARE(params.value(QStringLiteral("provider")).toString(), QStringLiteral("sftp"));
        QCOMPARE(params.value(QStringLiteral("host")).toString(), QStringLiteral("nas"));
        QCOMPARE(params.value(QStringLiteral("port")).toInt(), 2222);
        QCOMPARE(params.value(QStringLiteral("username")).toString(), QStringLiteral("alice"));
        QVariantMap expected;
        expected.insert(QStringLiteral("host_key"), QStringLiteral("ssh-ed25519 AAAA"));
        QCOMPARE(params.value(QStringLiteral("options")).toMap(), expected);
    }

    void withOptions()
    {
        QVariantMap change;
        change.insert(QStringLiteral("host_key"), QStringLiteral("ssh-ed25519 NEW"));
        change.insert(QStringLiteral("public_key"), QString());
        change.insert(QStringLiteral("flag"), false);
        const QVariantMap merged = helpers.withOptions(sftpParams(), change);
        const QVariantMap options = merged.value(QStringLiteral("options")).toMap();
        QCOMPARE(options.value(QStringLiteral("host_key")).toString(), QStringLiteral("ssh-ed25519 NEW"));
        QVERIFY(!options.contains(QStringLiteral("public_key")));
        QCOMPARE(options.value(QStringLiteral("flag")), QVariant(false));
        QCOMPARE(options.value(QStringLiteral("auth_mode")).toString(), QStringLiteral("publickey"));
        QCOMPARE(merged.value(QStringLiteral("host")).toString(), QStringLiteral("nas.example"));
    }

    void creationSettings()
    {
        QVariantMap services;
        services.insert(QStringLiteral("backup"), true);
        services.insert(QStringLiteral("files"), true);
        services.insert(QStringLiteral("backupsPath"), QStringLiteral("/srv//backups/"));
        services.insert(QStringLiteral("filesRoot"), QStringLiteral("/home/alice/"));
        const QVariantMap settings = helpers.creationSettings(sftpParams(), services);
        const QVariantMap global = settings.value(QStringLiteral("global")).toMap();
        QVariantMap expected;
        expected.insert(QStringLiteral("netvfs/host"), QStringLiteral("nas.example"));
        expected.insert(QStringLiteral("netvfs/port"), 2222);
        expected.insert(QStringLiteral("netvfs/username"), QStringLiteral("alice"));
        expected.insert(QStringLiteral("netvfs/sftp/auth_mode"), QStringLiteral("publickey"));
        expected.insert(QStringLiteral("netvfs/sftp/host_key"), QStringLiteral("ssh-ed25519 AAAA"));
        expected.insert(QStringLiteral("netvfs/sftp/public_key"), QStringLiteral("ssh-ed25519 BBBB sailfish-backup"));
        QCOMPARE(global, expected);
        const QVariantMap values = settings.value(QStringLiteral("services")).toMap();
        QCOMPARE(values.size(), 2);
        QCOMPARE(values.value(QStringLiteral("sftp-backup")).toMap().value(QStringLiteral("backups_path")).toString(),
                 QStringLiteral("/srv/backups"));
        QCOMPARE(values.value(QStringLiteral("sftp-files")).toMap().value(QStringLiteral("files_root")).toString(),
                 QStringLiteral("/home/alice"));
        QCOMPARE(settings.value(QStringLiteral("enable")).toStringList(),
                 QStringList({ QStringLiteral("sftp-backup"), QStringLiteral("sftp-files") }));
        QCOMPARE(settings.value(QStringLiteral("signInService")).toString(), QStringLiteral("sftp-backup"));

        services.insert(QStringLiteral("backup"), false);
        const QVariantMap filesOnly = helpers.creationSettings(sftpParams(), services);
        QCOMPARE(filesOnly.value(QStringLiteral("enable")).toStringList(), QStringList({ QStringLiteral("sftp-files") }));
        QVERIFY(!filesOnly.value(QStringLiteral("services")).toMap().contains(QStringLiteral("sftp-backup")));
        QCOMPARE(filesOnly.value(QStringLiteral("signInService")).toString(), QStringLiteral("sftp-files"));
        services.insert(QStringLiteral("files"), false);
        services.insert(QStringLiteral("backup"), true);
        const QVariantMap backupOnly = helpers.creationSettings(sftpParams(), services);
        QCOMPARE(backupOnly.value(QStringLiteral("enable")).toStringList(), QStringList({ QStringLiteral("sftp-backup") }));
        QVERIFY(!backupOnly.value(QStringLiteral("services")).toMap().contains(QStringLiteral("sftp-files")));
    }

    void creationSettingsSmb()
    {
        QVariantMap services;
        services.insert(QStringLiteral("backup"), true);
        services.insert(QStringLiteral("backupsPath"), QStringLiteral("/Backups"));
        const QVariantMap settings = helpers.creationSettings(smbParams(QStringLiteral("signed")), services);
        const QVariantMap global = settings.value(QStringLiteral("global")).toMap();
        QCOMPARE(global.value(QStringLiteral("netvfs/smb/share")).toString(), QStringLiteral("backup"));
        QCOMPARE(global.value(QStringLiteral("netvfs/smb/security_profile")), QVariant(QStringLiteral("signed")));
        QCOMPARE(global.value(QStringLiteral("netvfs/port")).toInt(), 0);
        QVERIFY(!global.contains(QStringLiteral("netvfs/smb/host_key")));
        QCOMPARE(settings.value(QStringLiteral("services")).toMap().value(QStringLiteral("smb-backup")).toMap()
                         .value(QStringLiteral("backups_path")).toString(),
                 QStringLiteral("Backups"));
        QCOMPARE(settings.value(QStringLiteral("enable")).toStringList(), QStringList({ QStringLiteral("smb-backup") }));
    }

    void credentialsLabel()
    {
        const QVariantMap global = helpers.credentialsLabelSettings(sftpParams()).value(QStringLiteral("global")).toMap();
        QCOMPARE(global.size(), 1);
        QCOMPARE(global.value(QStringLiteral("default_credentials_username")).toString(),
                 QStringLiteral("alice@nas.example"));
        QCOMPARE(helpers.credentialsLabelSettings(smbParams()).value(QStringLiteral("global")).toMap()
                         .value(QStringLiteral("default_credentials_username")).toString(),
                 QStringLiteral("bob@nas/backup"));
    }

    void updateSettings()
    {
        const QVariantMap settings = helpers.updateSettings(sftpParams());
        const QVariantMap global = settings.value(QStringLiteral("global")).toMap();
        QCOMPARE(global.value(QStringLiteral("CredentialsNeedUpdate")), QVariant(false));
        QCOMPARE(global.value(QStringLiteral("default_credentials_username")).toString(),
                 QStringLiteral("alice@nas.example"));
        QVERIFY(!global.contains(QStringLiteral("netvfs/username")));
        QCOMPARE(global.value(QStringLiteral("netvfs/sftp/host_key")).toString(), QStringLiteral("ssh-ed25519 AAAA"));
        QCOMPARE(global.value(QStringLiteral("netvfs/sftp/public_key")).toString(),
                 QStringLiteral("ssh-ed25519 BBBB sailfish-backup"));
        QVERIFY(!global.contains(QStringLiteral("netvfs/sftp/host_key_seen")));
        const QStringList remove = settings.value(QStringLiteral("remove")).toStringList();
        QVERIFY(remove.contains(QStringLiteral("netvfs/attention")));
        QVERIFY(remove.contains(QStringLiteral("CredentialsNeedUpdateFrom")));
        QVERIFY(remove.contains(QStringLiteral("netvfs/sftp/host_key_seen")));
        QVERIFY(!remove.contains(QStringLiteral("netvfs/sftp/public_key")));
        QVERIFY(!remove.contains(QStringLiteral("netvfs/sftp/host_key")));
        const QVariantMap unpinned = helpers.updateSettings(
                    helpers.withOptions(sftpParams(), { { QStringLiteral("host_key"), QString() } }));
        QVERIFY(unpinned.value(QStringLiteral("remove")).toStringList().contains(QStringLiteral("netvfs/sftp/host_key")));
        QVERIFY(!unpinned.value(QStringLiteral("global")).toMap().contains(QStringLiteral("netvfs/sftp/host_key")));

        QVariantMap password;
        password.insert(QStringLiteral("auth_mode"), QStringLiteral("password"));
        password.insert(QStringLiteral("public_key"), QString());
        const QVariantMap switched = helpers.updateSettings(helpers.withOptions(sftpParams(), password));
        QVERIFY(switched.value(QStringLiteral("remove")).toStringList().contains(QStringLiteral("netvfs/sftp/public_key")));
        QCOMPARE(switched.value(QStringLiteral("global")).toMap().value(QStringLiteral("netvfs/sftp/auth_mode")).toString(),
                 QStringLiteral("password"));
        password.insert(QStringLiteral("auth_mode"), QStringLiteral("interactive"));
        const QVariantMap interactive = helpers.updateSettings(helpers.withOptions(sftpParams(), password));
        QVERIFY(interactive.value(QStringLiteral("remove")).toStringList().contains(QStringLiteral("netvfs/sftp/public_key")));
    }

    void attention()
    {
        QVariantMap configuration;
        QCOMPARE(helpers.attentionState(configuration), QString());
        QCOMPARE(helpers.attentionText(QString()), QString());
        configuration.insert(QStringLiteral("CredentialsNeedUpdate"), true);
        QCOMPARE(helpers.attentionState(configuration), QStringLiteral("credentials-missing"));
        QCOMPARE(helpers.attentionText(QStringLiteral("credentials-missing")),
                 QStringLiteral("Sign-in credentials are missing. Sign in again to use this account."));
        configuration.insert(QStringLiteral("netvfs/attention"), QStringLiteral("auth-failed"));
        QCOMPARE(helpers.attentionState(configuration), QStringLiteral("auth-failed"));
        QCOMPARE(helpers.attentionText(QStringLiteral("auth-failed")),
                 QStringLiteral("Could not sign in. Update sign-in credentials to use this account again."));
        configuration.insert(QStringLiteral("netvfs/attention"), QStringLiteral("server-identity-changed"));
        QCOMPARE(helpers.attentionState(configuration), QStringLiteral("server-identity-changed"));
        QCOMPARE(helpers.attentionText(QStringLiteral("server-identity-changed")),
                 QStringLiteral("The server key or certificate has changed. Check it to use this account again."));
        configuration.insert(QStringLiteral("CredentialsNeedUpdate"), false);
        configuration.insert(QStringLiteral("netvfs/attention"), QStringLiteral("unknown"));
        QCOMPARE(helpers.attentionState(configuration), QString());
    }

    void identity()
    {
        QCOMPARE(NetVfsUi::sha256Fingerprint(QByteArray()), QStringLiteral("SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU"));
        const QByteArray blob("\x00\x00\x00\x0bssh-ed25519 key", 19);
        const QString pin = QStringLiteral("ssh-ed25519 ") + QString::fromLatin1(blob.toBase64());
        const QVariantMap identity = helpers.identityFromPin(pin);
        QCOMPARE(identity.value(QStringLiteral("kind")).toString(), QStringLiteral("ssh"));
        QCOMPARE(identity.value(QStringLiteral("algorithm")).toString(), QStringLiteral("ssh-ed25519"));
        QCOMPARE(identity.value(QStringLiteral("fingerprint")).toString(), NetVfsUi::sha256Fingerprint(blob));
        QCOMPARE(identity.value(QStringLiteral("pin")).toString(), pin);
        QCOMPARE(identity.value(QStringLiteral("pinOptions")).toMap(), QVariantMap({ { QStringLiteral("host_key"), pin } }));
        QCOMPARE(identity.value(QStringLiteral("groupedFingerprint")).toString(),
                 NetVfsUi::groupedFingerprint(NetVfsUi::sha256Fingerprint(blob)));
        QCOMPARE(identity.size(), 6);
        const QString tlsPin = QStringLiteral("tls-spki-sha256 ") + QString::fromLatin1(blob.toBase64());
        const QVariantMap certificate = helpers.identityFromPin(tlsPin);
        QCOMPARE(certificate.value(QStringLiteral("kind")).toString(), QStringLiteral("tls"));
        QCOMPARE(certificate.value(QStringLiteral("fingerprint")).toString(), NetVfsUi::sha256Fingerprint(blob));
        QCOMPARE(certificate.value(QStringLiteral("pinOptions")).toMap(),
                 QVariantMap({ { QStringLiteral("host_key"), tlsPin } }));
        QVERIFY(helpers.identityFromPin(QStringLiteral("garbage")).isEmpty());
        QVERIFY(helpers.identityFromPin(QString()).isEmpty());
        QVERIFY(helpers.trustedBySystem(QString(), certificate));
        QVERIFY(!helpers.trustedBySystem(tlsPin, certificate));
        QVERIFY(!helpers.trustedBySystem(QString(), identity));

        ServerIdentity seen;
        seen.algorithm = QStringLiteral("ssh-rsa");
        seen.publicKey = blob;
        seen.fingerprint = QStringLiteral("SHA256:given");
        QCOMPARE(NetVfsUi::identityToVariant(seen).value(QStringLiteral("fingerprint")).toString(),
                 QStringLiteral("SHA256:given"));
        QVERIFY(NetVfsUi::identityToVariant(ServerIdentity()).isEmpty());
        ServerIdentity longKey = seen;
        longKey.fingerprint = QStringLiteral("SHA256:abcdefghijklmnopqrstuvwxyz");
        QCOMPARE(NetVfsUi::identityToVariant(longKey).value(QStringLiteral("groupedFingerprint")).toString(),
                 QStringLiteral("SHA256:abcdefghijk lmnopqrstuv\nwxyz"));
        QVERIFY(!NetVfsUi::identityToVariant(seen).contains(QStringLiteral("certificateName")));
        QVERIFY(!NetVfsUi::identityToVariant(seen).contains(QStringLiteral("certificateExpires")));
        QVERIFY(!NetVfsUi::identityToVariant(seen).contains(QStringLiteral("certificateFingerprint")));

        seen.kind = ServerIdentity::Kind::TlsCertificate;
        seen.certificateName = QStringLiteral("cloud.home");
        seen.certificateExpiresMs = 1804982400000;
        seen.certificateSha256 = QByteArray::fromHex("3a9f1c77b204e85d610bc4927eaf13d6582c90e14b76a30fc8356d1af28947be");
        const QVariantMap tls = NetVfsUi::identityToVariant(seen);
        QCOMPARE(tls.value(QStringLiteral("certificateName")).toString(), QStringLiteral("cloud.home"));
        QCOMPARE(tls.value(QStringLiteral("certificateExpires")).toDateTime(),
                 QDateTime(QDate(2027, 3, 14), QTime(0, 0), Qt::UTC));
        QCOMPARE(tls.value(QStringLiteral("certificateFingerprint")).toString(),
                 QStringLiteral("3A:9F:1C:77:B2:04:E8:5D\n61:0B:C4:92:7E:AF:13:D6\n"
                                "58:2C:90:E1:4B:76:A3:0F\nC8:35:6D:1A:F2:89:47:BE"));

        QVariantMap configuration;
        configuration.insert(QStringLiteral("netvfs/sftp/host_key_seen"), pin);
        QCOMPARE(helpers.seenPin(QStringLiteral("sftp"), configuration), pin);
        QCOMPARE(helpers.seenPin(QStringLiteral("smb"), configuration), QString());
    }

    void fingerprintsAreGroupedForComparing()
    {
        QCOMPARE(NetVfsUi::groupedFingerprint(QStringLiteral("SHA256:m3Qp7VtXw0rJc9YhLk2NfUe8aBdZs1GoTi4HxRy6Wvc")),
                 QStringLiteral("SHA256:m3Qp7VtXw0r Jc9YhLk2NfU\ne8aBdZs1GoT i4HxRy6Wvc"));
        QCOMPARE(NetVfsUi::groupedFingerprint(QStringLiteral("SHA256:abcdefghijklmnopqrstuvwxyz")),
                 QStringLiteral("SHA256:abcdefghijk lmnopqrstuv\nwxyz"));
        QCOMPARE(NetVfsUi::groupedFingerprint(QStringLiteral("abc")), QStringLiteral("abc"));
        QCOMPARE(NetVfsUi::groupedFingerprint(QString()), QString());
        QCOMPARE(NetVfsUi::hexFingerprint(QByteArray::fromHex("00ff10")), QStringLiteral("00:FF:10"));
    }

    void hostKeyHint_data()
    {
        QTest::addColumn<QString>("algorithm");
        QTest::addColumn<QString>("file");
        QTest::newRow("ed25519") << "ssh-ed25519" << "ssh_host_ed25519_key.pub";
        QTest::newRow("ecdsa") << "ecdsa-sha2-nistp256" << "ssh_host_ecdsa_key.pub";
        QTest::newRow("rsa") << "ssh-rsa" << "ssh_host_rsa_key.pub";
        QTest::newRow("rsa-sha2") << "rsa-sha2-512" << "ssh_host_rsa_key.pub";
        QTest::newRow("unknown") << "" << "ssh_host_ed25519_key.pub";
    }

    void hostKeyHint()
    {
        QFETCH(QString, algorithm);
        QFETCH(QString, file);
        QCOMPARE(helpers.hostKeyHint(algorithm),
                 QStringLiteral("To see the fingerprint, run this on the server: ssh-keygen -lf /etc/ssh/") + file);
    }

    void certificateHint()
    {
        QCOMPARE(helpers.hostKeyHint(QStringLiteral("tls-spki-sha256")),
                 QStringLiteral("To see the fingerprint, run this on the server certificate: openssl x509 -in cert.pem "
                                "-pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64"));
    }

    void serviceRules()
    {
        QVERIFY(helpers.serviceAllowed(smbParams(), QStringLiteral("backup")));
        QVERIFY(helpers.serviceAllowed(smbParams(), QStringLiteral("files")));
        QVERIFY(helpers.serviceRefusalText(smbParams(), QStringLiteral("backup")).isEmpty());
        QVariantMap guest = helpers.withOptions(smbParams(), { { QStringLiteral("security_profile"), QStringLiteral("guest") },
                                                                    { QStringLiteral("allow_insecure"), true } });
        QVERIFY(!helpers.serviceAllowed(guest, QStringLiteral("backup")));
        QVERIFY(helpers.serviceAllowed(guest, QStringLiteral("files")));
        QCOMPARE(helpers.serviceRefusalText(guest, QStringLiteral("backup")),
                 NetVfsUi::userErrorText(Error::SecurityPolicy, NetVfsUi::Activity::ServicePolicy));
        QVERIFY(!helpers.serviceAllowed(guest, QStringLiteral("storage")));
        QVERIFY(!helpers.serviceRefusalText(guest, QStringLiteral("storage")).isEmpty());
        QVERIFY(helpers.secretOptional(guest));
        QVERIFY(!helpers.secretOptional(smbParams()));
        QCOMPARE(helpers.filesServiceName(QStringLiteral("smb")), QStringLiteral("smb-files"));
        QCOMPARE(helpers.filesRootKey(), QStringLiteral("files_root"));
        QVERIFY(!helpers.isServiceInstalled(QStringLiteral("no-such-service")));
    }

    void labels()
    {
        QCOMPARE(helpers.authModeText(QStringLiteral("interactive")), QStringLiteral("Ask every time"));
        QCOMPARE(helpers.authModeText(QStringLiteral("publickey")), QStringLiteral("SSH key"));
        QCOMPARE(helpers.authModeText(QStringLiteral("password")), QStringLiteral("Password"));
        QCOMPARE(helpers.authModeText(QString()), QStringLiteral("Password"));
    }

    void errorTexts()
    {
        QSet<QString> texts;
        const int last = static_cast<int>(Error::TargetChanged);
        for (int i = static_cast<int>(Error::Canceled); i <= last; ++i) {
            const QString text = NetVfsUi::userErrorText(static_cast<Error>(i));
            QVERIFY2(!text.isEmpty() && !text.startsWith(QStringLiteral("settings-accounts-")),
                     qPrintable(errorName(static_cast<Error>(i))));
            texts.insert(text);
        }
        QCOMPARE(texts.size(), last - 1);
        QCOMPARE(NetVfsUi::userErrorText(Error::TargetChanged), NetVfsUi::userErrorText(Error::Internal));
        QCOMPARE(NetVfsUi::userErrorText(Error::None), QString());
        QCOMPARE(NetVfsUi::userErrorText(Error::AuthFailed),
                 QStringLiteral("Could not sign in. Check your username and password or key."));
        QCOMPARE(NetVfsUi::userErrorText(Error::NetworkUnreachable),
                 QStringLiteral("Could not connect to server. Check the server address, port and network connection."));
        QCOMPARE(NetVfsUi::backendMissingText(), QStringLiteral("Support for this server type is not installed"));
    }

    void signInTexts_data()
    {
        QTest::addColumn<QString>("provider");
        QTest::addColumn<int>("error");
        QTest::addColumn<QString>("text");
        QTest::newRow("smb share") << "smb" << int(Error::NotFound) << "Share not found";
        QTest::newRow("smb permission") << "smb" << int(Error::PermissionDenied) << "No permission to access the share";
        QTest::newRow("webdav path") << "webdav" << int(Error::NotFound)
                                     << "WebDAV folder not found. Check the WebDAV path.";
        QTest::newRow("webdav server root") << "webdav" << int(Error::Unsupported)
                                            << "WebDAV folder not found. Check the WebDAV path.";
        QTest::newRow("no sftp") << "sftp" << int(Error::Unsupported) << "SFTP is not enabled on the server";
        for (const char *provider : { "smb", "webdav", "sftp", "ftps" })
            QTest::newRow(provider) << provider << int(Error::AuthFailed)
                                    << "Could not sign in. Check your username and password or key.";
        QTest::newRow("other smb") << "smb" << int(Error::Unsupported)
                                   << NetVfsUi::userErrorText(Error::Unsupported);
        QTest::newRow("other sftp") << "sftp" << int(Error::NotFound) << NetVfsUi::userErrorText(Error::NotFound);
    }

    void signInTexts()
    {
        QFETCH(QString, provider);
        QFETCH(int, error);
        QFETCH(QString, text);
        QCOMPARE(NetVfsUi::signInErrorText(static_cast<Error>(error), provider), text);
    }

    void activityTexts()
    {
        using NetVfsUi::Activity;
        QCOMPARE(NetVfsUi::userErrorText(Error::AuthFailed, Activity::StoredSecret),
                 QStringLiteral("Could not read the saved credentials. Update sign-in credentials."));
        QCOMPARE(NetVfsUi::userErrorText(Error::AuthFailed, Activity::InstallKey),
                 QStringLiteral("Incorrect password. The key was not installed."));
        QCOMPARE(NetVfsUi::userErrorText(Error::Unsupported, Activity::KeyFile),
                 QStringLiteral("This key type is not supported. Use an Ed25519 or ECDSA key, or create a new one."));
        QCOMPARE(NetVfsUi::userErrorText(Error::AuthFailed, Activity::KeyFile), QStringLiteral("Incorrect passphrase"));
        QCOMPARE(NetVfsUi::userErrorText(Error::NotFound, Activity::KeyFile),
                 QStringLiteral("This file is not a valid private key"));
        QCOMPARE(NetVfsUi::userErrorText(Error::Timeout, Activity::StoredSecret), NetVfsUi::userErrorText(Error::Timeout));
        QCOMPARE(NetVfsUi::userErrorText(Error::NotFound, Activity::InstallKey), NetVfsUi::userErrorText(Error::NotFound));
        QCOMPARE(NetVfsUi::userErrorText(Error::None, Activity::KeyFile), QString());
        QCOMPARE(NetVfsUi::userErrorText(Error::PermissionDenied, Activity::Browse),
                 QStringLiteral("No permission to access the start folder"));
        QCOMPARE(NetVfsUi::userErrorText(Error::NotFound, Activity::Browse),
                 QStringLiteral("Start folder not found"));
        QCOMPARE(NetVfsUi::userErrorText(Error::NotADirectory, Activity::Browse),
                 QStringLiteral("Start folder is a file, not a folder"));
        QCOMPARE(NetVfsUi::userErrorText(Error::Timeout, Activity::Browse), NetVfsUi::userErrorText(Error::Timeout));
        QVERIFY(NetVfsUi::userErrorText(Error::SecurityPolicy, Activity::ServicePolicy).startsWith(
                    QStringLiteral("Backup requires an encrypted connection")));
        QCOMPARE(NetVfsUi::userErrorText(Error::AuthFailed, Activity::ServicePolicy),
                 NetVfsUi::userErrorText(Error::AuthFailed));
    }
};

QTEST_GUILESS_MAIN(TestQmlHelpers)
#include "tst_qmlhelpers.moc"
