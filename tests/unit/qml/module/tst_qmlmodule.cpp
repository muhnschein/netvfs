// SPDX-License-Identifier: LGPL-2.1-or-later
#include "fakebackend.h"

#include <QtCore/QDir>
#include <QtCore/QDirIterator>
#include <QtCore/QFile>
#include <QtCore/QJsonArray>
#include <QtCore/QJsonDocument>
#include <QtCore/QJsonObject>
#include <QtCore/QProcess>
#include <QtCore/QRegularExpression>
#include <QtCore/QSet>
#include <QtCore/QSettings>
#include <QtCore/QStandardPaths>
#include <QtCore/QTranslator>
#include <QtCore/QXmlStreamReader>
#include <QtQml/QQmlComponent>
#include <QtQml/QQmlEngine>
#include <QtTest/QtTest>

#include <array>
#include <memory>

namespace {
const QString SourceDir = QStringLiteral(NETVFS_SOURCE_DIR);
const QString BuildDir = QStringLiteral(NETVFS_TEST_BUILD_DIR);

QString readFile(const QString &path)
{
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly))
        return QString();
    return QString::fromUtf8(file.readAll());
}

QStringList filesIn(const QString &dir, const QStringList &patterns)
{
    QStringList files;
    QDirIterator it(SourceDir + QLatin1Char('/') + dir, patterns, QDir::Files);
    while (it.hasNext())
        files << it.next();
    files.sort();
    return files;
}

QStringList qmlFiles()
{
    return filesIn(QStringLiteral("src/qml"), { QStringLiteral("*.qml") })
            + filesIn(QStringLiteral("accounts/ui"), { QStringLiteral("*.qml") })
            + filesIn(QStringLiteral("src/bridge/data"), { QStringLiteral("*.qml") });
}

QString codeOf(const QString &path)
{
    QStringList lines = readFile(path).split(QLatin1Char('\n'));
    static const QRegularExpression comment(QStringLiteral("(^|\\s)//.*$"));
    for (QString &line : lines)
        line.remove(comment);
    return lines.join(QLatin1Char('\n'));
}

QSet<QString> matches(const QString &text, const QRegularExpression &pattern)
{
    QSet<QString> found;
    QRegularExpressionMatchIterator it = pattern.globalMatch(text);
    while (it.hasNext())
        found.insert(it.next().captured(1));
    return found;
}

QMap<QString, QString> readXml(const QString &path)
{
    QMap<QString, QString> values;
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly))
        return values;
    QXmlStreamReader xml(&file);
    QStringList stack;
    QString settingName;
    while (!xml.atEnd()) {
        xml.readNext();
        if (xml.isStartElement()) {
            stack << xml.name().toString();
            for (const QXmlStreamAttribute &attribute : xml.attributes())
                values.insert(stack.join(QLatin1Char('/')) + QLatin1Char('@') + attribute.name().toString(),
                              attribute.value().toString());
            settingName = xml.attributes().value(QStringLiteral("name")).toString();
        } else if (xml.isEndElement()) {
            stack.removeLast();
        } else if (xml.isCharacters() && !xml.isWhitespace()) {
            const QString key = stack.last() == QLatin1String("setting")
                    ? QStringLiteral("setting:") + settingName : stack.join(QLatin1Char('/'));
            values.insert(key, xml.text().toString());
        }
    }
    if (xml.hasError())
        values.insert(QStringLiteral("error"), xml.errorString());
    return values;
}
}

class TestQmlModule : public QObject
{
    Q_OBJECT

private slots:
    void initTestCase()
    {
        qputenv("NETVFS_BACKEND_PATH", NETVFS_TEST_FAKE_BACKEND_DIR);
    }

    void pluginRegistersTypes()
    {
        QQmlEngine engine;
        engine.addImportPath(BuildDir + QStringLiteral("/qml"));
        QQmlComponent component(&engine);
        component.setData(
            "import QtQml 2.0\n"
            "import org.netvfs.accounts 1.0\n"
            "QtObject {\n"
            "    property NetVfsProbe probe: NetVfsProbe {}\n"
            "    property SshKeyTool keys: SshKeyTool {}\n"
            "    property int port: NetVfsInput.defaultPort(\"smb\")\n"
            "    property bool idle: probe.state === NetVfsProbe.Idle && !probe.busy\n"
            "    property bool unchecked: probe.identityStatus === NetVfsProbe.IdentityNotChecked\n"
            "    property int authFailed: NetVfsProbe.AuthFailed\n"
            "    property bool keyEmpty: keys.state === SshKeyTool.Empty && !keys.hasKey\n"
            "    property string app: NetVfsHelpers.credentialsApplication\n"
            "    property string folder: NetVfsHelpers.defaultBackupsPath\n"
            "    property bool identified: probe.state === NetVfsProbe.Identified\n"
            "    function run() {\n"
            "        probe.identify(NetVfsHelpers.makeParams(\"fake\", \"server\", \"\", \"user\", {}))\n"
            "    }\n"
            "}\n",
            QUrl());
        std::unique_ptr<QObject> object(component.create());
        QVERIFY2(object, qPrintable(component.errorString()));
        QCOMPARE(object->property("port").toInt(), 445);
        QVERIFY(object->property("idle").toBool());
        QVERIFY(object->property("unchecked").toBool());
        QCOMPARE(object->property("authFailed").toInt(), 6);
        QVERIFY(object->property("keyEmpty").toBool());
        QCOMPARE(object->property("app").toString(), QStringLiteral("netvfs"));
        QCOMPARE(object->property("folder").toString(), QStringLiteral("Sailfish OS/Backups"));

        NetVfs::Test::FakeServer::instance()->reset();
        QVERIFY(QMetaObject::invokeMethod(object.get(), "run"));
        QTRY_VERIFY(object->property("identified").toBool());
    }

    void qmldirMatchesFiles()
    {
        const QString qmldir = readFile(SourceDir + QStringLiteral("/src/qml/qmldir"));
        QVERIFY(qmldir.startsWith(QStringLiteral("module org.netvfs.accounts\nplugin netvfsaccountsplugin\n")));
        static const QRegularExpression entry(QStringLiteral("^(?:\\w+ 1\\.0|internal \\w+) (\\w+\\.qml)$"),
                                              QRegularExpression::MultilineOption);
        const QSet<QString> listed = matches(qmldir, entry);
        QSet<QString> present;
        for (const QString &file : filesIn(QStringLiteral("src/qml"), { QStringLiteral("*.qml") }))
            present.insert(QFileInfo(file).fileName());
        QCOMPARE(listed, present);
        const QString pri = readFile(SourceDir + QStringLiteral("/src/qml/qml.pri"));
        for (const QString &file : present)
            QVERIFY2(pri.contains(QStringLiteral("    ") + file), qPrintable(file + QStringLiteral(" not installed")));
        for (const QString &file : present)
            QVERIFY2(QFile::exists(BuildDir + QStringLiteral("/qml/org/netvfs/accounts/") + file), qPrintable(file));
    }

    void settingsEntry()
    {
        const QJsonArray entries = QJsonDocument::fromJson(
                    readFile(SourceDir + QStringLiteral("/src/bridge/data/netvfs-access.json")).toUtf8())
                .object().value(QStringLiteral("entries")).toArray();
        QCOMPARE(entries.size(), 1);
        const QJsonObject entry = entries.at(0).toObject();
        QCOMPARE(entry.value(QStringLiteral("type")).toString(), QStringLiteral("page"));
        const QString path = entry.value(QStringLiteral("path")).toString();
        const QStringList parts = path.split(QLatin1Char('/'));
        QCOMPARE(parts.size(), 2);
        QCOMPARE(parts.at(0), QStringLiteral("accounts"));
        const QSettings handoff(SourceDir + QStringLiteral("/src/bridge/data/handoff.conf"), QSettings::IniFormat);
        QCOMPARE(handoff.value(QStringLiteral("OpenAccessRequest/Method")).toString(), QStringLiteral("showPage"));
        QCOMPARE(handoff.value(QStringLiteral("OpenAccessRequest/Arguments")).toString(), QStringLiteral("s:") + path);
        const QString source = entry.value(QStringLiteral("params")).toObject().value(QStringLiteral("source")).toString();
        QCOMPARE(source, QStringLiteral("/usr/share/jolla-settings/pages/netvfs-access.qml"));
        const QString pro = readFile(SourceDir + QStringLiteral("/src/bridge/data/data.pro"));
        QVERIFY(pro.contains(QStringLiteral("settingspage.path = ") + QFileInfo(source).path() + QLatin1Char('\n')));
        QVERIFY(readFile(SourceDir + QStringLiteral("/src/bridge/data/netvfs-access.qml"))
                .contains(QStringLiteral("NetVfsConsentPage {\n    openRequest: true\n}")));
    }

    void installPasswordLabelFits()
    {
        const QString source = readFile(SourceDir + QStringLiteral("/src/qml/SshKeyPage.qml"));
        static const QRegularExpression field(
                    QStringLiteral("PasswordField\\s*\\{\\s*id: installPasswordField(.*?)\\n {16}\\}"),
                    QRegularExpression::DotMatchesEverythingOption);
        const QRegularExpressionMatch match = field.match(source);
        QVERIFY(match.hasMatch());
        const QString body = match.captured(1);
        static const QRegularExpression labelText(QStringLiteral("//% \"([^\"]*)\"\\n\\s*label:"));
        static const QRegularExpression descriptionText(QStringLiteral("//% \"([^\"]*)\"\\n\\s*description:"));
        const QRegularExpressionMatch label = labelText.match(body);
        const QRegularExpressionMatch description = descriptionText.match(body);
        QVERIFY(label.hasMatch());
        QVERIFY(description.hasMatch());
        QVERIFY2(label.captured(1).size() <= 20, qPrintable(label.captured(1)));
        QVERIFY2(description.captured(1).contains(QStringLiteral("not saved")), qPrintable(description.captured(1)));
        QVERIFY(body.contains(QStringLiteral("placeholderText: label")));
    }

    void settingsHeaderNamesTheAccount()
    {
        const QString code = codeOf(SourceDir + QStringLiteral("/src/qml/NetVfsSettingsPage.qml"));
        static const QRegularExpression header(
                    QStringLiteral("AccountHeader\\s*\\{\\s*provider: page.provider\\s*title:([^\\n]*)\\s*description:([^\\n]*)"));
        const QRegularExpressionMatch match = header.match(code);
        QVERIFY(match.hasMatch());
        QCOMPARE(match.captured(1).trimmed(), QStringLiteral("page._storedName"));
        QVERIFY2(match.captured(2).contains(QStringLiteral("[\"name\"]")), qPrintable(match.captured(2)));
        QVERIFY(code.contains(QStringLiteral("_storedName = account.displayName")));
        QVERIFY(code.contains(QStringLiteral("_storedName = name")));
    }

    void consentTitleWrapsInLongLanguages()
    {
        const QString code = codeOf(SourceDir + QStringLiteral("/src/qml/NetVfsConsentPage.qml"));
        static const QRegularExpression header(
                    QStringLiteral("PageHeader\\s*\\{\\s*title: qsTrId\\(\"settings-accounts-netvfs-he-consent_page\"\\)\\s*wrapMode: Text.Wrap\\s*\\}"));
        QVERIFY(header.match(code).hasMatch());
    }

    void accountHeaderTitleWrapsInLongLanguages()
    {
        const QString code = codeOf(SourceDir + QStringLiteral("/src/qml/AccountHeader.qml"));
        static const QRegularExpression title(
                    QStringLiteral("Label\\s*\\{\\s*width: parent.width\\s*wrapMode: Text.Wrap\\s[^{}]*text: header.title\\s*\\}"));
        QVERIFY(title.match(code).hasMatch());
    }

    void hostKeyHintKeepsWordsWhole()
    {
        const QString code = codeOf(SourceDir + QStringLiteral("/src/qml/ServerIdentityDialog.qml"));
        static const QRegularExpression hint(
                    QStringLiteral("wrapMode: Text.Wrap\\s[^{}]*text: NetVfsHelpers.hostKeyHint\\("));
        QVERIFY(hint.match(code).hasMatch());
    }

    void failurePagesShowOnlyTranslatedText()
    {
        for (const QString &file : QDir(SourceDir + QStringLiteral("/src/qml")).entryList({ QStringLiteral("*.qml") })) {
            const QString code = codeOf(SourceDir + QStringLiteral("/src/qml/") + file);
            QVERIFY2(!code.contains(QStringLiteral("errorDetail")), qPrintable(file));
            QVERIFY2(!code.contains(QStringLiteral("infoExtraDescription")), qPrintable(file));
        }
        QVERIFY(codeOf(SourceDir + QStringLiteral("/src/qml/ProbeBusyPage.qml"))
                .contains(QStringLiteral("function showError(heading, text) {")));
    }

    void pagesAssignOnlyDeclaredProperties()
    {
        static const QRegularExpression assignment(QStringLiteral("^\\s*(_\\w+) = "), QRegularExpression::MultilineOption);
        int assignments = 0;
        for (const QString &file : QDir(SourceDir + QStringLiteral("/src/qml")).entryList({ QStringLiteral("*.qml") })) {
            const QString code = codeOf(SourceDir + QStringLiteral("/src/qml/") + file);
            for (auto it = assignment.globalMatch(code); it.hasNext(); ++assignments) {
                const QString name = it.next().captured(1);
                const QRegularExpression declaration(QStringLiteral("property \\w+ ") + name + QStringLiteral("\\b"));
                QVERIFY2(declaration.match(code).hasMatch(), qPrintable(file + QStringLiteral(": ") + name));
            }
        }
        QVERIFY(assignments > 0);
    }

    void finishPageOffersAppsOnlyWithFiles()
    {
        const QString code = codeOf(SourceDir + QStringLiteral("/src/qml/NetVfsCreationAgent.qml"));
        QVERIFY(code.contains(QStringLiteral("pageStack.replace(finishComponent, { \"files\": _files })")));
        static const QRegularExpression button(
                    QStringLiteral("Button\\s*\\{\\s*visible: ([^\\n]*)\\n[^}]*onClicked: pageStack.push\\((\\w+)\\)"));
        const QRegularExpressionMatch match = button.match(code);
        QVERIFY(match.hasMatch());
        QCOMPARE(match.captured(1).trimmed(), QStringLiteral("finishDialog.files"));
        const QRegularExpression page(
                    QStringLiteral("id: ") + match.captured(2) + QStringLiteral("\\s*NetVfsConsentPage \\{\\}"));
        QVERIFY(page.match(code).hasMatch());
    }

    void theFinishPageCanBeLeftBackwards()
    {
        const QString code = codeOf(SourceDir + QStringLiteral("/src/qml/NetVfsCreationAgent.qml"));
        QVERIFY(code.contains(QStringLiteral(
            "pageStack.replaceAbove(root.endDestination, finishComponent, { \"files\": _files, \"backNavigation\": true })")));
        QVERIFY(code.contains(QStringLiteral("onDone: root._setup.rename(descriptionField.text.trim())")));
        QVERIFY(code.contains(QStringLiteral("delayDeletion: _setup.busy || _finishing")));
    }

    void bothServicesAreChecked()
    {
        QVERIFY(codeOf(SourceDir + QStringLiteral("/src/qml/NetVfsCreationAgent.qml"))
                .contains(QStringLiteral("_files ? _filesRoot : \"\")")));
        QVERIFY(codeOf(SourceDir + QStringLiteral("/src/qml/NetVfsSettingsPage.qml"))
                .contains(QStringLiteral("_testService(), filesSwitch.checked && _offersFiles)")));
    }

    void aWorkingConnectionClearsTheWarning()
    {
        const QString code = codeOf(SourceDir + QStringLiteral("/src/qml/NetVfsSettingsPage.qml"));
        const int verified = code.indexOf(QStringLiteral("function _verifiedForTest()"));
        QVERIFY(verified > 0);
        QVERIFY(code.mid(verified, 300).contains(QStringLiteral("NetVfsAccounts.clearAttention(agent.accountId)")));
    }

    void theSavedSecretIsTriedBeforeAskingForANewOne()
    {
        const QString code = codeOf(SourceDir + QStringLiteral("/src/qml/NetVfsUpdateAgent.qml"));
        QVERIFY(code.contains(QStringLiteral("_attention === \"auth-failed\"")));
        QVERIFY(code.contains(QStringLiteral("Object.keys(pinOptions).length > 0")));
    }

    void aTrustedCertificateEndsThePinning()
    {
        const QString code = codeOf(SourceDir + QStringLiteral("/src/qml/NetVfsUpdateAgent.qml"));
        QVERIFY(code.contains(QStringLiteral("_probe.identify(NetVfsHelpers.withOptions(_storedParams, { \"host_key\": \"\" }))")));
        QVERIFY(code.contains(QStringLiteral("status === NetVfsProbe.NoIdentity ? { \"host_key\": \"\" } : _pinOptions")));
    }

    void aSwitchSaysWhatIsMissing()
    {
        QVERIFY(codeOf(SourceDir + QStringLiteral("/src/qml/ConnectionDialog.qml"))
                .contains(QStringLiteral("description: fieldItem.problem !== \"\" ? fieldItem.problem : fieldItem.description")));
    }

    void signInAgainKeepsTheUserName()
    {
        const QString dialog = codeOf(SourceDir + QStringLiteral("/src/qml/ConnectionDialog.qml"));
        QVERIFY(dialog.contains(QStringLiteral("&& (!dialog.credentialsOnly || type === \"note\")")));
        const QString agent = codeOf(SourceDir + QStringLiteral("/src/qml/NetVfsUpdateAgent.qml"));
        QVERIFY(!agent.contains(QStringLiteral("_params[\"username\"] =")));
    }

    void signInAgainShowsOneBusyTextLikeStock()
    {
        const QString agent = codeOf(SourceDir + QStringLiteral("/src/qml/NetVfsUpdateAgent.qml"));
        QVERIFY(agent.contains(QStringLiteral(
            "busyDescription: qsTrId(\"settings-accounts-netvfs-la-verifying_credentials\")\n"
            "            onPageActivated: root._startVerify(verifyPage)")));
        const int verified = agent.indexOf(QStringLiteral("function _verified()"));
        const int updated = agent.indexOf(QStringLiteral("function _updated()"));
        QVERIFY(verified > 0 && updated > verified);
        QVERIFY(!agent.mid(verified, updated - verified).contains(QStringLiteral("showBusy")));
    }

    void credentialsUpdateIsPushedAboveSettings()
    {
        const QString code = codeOf(SourceDir + QStringLiteral("/src/qml/NetVfsSettingsPage.qml"));
        QCOMPARE(code.count(QStringLiteral("CredentialsUpdatePage(")), 1);
        QVERIFY(code.contains(QStringLiteral("credentialsUpdater.pushCredentialsUpdatePage(agent.accountId)")));
    }

    void settingsRereadTheAccountBackFromTheUpdate()
    {
        const QString code = codeOf(SourceDir + QStringLiteral("/src/qml/NetVfsSettingsPage.qml"));
        QVERIFY(code.contains(QStringLiteral("_updating = true\n        credentialsUpdater.pushCredentialsUpdatePage(")));
        QVERIFY(code.contains(QStringLiteral(
            "if (status === PageStatus.Active) {\n            _backFromUpdate()")));
        QVERIFY(code.contains(QStringLiteral(
            "_updating = false\n        _readStored(NetVfsAccounts.configuration(agent.accountId))")));
    }

    void qmllintAccepts_data()
    {
        QTest::addColumn<QString>("file");
        for (const QString &file : qmlFiles())
            QTest::newRow(qPrintable(QFileInfo(file).fileName())) << file;
    }

    void qmllintAccepts()
    {
        QFETCH(QString, file);
        QString qmllint = QStandardPaths::findExecutable(QStringLiteral("qmllint"), { QStringLiteral(NETVFS_TEST_QT_BINS) });
        if (qmllint.isEmpty())
            qmllint = QStandardPaths::findExecutable(QStringLiteral("qmllint"));
        if (qmllint.isEmpty())
            QSKIP("qmllint is not installed");
        QProcess process;
        process.setProcessChannelMode(QProcess::MergedChannels);
        process.start(qmllint, { file });
        QVERIFY(process.waitForFinished(30000));
        QVERIFY2(process.exitStatus() == QProcess::NormalExit && process.exitCode() == 0,
                 qPrintable(QString::fromLocal8Bit(process.readAll())));
    }

    void qt56Compatible_data()
    {
        QTest::addColumn<QString>("file");
        for (const QString &file : qmlFiles())
            QTest::newRow(qPrintable(QFileInfo(file).fileName())) << file;
    }

    void qt56Compatible()
    {
        QFETCH(QString, file);
        const QString code = codeOf(file);
        struct Rule {
            const char *pattern;
            const char *what;
        };
        const std::array<Rule, 9> rules = { {
            { "=>", "arrow function" },
            { "\\blet\\s+\\w", "let" },
            { "\\bconst\\s+\\w", "const" },
            { "`", "template literal" },
            { "\\?\\?|\\?\\.", "?? or ?." },
            { "\\brequired\\s+property\\b", "required property (5.15)" },
            { "^\\s*component\\s+\\w+\\s*:", "inline component (5.15)" },
            { "\\b(top|bottom|left|right)?[pP]adding\\s*:", "positioner padding (5.7)" },
            { "Qt\\.callLater", "Qt.callLater (5.8)" },
        } };
        for (const auto &rule : rules) {
            const QRegularExpression pattern(QLatin1String(rule.pattern), QRegularExpression::MultilineOption);
            QVERIFY2(!pattern.match(code).hasMatch(), rule.what);
        }
        static const QRegularExpression quickImport(QStringLiteral("^import QtQuick (\\d+)\\.(\\d+)"),
                                                    QRegularExpression::MultilineOption);
        const QRegularExpressionMatch match = quickImport.match(code);
        QVERIFY2(match.hasMatch(), "imports QtQuick");
        QVERIFY2(match.captured(1).toInt() == 2 && match.captured(2).toInt() <= 6, "QtQuick 2.6 at most");
    }

    void platformTypes()
    {
        const QSet<QString> closedTypes {
            QStringLiteral("AccountCreationAgent"), QStringLiteral("AccountSettingsAgent"),
            QStringLiteral("AccountCredentialsAgent"), QStringLiteral("AccountBusyPage"),
            QStringLiteral("StandardAccountSettingsPullDownMenu"), QStringLiteral("AccountCredentialsUpdater")
        };
        const QSet<QString> openTypes {
            QStringLiteral("Item"), QStringLiteral("Column"), QStringLiteral("Row"), QStringLiteral("Component"),
            QStringLiteral("Repeater"), QStringLiteral("SilicaListView"), QStringLiteral("ViewPlaceholder"),
            QStringLiteral("QtObject"), QStringLiteral("Dialog"), QStringLiteral("Page"),
            QStringLiteral("SilicaFlickable"), QStringLiteral("DialogHeader"), QStringLiteral("PageHeader"),
            QStringLiteral("Label"), QStringLiteral("TextField"), QStringLiteral("PasswordField"),
            QStringLiteral("ComboBox"), QStringLiteral("ContextMenu"), QStringLiteral("MenuItem"),
            QStringLiteral("TextSwitch"), QStringLiteral("Button"), QStringLiteral("SectionHeader"),
            QStringLiteral("DetailItem"), QStringLiteral("VerticalScrollDecorator"), QStringLiteral("BusyIndicator"),
            QStringLiteral("FilePickerPage"), QStringLiteral("Account"), QStringLiteral("AccountManager"),
            QStringLiteral("NetVfsProbe"), QStringLiteral("SshKeyTool"), QStringLiteral("NetVfsAccountSetup"),
            QStringLiteral("NetVfsCreationAgent"), QStringLiteral("NetVfsSettingsAgent"),
            QStringLiteral("NetVfsUpdateAgent"), QStringLiteral("NetVfsSettingsPage"),
            QStringLiteral("ConnectionDialog"), QStringLiteral("ProbeBusyPage"),
            QStringLiteral("ServerIdentityDialog"), QStringLiteral("SshKeyPage"),
            QStringLiteral("NetVfsConsentPage"), QStringLiteral("NetVfsConsentModel"), QStringLiteral("ListItem"),
            QStringLiteral("Image"), QStringLiteral("NetVfsAccessPage"), QStringLiteral("NetVfsAccessRequestDialog"),
            QStringLiteral("NetVfsAccessModel"), QStringLiteral("AccessColumn"), QStringLiteral("AccessComboBox"),
            QStringLiteral("ScrollToEnd"), QStringLiteral("Connections"), QStringLiteral("SmoothedAnimation"),
            QStringLiteral("AccountHeader"), QStringLiteral("ServiceSwitch"), QStringLiteral("IconTextSwitch"),
            QStringLiteral("HighlightImage")
        };
        const QSet<QString> agentMembers {
            QStringLiteral("initialPage"), QStringLiteral("delayDeletion"), QStringLiteral("accountManager"),
            QStringLiteral("accountProvider"), QStringLiteral("endDestination"), QStringLiteral("endDestinationAction"),
            QStringLiteral("endDestinationProperties"), QStringLiteral("endDestinationReplaceTarget"),
            QStringLiteral("accountCreated"), QStringLiteral("accountCreationError"),
            QStringLiteral("goToEndDestination"), QStringLiteral("accountId"), QStringLiteral("accountsHeaderText"),
            QStringLiteral("accountIsReadOnly"), QStringLiteral("accountNotSignedIn"),
            QStringLiteral("accountDeletionRequested"), QStringLiteral("canCancelUpdate"),
            QStringLiteral("credentialsUpdated"), QStringLiteral("credentialsUpdateError")
        };
        static const QRegularExpression instantiation(QStringLiteral("(?:^|[\\s:])([A-Z]\\w*)\\s*\\{"),
                                                      QRegularExpression::MultilineOption);
        static const QRegularExpression agentUse(QStringLiteral("\\b(?:root|agent)\\.([a-zA-Z_]\\w*)"));
        static const QRegularExpression declared(
                    QStringLiteral("(?:property\\s+[\\w.]+\\s+|function\\s+|signal\\s+)([a-zA-Z_]\\w*)"));
        for (const QString &file : qmlFiles()) {
            const QString code = codeOf(file);
            for (const QString &forbidden : { QStringLiteral("OnlineSync"), QStringLiteral("AccountFactory"),
                                               QStringLiteral("StandardAccountSettingsDisplay"),
                                               QStringLiteral("AccountAuthenticator") })
                QVERIFY2(!code.contains(forbidden), qPrintable(file + QStringLiteral(": ") + forbidden));
            for (const QString &type : matches(code, instantiation))
                QVERIFY2(closedTypes.contains(type) || openTypes.contains(type),
                         qPrintable(file + QStringLiteral(": unexpected type ") + type));
            const QSet<QString> own = matches(code, declared);
            for (const QString &member : matches(code, agentUse))
                QVERIFY2(own.contains(member) || agentMembers.contains(member),
                         qPrintable(file + QStringLiteral(": agent member outside the closed set: ") + member));
        }
    }

    void uiFiles_data()
    {
        QTest::addColumn<QString>("file");
        QTest::addColumn<QString>("type");
        QTest::addColumn<QString>("provider");
        for (const QString &p :
             { QStringLiteral("sftp"), QStringLiteral("smb"), QStringLiteral("webdav"), QStringLiteral("ftps") }) {
            QTest::newRow(qPrintable(p)) << p + QStringLiteral(".qml") << "NetVfsCreationAgent" << p;
            QTest::newRow(qPrintable(p + QStringLiteral("-settings"))) << p + QStringLiteral("-settings.qml")
                                                                       << "NetVfsSettingsAgent" << p;
            QTest::newRow(qPrintable(p + QStringLiteral("-update"))) << p + QStringLiteral("-update.qml")
                                                                     << "NetVfsUpdateAgent" << p;
        }
    }

    void uiFiles()
    {
        QFETCH(QString, file);
        QFETCH(QString, type);
        QFETCH(QString, provider);
        const QString code = codeOf(SourceDir + QStringLiteral("/accounts/ui/") + file);
        QVERIFY(code.contains(QStringLiteral("import org.netvfs.accounts 1.0")));
        QVERIFY(code.contains(type + QStringLiteral(" {")));
        QVERIFY(code.contains(QStringLiteral("provider: \"") + provider + QLatin1Char('"')));
        const QString pri = readFile(SourceDir + QStringLiteral("/accounts/providers.pri"));
        QVERIFY(pri.contains(QStringLiteral("NETVFS_PROVIDERS = sftp smb webdav ftps\n")));
        QVERIFY(pri.contains(QStringLiteral("NETVFS_BACKUP_PROVIDERS = sftp smb webdav ftps\n")));
    }

    void providerFiles_data()
    {
        QTest::addColumn<QString>("provider");
        QTest::addColumn<QString>("name");
        QTest::newRow("sftp") << "sftp" << "SFTP";
        QTest::newRow("smb") << "smb" << "SMB";
        QTest::newRow("webdav") << "webdav" << "WebDAV";
        QTest::newRow("ftps") << "ftps" << "FTPS";
    }

    void providerFiles()
    {
        QFETCH(QString, provider);
        QFETCH(QString, name);
        const QString providerPath = BuildDir + QStringLiteral("/accounts/providers/") + provider + QStringLiteral(".provider");
        const QMap<QString, QString> p = readXml(providerPath);
        QVERIFY2(!p.isEmpty() && !p.contains(QStringLiteral("error")), qPrintable(providerPath));
        QCOMPARE(p.value(QStringLiteral("provider@id")), provider);
        QCOMPARE(p.value(QStringLiteral("provider@version")), QStringLiteral("1.0"));
        QCOMPARE(p.value(QStringLiteral("provider/name")), name);
        QVERIFY(!p.value(QStringLiteral("provider/description")).isEmpty());
        QCOMPARE(p.value(QStringLiteral("provider/icon")), QStringLiteral("image://theme/graphic-service-") + provider);
        QVERIFY2(!readFile(providerPath).contains(QStringLiteral("<tag")), "no user-group tag");

        const QString filesPath = BuildDir + QStringLiteral("/accounts/files-services/services/") + provider
                + QStringLiteral("-files.service");
        const QMap<QString, QString> f = readXml(filesPath);
        QVERIFY2(!f.isEmpty() && !f.contains(QStringLiteral("error")), qPrintable(filesPath));
        QCOMPARE(f.value(QStringLiteral("service@id")), provider + QStringLiteral("-files"));
        QCOMPARE(f.value(QStringLiteral("service/type")), QStringLiteral("netvfs-files"));
        QCOMPARE(f.value(QStringLiteral("service/name")), QStringLiteral("Files"));
        QCOMPARE(f.value(QStringLiteral("service/provider")), provider);
        QCOMPARE(f.value(QStringLiteral("setting:method")), QStringLiteral("password"));
        QVERIFY(!f.contains(QStringLiteral("setting:sync_profile_templates")));

        const QString servicePath = BuildDir + QStringLiteral("/accounts/services/") + provider + QStringLiteral("-backup.service");
        const QMap<QString, QString> s = readXml(servicePath);
        QVERIFY2(!s.isEmpty() && !s.contains(QStringLiteral("error")), qPrintable(servicePath));
        QCOMPARE(s.value(QStringLiteral("service@id")), provider + QStringLiteral("-backup"));
        QCOMPARE(s.value(QStringLiteral("service/type")), QStringLiteral("storage"));
        QCOMPARE(s.value(QStringLiteral("service/name")), QStringLiteral("Backups"));
        QCOMPARE(s.value(QStringLiteral("service/icon")), QStringLiteral("image://theme/icon-m-storage"));
        QCOMPARE(s.value(QStringLiteral("service/provider")), provider);
        QCOMPARE(s.value(QStringLiteral("setting:sync_profile_templates")),
                 QStringLiteral("[\"%1.Backup\", \"%1.BackupQuery\", \"%1.BackupRestore\"]").arg(provider));
        QCOMPARE(s.value(QStringLiteral("service/template/setting@type")), QStringLiteral("as"));
        QCOMPARE(s.value(QStringLiteral("setting:method")), QStringLiteral("password"));
        QCOMPARE(s.value(QStringLiteral("setting:mechanism")), QStringLiteral("password"));
        QCOMPARE(s.value(QStringLiteral("service/template/group@name")), QStringLiteral("auth"));
    }

    void serviceType()
    {
        const QString path = SourceDir + QStringLiteral("/accounts/files-services/netvfs-files.service-type");
        const QMap<QString, QString> t = readXml(path);
        QVERIFY2(!t.isEmpty() && !t.contains(QStringLiteral("error")), qPrintable(path));
        QCOMPARE(t.value(QStringLiteral("service-type@id")), QStringLiteral("netvfs-files"));
        QCOMPARE(t.value(QStringLiteral("service-type/name")), QStringLiteral("Files"));
    }

    void icons_data()
    {
        QTest::addColumn<QString>("provider");
        QTest::newRow("sftp") << "sftp";
        QTest::newRow("smb") << "smb";
        QTest::newRow("webdav") << "webdav";
        QTest::newRow("ftps") << "ftps";
    }

    void icons()
    {
        const QString path = SourceDir + QStringLiteral("/accounts/icons/svgs/icons/graphic-service-")
                + QTest::currentDataTag() + QStringLiteral(".svg");
        const QMap<QString, QString> svg = readXml(path);
        QVERIFY2(!svg.isEmpty() && !svg.contains(QStringLiteral("error")), qPrintable(path));
        QCOMPARE(svg.value(QStringLiteral("svg@width")), QStringLiteral("86"));
        QCOMPARE(svg.value(QStringLiteral("svg@height")), QStringLiteral("86"));
        QVERIFY2(!readFile(path).contains(QStringLiteral("href")), "self-contained artwork");
    }

    void translationsComplete()
    {
        QTranslator translator;
        QVERIFY(translator.load(QStringLiteral("netvfs_eng_en"), BuildDir + QStringLiteral("/translations")));
        static const QRegularExpression call(QStringLiteral("q[st]TrId\\(\"([^\"]+)\"\\)"));
        QStringList files = qmlFiles();
        files += filesIn(QStringLiteral("src/qml"), { QStringLiteral("*.cpp") });
        int ids = 0;
        for (const QString &file : files) {
            for (const QString &id : matches(readFile(file), call)) {
                ++ids;
                QVERIFY2(id.startsWith(QStringLiteral("settings-accounts-netvfs-")), qPrintable(id));
                const QString text = translator.translate(nullptr, id.toUtf8().constData());
                QVERIFY2(!text.isEmpty() && text != id, qPrintable(file + QStringLiteral(": ") + id));
            }
        }
        QVERIFY(ids > 50);

        QStringList descriptorIds;
        for (const QString &file : filesIn(QStringLiteral("accounts/descriptors"), { QStringLiteral("*.json") }))
            descriptorIds += matches(readFile(file), QRegularExpression(QStringLiteral("\"(settings-accounts-netvfs-[^\"]+)\""))).values();
        QVERIFY(descriptorIds.size() > 20);
        for (const QString &id : descriptorIds) {
            const QString text = translator.translate(nullptr, id.toUtf8().constData());
            QVERIFY2(!text.isEmpty() && text != id, qPrintable(id));
        }
    }
};

QTEST_GUILESS_MAIN(TestQmlModule)
#include "tst_qmlmodule.moc"
