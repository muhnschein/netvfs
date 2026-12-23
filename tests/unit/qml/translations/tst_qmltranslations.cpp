// SPDX-License-Identifier: LGPL-2.1-or-later
#include "translations.h"

#include <QtCore/QCoreApplication>
#include <QtCore/QDir>
#include <QtCore/QFile>
#include <QtCore/QMap>
#include <QtCore/QProcess>
#include <QtCore/QRegularExpression>
#include <QtCore/QTemporaryDir>
#include <QtCore/QXmlStreamReader>
#include <QtTest/QtTest>

#include <cstdio>

namespace {
const QString SourceDir = QStringLiteral(NETVFS_SOURCE_DIR);
const QString BuildDir = QStringLiteral(NETVFS_TEST_BUILD_DIR);
const QString QtBins = QStringLiteral(NETVFS_TEST_QT_BINS);
const QStringList Languages = {
    QStringLiteral("bg"), QStringLiteral("bn"), QStringLiteral("cs"), QStringLiteral("da"), QStringLiteral("de"),
    QStringLiteral("el"), QStringLiteral("es"), QStringLiteral("et"), QStringLiteral("fi"), QStringLiteral("fr"),
    QStringLiteral("gu"), QStringLiteral("hi"), QStringLiteral("hu"), QStringLiteral("it"), QStringLiteral("kn"),
    QStringLiteral("lt"), QStringLiteral("lv"), QStringLiteral("ml"), QStringLiteral("mr"), QStringLiteral("nb"),
    QStringLiteral("nl"), QStringLiteral("pa"), QStringLiteral("pl"), QStringLiteral("pt"), QStringLiteral("pt_BR"),
    QStringLiteral("ro"), QStringLiteral("ru"), QStringLiteral("sk"), QStringLiteral("sl"), QStringLiteral("sv"),
    QStringLiteral("ta"), QStringLiteral("te"), QStringLiteral("tr"), QStringLiteral("tt"), QStringLiteral("uk"),
    QStringLiteral("vi"), QStringLiteral("zh_CN"), QStringLiteral("zh_HK"), QStringLiteral("zh_TW"),
};
const char ProbeDir[] = "NETVFS_TRANSLATION_PROBE_DIR";
const char ProbeId[] = "NETVFS_TRANSLATION_PROBE_ID";
const QString ProbedId = QStringLiteral("settings-accounts-netvfs-la-access_explanation");

struct Message {
    QString source;
    QString translation;
    QString type;
};

struct Catalogue {
    QString language;
    QMap<QString, Message> messages;
    QString error;
};

Catalogue readCatalogue(const QString &path)
{
    Catalogue catalogue;
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly)) {
        catalogue.error = file.errorString();
        return catalogue;
    }
    QXmlStreamReader xml(&file);
    QString id;
    while (!xml.atEnd()) {
        if (xml.readNext() != QXmlStreamReader::StartElement)
            continue;
        if (xml.name() == QLatin1String("TS")) {
            catalogue.language = xml.attributes().value(QStringLiteral("language")).toString();
        } else if (xml.name() == QLatin1String("message")) {
            id = xml.attributes().value(QStringLiteral("id")).toString();
            catalogue.messages.insert(id, Message());
        } else if (xml.name() == QLatin1String("source")) {
            catalogue.messages[id].source = xml.readElementText();
        } else if (xml.name() == QLatin1String("translation")) {
            catalogue.messages[id].type = xml.attributes().value(QStringLiteral("type")).toString();
            catalogue.messages[id].translation = xml.readElementText();
        }
    }
    if (xml.hasError())
        catalogue.error = xml.errorString();
    return catalogue;
}

QString cataloguePath(const QString &language)
{
    return SourceDir + QStringLiteral("/translations/netvfs-") + language + QStringLiteral(".ts");
}

QString translationIn(const QString &language, const QString &id)
{
    const Catalogue catalogue = language.isEmpty()
            ? readCatalogue(BuildDir + QStringLiteral("/translations/netvfs.ts"))
            : readCatalogue(cataloguePath(language));
    const Message message = catalogue.messages.value(id);
    return language.isEmpty() ? message.source : message.translation;
}

QString probe(const QString &directory, const QString &lang)
{
    QProcess process;
    QProcessEnvironment env = QProcessEnvironment::systemEnvironment();
    env.remove(QStringLiteral("LANGUAGE"));
    env.remove(QStringLiteral("LC_ALL"));
    env.remove(QStringLiteral("LC_MESSAGES"));
    env.insert(QStringLiteral("LANG"), lang);
    env.insert(QLatin1String(ProbeDir), directory);
    env.insert(QLatin1String(ProbeId), ProbedId);
    process.setProcessEnvironment(env);
    process.start(QCoreApplication::applicationFilePath(), QStringList());
    if (!process.waitForFinished(30000) || process.exitStatus() != QProcess::NormalExit || process.exitCode() != 0)
        return QStringLiteral("probe failed: ") + QString::fromUtf8(process.readAllStandardError());
    return QString::fromUtf8(process.readAllStandardOutput());
}

bool release(const QString &ts, const QString &qm, QString *output)
{
    QProcess process;
    process.setProcessChannelMode(QProcess::MergedChannels);
    process.start(QtBins + QStringLiteral("/lrelease"),
                  { QStringLiteral("-idbased"), QStringLiteral("-silent"), ts, QStringLiteral("-qm"), qm });
    const bool ran = process.waitForFinished(60000) && process.exitStatus() == QProcess::NormalExit;
    *output = QString::fromUtf8(process.readAll());
    return ran && process.exitCode() == 0;
}

}

class TestQmlTranslations : public QObject
{
    Q_OBJECT

private slots:
    void everyLanguageHasACatalogue()
    {
        QStringList found;
        for (const QString &name : QDir(SourceDir + QStringLiteral("/translations"))
                     .entryList({ QStringLiteral("netvfs-*.ts") }, QDir::Files, QDir::Name)) {
            found << name.mid(int(qstrlen("netvfs-")), name.size() - int(qstrlen("netvfs-.ts")));
        }
        QStringList expected = Languages;
        expected.sort();
        QCOMPARE(found, expected);
    }

    void catalogueIsComplete_data()
    {
        QTest::addColumn<QString>("language");
        for (const QString &language : Languages)
            QTest::newRow(qPrintable(language)) << language;
    }

    void catalogueIsComplete()
    {
        QFETCH(QString, language);
        const Catalogue english = readCatalogue(BuildDir + QStringLiteral("/translations/netvfs.ts"));
        QVERIFY2(english.error.isEmpty(), qPrintable(english.error));
        QVERIFY(english.messages.size() > 100);
        const Catalogue catalogue = readCatalogue(cataloguePath(language));
        QVERIFY2(catalogue.error.isEmpty(), qPrintable(catalogue.error));
        QCOMPARE(catalogue.language, language);
        QCOMPARE(catalogue.messages.keys(), english.messages.keys());
        static const QRegularExpression placeholder(QStringLiteral("%\\d"));
        for (auto it = english.messages.cbegin(); it != english.messages.cend(); ++it) {
            const Message message = catalogue.messages.value(it.key());
            const QString where = language + QStringLiteral(": ") + it.key();
            QCOMPARE(message.source, it->source);
            QVERIFY2(message.type.isEmpty(), qPrintable(where + QStringLiteral(" is ") + message.type));
            QVERIFY2(!message.translation.trimmed().isEmpty(), qPrintable(where));
            QVERIFY2(message.translation.count(placeholder) == it->source.count(placeholder)
                             && message.translation.count(QStringLiteral("%1")) == it->source.count(QStringLiteral("%1")),
                     qPrintable(where + QStringLiteral(": ") + message.translation));
        }
    }

    void cataloguesAreCurrent()
    {
        QTemporaryDir work;
        QVERIFY(work.isValid());
        QStringList targets;
        for (const QString &language : Languages) {
            const QString target = work.filePath(QStringLiteral("netvfs-") + language + QStringLiteral(".ts"));
            QVERIFY(QFile::copy(cataloguePath(language), target));
            targets << target;
        }
        QProcess lupdate;
        lupdate.setWorkingDirectory(SourceDir);
        lupdate.setProcessChannelMode(QProcess::MergedChannels);
        lupdate.start(QtBins + QStringLiteral("/lupdate"),
                      QStringList { QStringLiteral("-silent"), QStringLiteral("-locations"), QStringLiteral("none"),
                                    QStringLiteral("-no-obsolete"), QStringLiteral("src/qml"), QStringLiteral("accounts/ui"),
                                    QStringLiteral("src/bridge/ffi"), QStringLiteral("-ts") }
                              + targets);
        QVERIFY(lupdate.waitForFinished(120000));
        QVERIFY2(lupdate.exitCode() == 0, lupdate.readAll().constData());
        for (const QString &language : Languages) {
            QFile committed(cataloguePath(language));
            QFile regenerated(work.filePath(QStringLiteral("netvfs-") + language + QStringLiteral(".ts")));
            QVERIFY(committed.open(QIODevice::ReadOnly) && regenerated.open(QIODevice::ReadOnly));
            QVERIFY2(committed.readAll() == regenerated.readAll(),
                     qPrintable(language + QStringLiteral(": out of date, run make translations")));
        }
    }

    void cataloguesCompileWithoutWarnings()
    {
        QTemporaryDir work;
        QVERIFY(work.isValid());
        for (const QString &language : Languages) {
            QString output;
            const QString qm = work.filePath(language + QStringLiteral(".qm"));
            QVERIFY2(release(cataloguePath(language), qm, &output) && output.isEmpty(),
                     qPrintable(language + QStringLiteral(": ") + output));
            QVERIFY(QFile::exists(qm));
        }
    }

    void systemLanguageChoosesCatalogue_data()
    {
        QTest::addColumn<QString>("lang");
        QTest::addColumn<QString>("language");
        QTest::addColumn<QStringList>("others");
        const QString english;
        QTest::newRow("Finnish") << QStringLiteral("fi_FI.UTF-8") << QStringLiteral("fi") << QStringList { english };
        QTest::newRow("German in Austria") << QStringLiteral("de_AT.UTF-8") << QStringLiteral("de") << QStringList { english };
        QTest::newRow("Swedish in Finland") << QStringLiteral("sv_FI.UTF-8") << QStringLiteral("sv") << QStringList { QStringLiteral("fi") };
        QTest::newRow("Portuguese in Brazil") << QStringLiteral("pt_BR.UTF-8") << QStringLiteral("pt_BR") << QStringList { QStringLiteral("pt") };
        QTest::newRow("Portuguese in Portugal") << QStringLiteral("pt_PT.UTF-8") << QStringLiteral("pt") << QStringList { QStringLiteral("pt_BR") };
        QTest::newRow("Chinese in Hong Kong")
                << QStringLiteral("zh_HK.UTF-8") << QStringLiteral("zh_HK") << QStringList { QStringLiteral("zh_TW"), QStringLiteral("zh_CN") };
        QTest::newRow("Chinese in Taiwan")
                << QStringLiteral("zh_TW.UTF-8") << QStringLiteral("zh_TW") << QStringList { QStringLiteral("zh_HK"), QStringLiteral("zh_CN") };
        QTest::newRow("Chinese in China")
                << QStringLiteral("zh_CN.UTF-8") << QStringLiteral("zh_CN") << QStringList { QStringLiteral("zh_HK"), QStringLiteral("zh_TW") };
        QTest::newRow("English") << QStringLiteral("en_GB.UTF-8") << english << QStringList { QStringLiteral("fi") };
        QTest::newRow("language without catalogue") << QStringLiteral("ja_JP.UTF-8") << english << QStringList { QStringLiteral("fi") };
    }

    void systemLanguageChoosesCatalogue()
    {
        QFETCH(QString, lang);
        QFETCH(QString, language);
        QFETCH(QStringList, others);
        const QString expected = translationIn(language, ProbedId);
        QVERIFY(!expected.isEmpty());
        for (const QString &other : others)
            QVERIFY2(translationIn(other, ProbedId) != expected, qPrintable(other));
        QCOMPARE(probe(BuildDir + QStringLiteral("/translations"), lang), expected);
    }

    void messageMissingFromLanguageShowsInEnglish()
    {
        QTemporaryDir work;
        QVERIFY(work.isValid());
        QVERIFY(QFile::copy(BuildDir + QStringLiteral("/translations/netvfs_eng_en.qm"),
                            work.filePath(QStringLiteral("netvfs_eng_en.qm"))));
        QFile finnish(cataloguePath(QStringLiteral("fi")));
        QVERIFY(finnish.open(QIODevice::ReadOnly));
        QString text = QString::fromUtf8(finnish.readAll());
        const QRegularExpression probed(QStringLiteral("\\s*<message id=\"") + ProbedId + QStringLiteral("\">.*?</message>"),
                                        QRegularExpression::DotMatchesEverythingOption);
        QVERIFY(text.contains(probed));
        text.remove(probed);
        const QString ts = work.filePath(QStringLiteral("netvfs-fi.ts"));
        QFile reduced(ts);
        QVERIFY(reduced.open(QIODevice::WriteOnly) && reduced.write(text.toUtf8()) == text.toUtf8().size());
        reduced.close();
        QString output;
        QVERIFY2(release(ts, work.filePath(QStringLiteral("netvfs-fi.qm")), &output), qPrintable(output));
        QCOMPARE(probe(work.path(), QStringLiteral("fi_FI.UTF-8")), translationIn(QString(), ProbedId));
    }
};

int main(int argc, char *argv[])
{
    if (qEnvironmentVariableIsSet(ProbeDir)) {
        QCoreApplication app(argc, argv);
        NetVfsUi::installTranslations(&app, QString::fromLocal8Bit(qgetenv(ProbeDir)));
        const QByteArray text = qtTrId(qgetenv(ProbeId).constData()).toUtf8();
        return std::fwrite(text.constData(), 1, size_t(text.size()), stdout) == size_t(text.size()) ? 0 : 1;
    }
    QCoreApplication app(argc, argv);
    TestQmlTranslations test;
    return QTest::qExec(&test, argc, argv);
}

#include "tst_qmltranslations.moc"
