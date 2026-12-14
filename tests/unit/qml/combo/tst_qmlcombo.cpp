// SPDX-License-Identifier: LGPL-2.1-or-later
#include <QtCore/QDir>
#include <QtCore/QFile>
#include <QtCore/QTemporaryDir>
#include <QtQml/QQmlComponent>
#include <QtQml/QQmlEngine>
#include <QtTest/QtTest>

#include <memory>

namespace {
const QString SourceDir = QStringLiteral(NETVFS_SOURCE_DIR);

const QByteArray SilicaQmldir = QByteArrayLiteral(
        "module Sailfish.Silica\n"
        "ComboBox 1.0 ComboBox.qml\n"
        "ContextMenu 1.0 ContextMenu.qml\n"
        "MenuItem 1.0 MenuItem.qml\n");
const QByteArray ComboBoxStub = QByteArrayLiteral(
        "import QtQuick 2.0\n"
        "Item {\n"
        "    property int currentIndex: -1\n"
        "    property string label\n"
        "    property Item menu\n"
        "}\n");
const QByteArray ContextMenuStub = QByteArrayLiteral("import QtQuick 2.0\nItem {}\n");
const QByteArray MenuItemStub = QByteArrayLiteral("import QtQuick 2.0\nItem { property string text }\n");

const QByteArray StoredLevel = QByteArrayLiteral(
        "import QtQuick 2.0\n"
        "Item {\n"
        "    id: root\n"
        "    property string stored: \"ask\"\n"
        "    property string picked\n"
        "    property string kept: \"ask\"\n"
        "    readonly property int shown: box.currentIndex\n"
        "    function pick(index) {\n"
        "        box.currentIndex = index\n"
        "    }\n"
        "    AccessComboBox {\n"
        "        id: box\n"
        "        withAsk: true\n"
        "        choice: root.stored\n"
        "        onChosen: {\n"
        "            root.picked = picked\n"
        "            root.stored = picked\n"
        "            root.stored = root.kept\n"
        "        }\n"
        "    }\n"
        "}\n");

bool writeFile(const QString &path, const QByteArray &data)
{
    QFile file(path);
    return file.open(QIODevice::WriteOnly) && file.write(data) == data.size();
}
}

class TestQmlCombo : public QObject
{
    Q_OBJECT

private slots:
    void shownLevelFollowsTheStoredOneAfterAPick()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        const QString silica = dir.filePath(QStringLiteral("imports/Sailfish/Silica"));
        QVERIFY(QDir().mkpath(silica));
        QVERIFY(writeFile(silica + QStringLiteral("/qmldir"), SilicaQmldir));
        QVERIFY(writeFile(silica + QStringLiteral("/ComboBox.qml"), ComboBoxStub));
        QVERIFY(writeFile(silica + QStringLiteral("/ContextMenu.qml"), ContextMenuStub));
        QVERIFY(writeFile(silica + QStringLiteral("/MenuItem.qml"), MenuItemStub));
        QVERIFY(QFile::copy(SourceDir + QStringLiteral("/src/qml/AccessComboBox.qml"),
                            dir.filePath(QStringLiteral("AccessComboBox.qml"))));

        QQmlEngine engine;
        engine.addImportPath(dir.filePath(QStringLiteral("imports")));
        QQmlComponent component(&engine);
        component.setData(StoredLevel, QUrl::fromLocalFile(dir.filePath(QStringLiteral("Page.qml"))));
        std::unique_ptr<QObject> page(component.create());
        QVERIFY2(page, qPrintable(component.errorString()));
        QCOMPARE(page->property("shown").toInt(), 0);

        QVERIFY(QMetaObject::invokeMethod(page.get(), "pick", Q_ARG(QVariant, 1)));
        QCOMPARE(page->property("picked").toString(), QStringLiteral("full"));
        QCOMPARE(page->property("shown").toInt(), 0);
        page->setProperty("stored", QStringLiteral("read"));
        QCOMPARE(page->property("shown").toInt(), 3);
        QCOMPARE(page->property("picked").toString(), QStringLiteral("full"));

        page->setProperty("kept", QStringLiteral("read-add"));
        QVERIFY(QMetaObject::invokeMethod(page.get(), "pick", Q_ARG(QVariant, 2)));
        QCOMPARE(page->property("picked").toString(), QStringLiteral("read-add"));
        QCOMPARE(page->property("shown").toInt(), 2);
    }
};

QTEST_MAIN(TestQmlCombo)
#include "tst_qmlcombo.moc"
