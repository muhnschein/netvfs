// SPDX-License-Identifier: LGPL-2.1-or-later
#include <QtCore/QFile>
#include <QtCore/QTemporaryDir>
#include <QtQml/QQmlComponent>
#include <QtQml/QQmlEngine>
#include <QtQuick/QQuickItem>
#include <QtQuick/QQuickWindow>
#include <QtTest/QtTest>

#include <memory>

namespace {
const QString SourceDir = QStringLiteral(NETVFS_SOURCE_DIR);

const QByteArray SettingsLikePage = QByteArrayLiteral(
        "import QtQuick 2.0\n"
        "Flickable {\n"
        "    id: view\n"
        "    property string testState\n"
        "    property int resultLines\n"
        "    property int growth\n"
        "    property alias revealScrolling: reveal.scrolling\n"
        "    width: 480\n"
        "    height: 200\n"
        "    contentHeight: column.height + 24\n"
        "    function startTest() {\n"
        "        reveal.cancel()\n"
        "        testState = \"running\"\n"
        "    }\n"
        "    function finishTest(lines) {\n"
        "        testState = \"done\"\n"
        "        resultLines = lines\n"
        "        reveal.follow()\n"
        "    }\n"
        "    Column {\n"
        "        id: column\n"
        "        width: parent.width\n"
        "        Item { width: 1; height: view.growth }\n"
        "        Item { width: 1; height: 400 }\n"
        "        Item { width: 1; height: 36; visible: view.testState === \"running\" }\n"
        "        Item { width: 1; height: view.resultLines * 36; visible: view.testState === \"done\" }\n"
        "    }\n"
        "    ScrollToEnd {\n"
        "        id: reveal\n"
        "        flickable: view\n"
        "    }\n"
        "}\n");

const QByteArray ResultAboveMoreContent = QByteArrayLiteral(
        "import QtQuick 2.0\n"
        "Flickable {\n"
        "    id: view\n"
        "    property bool done\n"
        "    property alias revealScrolling: reveal.scrolling\n"
        "    width: 480\n"
        "    height: 200\n"
        "    contentHeight: column.height\n"
        "    function finishTest() {\n"
        "        done = true\n"
        "        reveal.follow()\n"
        "    }\n"
        "    Column {\n"
        "        id: column\n"
        "        width: parent.width\n"
        "        Item { width: 1; height: 400 }\n"
        "        Item { id: result; width: 1; height: view.done ? 72 : 0 }\n"
        "        Item { width: 1; height: 600 }\n"
        "    }\n"
        "    ScrollToEnd {\n"
        "        id: reveal\n"
        "        flickable: view\n"
        "        target: result\n"
        "        margin: 10\n"
        "    }\n"
        "}\n");
}

class TestQmlScroll : public QObject
{
    Q_OBJECT

private slots:
    void initTestCase()
    {
        QQuickWindow::setSceneGraphBackend(QSGRendererInterface::Software);
    }

    void revealsResultThenLeavesLaterGrowthAlone_data()
    {
        QTest::addColumn<int>("resultLines");
        QTest::addColumn<qreal>("finalHeight");
        QTest::addColumn<qreal>("end");
        QTest::newRow("result grows after the scroll started") << 2 << 496.0 << 296.0;
        QTest::newRow("result as tall as the busy row") << 1 << 460.0 << 260.0;
    }

    void revealsResultThenLeavesLaterGrowthAlone()
    {
        QFETCH(int, resultLines);
        QFETCH(qreal, finalHeight);
        QFETCH(qreal, end);
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        QVERIFY(QFile::copy(SourceDir + QStringLiteral("/src/qml/ScrollToEnd.qml"),
                            dir.filePath(QStringLiteral("ScrollToEnd.qml"))));
        QQmlEngine engine;
        QQmlComponent component(&engine);
        component.setData(SettingsLikePage, QUrl::fromLocalFile(dir.filePath(QStringLiteral("Page.qml"))));
        std::unique_ptr<QObject> object(component.create());
        QVERIFY2(object, qPrintable(component.errorString()));
        auto *view = qobject_cast<QQuickItem *>(object.get());
        QVERIFY(view);

        QQuickWindow window;
        window.resize(480, 200);
        view->setParentItem(window.contentItem());
        window.show();
        QVERIFY(QTest::qWaitForWindowExposed(&window));

        QTRY_COMPARE(view->property("contentHeight").toReal(), 424.0);
        view->setProperty("contentY", 224.0);
        QVERIFY(QMetaObject::invokeMethod(view, "startTest"));
        QTRY_COMPARE(view->property("contentHeight").toReal(), 460.0);

        QVERIFY(QMetaObject::invokeMethod(view, "finishTest", Q_ARG(QVariant, resultLines)));
        QTRY_COMPARE(view->property("contentHeight").toReal(), finalHeight);
        QTRY_COMPARE(view->property("contentY").toReal(), end);
        QTRY_VERIFY(!view->property("revealScrolling").toBool());

        view->setProperty("growth", 60);
        QTRY_COMPARE(view->property("contentHeight").toReal(), finalHeight + 60);
        QVERIFY(!view->property("revealScrolling").toBool());
        QCOMPARE(view->property("contentY").toReal(), end);
    }

    void revealsTargetAndStopsAboveLaterContent()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        QVERIFY(QFile::copy(SourceDir + QStringLiteral("/src/qml/ScrollToEnd.qml"),
                            dir.filePath(QStringLiteral("ScrollToEnd.qml"))));
        QQmlEngine engine;
        QQmlComponent component(&engine);
        component.setData(ResultAboveMoreContent, QUrl::fromLocalFile(dir.filePath(QStringLiteral("Page.qml"))));
        std::unique_ptr<QObject> object(component.create());
        QVERIFY2(object, qPrintable(component.errorString()));
        auto *view = qobject_cast<QQuickItem *>(object.get());
        QVERIFY(view);

        QQuickWindow window;
        window.resize(480, 200);
        view->setParentItem(window.contentItem());
        window.show();
        QVERIFY(QTest::qWaitForWindowExposed(&window));

        QTRY_COMPARE(view->property("contentHeight").toReal(), 1000.0);
        view->setProperty("contentY", 100.0);
        QVERIFY(QMetaObject::invokeMethod(view, "finishTest"));
        QTRY_COMPARE(view->property("contentHeight").toReal(), 1072.0);
        QTRY_VERIFY(!view->property("revealScrolling").toBool());
        QCOMPARE(view->property("contentY").toReal(), 282.0);
    }
};

QTEST_MAIN(TestQmlScroll)
#include "tst_qmlscroll.moc"
