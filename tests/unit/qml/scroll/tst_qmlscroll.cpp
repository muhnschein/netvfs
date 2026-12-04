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
        "        Item { width: 1; height: 400 }\n"
        "        Item { width: 1; height: 36; visible: view.testState === \"running\" }\n"
        "        Item { width: 1; height: view.resultLines * 36; visible: view.testState === \"done\" }\n"
        "    }\n"
        "    ScrollToEnd {\n"
        "        id: reveal\n"
        "        flickable: view\n"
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

    void followsResultThatGrowsAfterTheScrollStarted()
    {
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

        QVERIFY(QMetaObject::invokeMethod(view, "finishTest", Q_ARG(QVariant, 2)));
        QTRY_COMPARE(view->property("contentHeight").toReal(), 496.0);
        QTRY_COMPARE(view->property("contentY").toReal(), 296.0);
    }
};

QTEST_MAIN(TestQmlScroll)
#include "tst_qmlscroll.moc"
