// SPDX-License-Identifier: LGPL-2.1-or-later
#include <SignOn/Identity>
#include <SignOn/IdentityInfo>

#include <QtCore/QCoreApplication>
#include <QtCore/QTextStream>
#include <QtCore/QTimer>

#include <cstdio>

int main(int argc, char **argv)
{
    QCoreApplication app(argc, argv);
    const QStringList args = app.arguments();
    const QByteArray secret = qgetenv("NETVFS_SECRET");
    if (args.size() != 2 || secret.isEmpty()) {
        std::fputs("usage: NETVFS_SECRET=... netvfs-soak-secret USER\n", stderr);
        return 2;
    }
    SignOn::IdentityInfo info;
    info.setCaption(QStringLiteral("netvfs soak"));
    info.setUserName(args.at(1));
    info.setSecret(QString::fromUtf8(secret), true);
    info.setMethod(QStringLiteral("password"), QStringList() << QStringLiteral("password"));
    info.setAccessControlList(QStringList() << QStringLiteral("*"));
    SignOn::Identity *identity = SignOn::Identity::newIdentity(info, &app);
    int code = 1;
    QObject::connect(identity, &SignOn::Identity::credentialsStored, &app, [&app, &code](quint32 id) {
        QTextStream(stdout) << id << '\n';
        code = 0;
        app.quit();
    });
    QObject::connect(identity, &SignOn::Identity::error, &app, [&app](const SignOn::Error &error) {
        QTextStream(stderr) << "signond: " << error.message() << '\n';
        app.quit();
    });
    QTimer::singleShot(60000, &app, [&app]() {
        std::fputs("signond did not answer\n", stderr);
        app.quit();
    });
    identity->storeCredentials();
    app.exec();
    return code;
}
