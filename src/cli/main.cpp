// SPDX-License-Identifier: LGPL-2.1-or-later
#include "cli.h"
#include "clisignals.h"

#include <QtCore/QCoreApplication>
#include <QtCore/QTextStream>

#include <cstdio>

int main(int argc, char *argv[])
{
    NetVfs::Cli::ignoreBrokenPipes();
    QCoreApplication app(argc, argv);
    QTextStream out(stdout);
    QTextStream err(stderr);
    return NetVfs::Cli::run(QCoreApplication::arguments().mid(1), out, err);
}
