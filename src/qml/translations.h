// SPDX-License-Identifier: LGPL-2.1-or-later
#ifndef NETVFS_QML_TRANSLATIONS_H
#define NETVFS_QML_TRANSLATIONS_H

#include <QtCore/QString>

class QObject;

namespace NetVfsUi {
void installTranslations(QObject *owner, const QString &directory);
}

#endif
