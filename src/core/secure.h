// SPDX-License-Identifier: LGPL-2.1-or-later
#ifndef NETVFS_SECURE_H
#define NETVFS_SECURE_H

#include "netvfs_global.h"

#include <QtCore/QByteArray>
#include <QtCore/QString>

namespace NetVfs {

// Overwrite secret material in place before release (best effort): every implicit copy sharing the
// buffer reads zeros afterwards; static and raw data is only released.
NETVFS_EXPORT void secureWipe(QByteArray &data);
NETVFS_EXPORT void secureWipe(QString &data);

}
#endif
