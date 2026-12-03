// SPDX-License-Identifier: LGPL-2.1-or-later
#include "secure.h"

#include <cstring>

namespace NetVfs {

namespace {
void wipeBytes(char *data, size_t count)
{
    volatile char *p = data;
    while (count--)
        *p++ = 0;
}
}

void secureWipe(QByteArray &data)
{
    if (data.data_ptr()->alloc != 0)
        wipeBytes(const_cast<char *>(data.constData()), static_cast<size_t>(data.size()));
    data.clear();
}

void secureWipe(QString &data)
{
    if (data.data_ptr()->alloc != 0)
        wipeBytes(reinterpret_cast<char *>(const_cast<QChar *>(data.constData())),
                  static_cast<size_t>(data.size()) * sizeof(QChar));
    data.clear();
}

}