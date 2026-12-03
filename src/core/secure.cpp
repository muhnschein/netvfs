// SPDX-License-Identifier: LGPL-2.1-or-later
#include "secure.h"

#include <cstddef>

namespace NetVfs {

namespace {
void wipeBytes(void *data, size_t count)
{
    volatile auto *p = static_cast<std::byte *>(data);
    while (count--)
        *p++ = std::byte{0};
}
}

void secureWipe(QByteArray &data)
{
    if (data.data_ptr()->alloc != 0)
        wipeBytes(data.data_ptr()->data(), static_cast<size_t>(data.size()));
    data.clear();
}

void secureWipe(QString &data)
{
    if (data.data_ptr()->alloc != 0)
        wipeBytes(data.data_ptr()->data(), static_cast<size_t>(data.size()) * sizeof(QChar));
    data.clear();
}

}