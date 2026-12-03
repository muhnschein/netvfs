// SPDX-License-Identifier: LGPL-2.1-or-later
#include "secure.h"

#include <cstddef>

namespace NetVfs {

namespace {
template <typename Unit>
void wipeUnits(Unit *data, size_t count)
{
    volatile Unit *p = data;
    while (count--)
        *p++ = Unit {};
}
}

void secureWipe(QByteArray &data)
{
    if (data.data_ptr()->alloc != 0)
        wipeUnits(data.data_ptr()->data(), static_cast<size_t>(data.size()));
    data.clear();
}

void secureWipe(QString &data)
{
    if (data.data_ptr()->alloc != 0)
        wipeUnits(data.data_ptr()->data(), static_cast<size_t>(data.size()));
    data.clear();
}

}