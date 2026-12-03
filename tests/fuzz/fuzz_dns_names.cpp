// SPDX-License-Identifier: LGPL-2.1-or-later
// fuzz-sources: src/core/dnsmessage.cpp
// fuzz-qt: Core Network
#include "dnsmessage.h"

#include <cstddef>
#include <cstdint>

using namespace NetVfs;

namespace {

void require(bool condition)
{
    if (!condition)
        __builtin_trap();
}

void checkEncode(const QByteArray &name, bool splits)
{
    Dns::Message message;
    Dns::Question question;
    question.name = name;
    question.type = Dns::TypePtr;
    message.questions.append(question);
    Dns::Record ptr;
    ptr.name = name;
    ptr.type = Dns::TypePtr;
    ptr.target = name;
    message.answers.append(ptr);
    for (const bool compress : {true, false}) {
        const QByteArray wire = Dns::encode(message, compress);
        require(wire.size() <= Dns::MaxPacketSize);
        require(splits || wire.isEmpty());
    }
}

}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const QByteArray name(reinterpret_cast<const char *>(data), static_cast<int>(size));
    bool ok = false;
    const QList<QByteArray> labels = Dns::splitName(name, &ok);
    if (ok) {
        bool again = false;
        require(Dns::splitName(Dns::joinName(labels), &again) == labels);
        require(again);
    }
    checkEncode(name, ok);
    return 0;
}
