// SPDX-License-Identifier: LGPL-2.1-or-later
#include "dnsmessage.h"

#include "netvfs_rs.h"
#include "rsloader.h"

#include <cstddef>

namespace NetVfs::Dns {

namespace {

static_assert(sizeof(void *) != 8
              || (sizeof(nvr_dns_record) == 104 && offsetof(nvr_dns_record, ttl) == 64
                  && offsetof(nvr_dns_record, section) == 68 && offsetof(nvr_dns_record, port) == 78
                  && offsetof(nvr_dns_record, address) == 80 && offsetof(nvr_dns_record, top_bit) == 96
                  && sizeof(nvr_dns_message) == 24 && offsetof(nvr_dns_message, id) == 16
                  && offsetof(nvr_table, dns_decode) == 320));

constexpr int Ipv4Size = 4;

QByteArray bytesOf(nvb_bytes bytes)
{
    return QByteArray(reinterpret_cast<const char *>(bytes.ptr), static_cast<int>(bytes.len));
}

QHostAddress addressOf(const nvr_dns_record &r)
{
    if (r.type == TypeA) {
        quint32 v4 = 0;
        for (int i = 0; i < Ipv4Size; ++i)
            v4 = (v4 << 8) | r.address[i];
        return QHostAddress(v4);
    }
    if (r.type == TypeAaaa)
        return QHostAddress(r.address);
    return QHostAddress();
}

Record recordOf(const nvr_dns_record &r)
{
    Record rec;
    rec.name = bytesOf(r.name);
    rec.type = r.type;
    rec.cls = r.cls;
    rec.cacheFlush = r.top_bit != 0;
    rec.ttl = r.ttl;
    rec.target = bytesOf(r.target);
    rec.priority = r.priority;
    rec.weight = r.weight;
    rec.port = r.port;
    for (size_t i = 0; i < r.n_txt; ++i)
        rec.txt.append(bytesOf(r.txt[i]));
    rec.address = addressOf(r);
    rec.rdata = bytesOf(r.data);
    return rec;
}

void collect(void *ctx, const nvr_dns_message *m) noexcept
{
    auto *out = static_cast<Message *>(ctx);
    out->id = m->id;
    out->flags = m->flags;
    for (size_t i = 0; i < m->n_records; ++i) {
        const nvr_dns_record &r = m->records[i];
        switch (r.section) {
        case NVR_DNS_QUESTION: {
            Question q;
            q.name = bytesOf(r.name);
            q.type = r.type;
            q.cls = r.cls;
            q.unicastResponse = r.top_bit != 0;
            out->questions.append(q);
            break;
        }
        case NVR_DNS_ANSWER:
            out->answers.append(recordOf(r));
            break;
        case NVR_DNS_AUTHORITY:
            out->authority.append(recordOf(r));
            break;
        default:
            out->additional.append(recordOf(r));
            break;
        }
    }
}

}
bool decode(const QByteArray &packet, Message *out, QString *error)
{
    *out = Message();
    Result loaded;
    const nvr_table *table = Rs::table(&loaded);
    if (!table) {
        if (error)
            *error = loaded.message();
        return false;
    }
    Message message;
    const nvb_bytes bytes { reinterpret_cast<const uint8_t *>(packet.constData()), static_cast<size_t>(packet.size()) };
    if (nvb_error *failed = table->dns_decode(bytes, collect, &message)) {
        if (error)
            *error = QString::fromUtf8(bytesOf(failed->message));
        table->free(failed);
        return false;
    }
    *out = message;
    return true;
}

}
