// SPDX-License-Identifier: LGPL-2.1-or-later
#include "dnsmessage.h"

#include <QtCore/QHash>

namespace NetVfs::Dns {

namespace {

constexpr int PointerFlag = 0xC0;
constexpr int MaxPointerTarget = 0x3FFF;
constexpr quint16 CacheFlushBit = 0x8000;
constexpr int Ipv6Size = 16;
constexpr int MaxTxtStringSize = 255;
constexpr int MaxRdataSize = 0xFFFF;
constexpr int EscapeDigits = 3;
constexpr int DecimalBase = 10;
constexpr int MaxEscapeValue = 255;
constexpr uchar FirstPrintable = 0x20;
constexpr uchar Delete = 0x7F;

void appendEscaped(QByteArray *out, char c)
{
    const auto u = static_cast<uchar>(c);
    if (c == '.' || c == '\\') {
        out->append('\\');
        out->append(c);
    } else if (u < FirstPrintable || u == Delete) {
        out->append('\\');
        out->append(static_cast<char>('0' + u / 100));
        out->append(static_cast<char>('0' + (u / DecimalBase) % DecimalBase));
        out->append(static_cast<char>('0' + u % DecimalBase));
    } else {
        out->append(c);
    }
}

class Writer
{
public:
    explicit Writer(bool compress) : m_compress(compress) {}

    bool ok() const { return m_ok; }
    int size() const { return m_buf.size(); }
    const QByteArray &data() const { return m_buf; }

    void u8(int v) { m_buf.append(static_cast<char>(v)); }
    void u16(quint16 v)
    {
        u8(v >> 8);
        u8(v & 0xFF);
    }
    void u32(quint32 v)
    {
        u16(static_cast<quint16>(v >> 16));
        u16(static_cast<quint16>(v & 0xFFFF));
    }
    void patch16(int at, quint16 v)
    {
        m_buf[at] = static_cast<char>(v >> 8);
        m_buf[at + 1] = static_cast<char>(v & 0xFF);
    }
    void raw(const QByteArray &b) { m_buf.append(b); }
    void invalidate() { m_ok = false; }

    void name(const QByteArray &presentation, bool allowPointer)
    {
        bool good = false;
        const QList<QByteArray> labels = splitName(presentation, &good);
        if (!good || !wireLengthFits(labels)) {
            m_ok = false;
            return;
        }
        for (int i = 0; i < labels.size(); ++i) {
            const QByteArray suffix = canonicalName(joinName(labels.mid(i)));
            if (const auto known = m_offsets.constFind(suffix);
                allowPointer && m_compress && known != m_offsets.constEnd()) {
                u16(static_cast<quint16>((PointerFlag << 8) | known.value()));
                return;
            }
            if (m_buf.size() <= MaxPointerTarget)
                m_offsets.insert(suffix, m_buf.size());
            u8(labels.at(i).size());
            raw(labels.at(i));
        }
        u8(0);
    }

private:
    static bool wireLengthFits(const QList<QByteArray> &labels)
    {
        int wire = 1;
        for (const QByteArray &label : labels) {
            if (label.isEmpty() || label.size() > MaxLabelLength)
                return false;
            wire += label.size() + 1;
        }
        return wire <= MaxNameLength;
    }

    QByteArray m_buf;
    QHash<QByteArray, int> m_offsets;
    bool m_compress;
    bool m_ok = true;
};

void writeAddress(Writer *w, const Record &rec)
{
    if (rec.type == TypeA) {
        if (rec.address.protocol() != QAbstractSocket::IPv4Protocol) {
            w->invalidate();
            return;
        }
        w->u32(rec.address.toIPv4Address());
        return;
    }
    if (rec.address.protocol() != QAbstractSocket::IPv6Protocol) {
        w->invalidate();
        return;
    }
    const Q_IPV6ADDR v6 = rec.address.toIPv6Address();
    for (int i = 0; i < Ipv6Size; ++i)
        w->u8(v6[i]);
}

void writeTxt(Writer *w, const QList<QByteArray> &txt)
{
    if (txt.isEmpty()) {
        w->u8(0);
        return;
    }
    for (const QByteArray &s : txt) {
        if (s.size() > MaxTxtStringSize) {
            w->invalidate();
            return;
        }
        w->u8(s.size());
        w->raw(s);
    }
}

void writeRdata(Writer *w, const Record &rec)
{
    switch (rec.type) {
    case TypePtr:
        w->name(rec.target, true);
        break;
    case TypeSrv:
        w->u16(rec.priority);
        w->u16(rec.weight);
        w->u16(rec.port);
        w->name(rec.target, false);
        break;
    case TypeTxt:
        writeTxt(w, rec.txt);
        break;
    case TypeA:
    case TypeAaaa:
        writeAddress(w, rec);
        break;
    default:
        w->raw(rec.rdata);
        break;
    }
}

void writeRecord(Writer *w, const Record &rec)
{
    w->name(rec.name, true);
    w->u16(rec.type);
    w->u16(static_cast<quint16>(rec.cls | (rec.cacheFlush ? CacheFlushBit : 0)));
    w->u32(rec.ttl);
    const int lengthAt = w->size();
    w->u16(0);
    writeRdata(w, rec);
    const int rdlength = w->size() - lengthAt - 2;
    if (rdlength > MaxRdataSize) {
        w->invalidate();
        return;
    }
    w->patch16(lengthAt, static_cast<quint16>(rdlength));
}

bool countFits(const Message &m)
{
    constexpr int Max = 0xFFFF;
    return m.questions.size() <= Max && m.answers.size() <= Max && m.authority.size() <= Max
        && m.additional.size() <= Max;
}

void writeSection(Writer *w, const QVector<Record> &records)
{
    for (const Record &r : records)
        writeRecord(w, r);
}

}
QByteArray encode(const Message &message, bool compress)
{
    if (!countFits(message))
        return QByteArray();
    Writer w(compress);
    w.u16(message.id);
    w.u16(message.flags);
    w.u16(static_cast<quint16>(message.questions.size()));
    w.u16(static_cast<quint16>(message.answers.size()));
    w.u16(static_cast<quint16>(message.authority.size()));
    w.u16(static_cast<quint16>(message.additional.size()));
    for (const Question &q : message.questions) {
        w.name(q.name, true);
        w.u16(q.type);
        w.u16(static_cast<quint16>(q.cls | (q.unicastResponse ? CacheFlushBit : 0)));
    }
    writeSection(&w, message.answers);
    writeSection(&w, message.authority);
    writeSection(&w, message.additional);
    if (!w.ok() || w.size() > MaxPacketSize)
        return QByteArray();
    return w.data();
}

namespace {

bool parseEscape(const QByteArray &name, int *i, QByteArray *label)
{
    const int n = name.size();
    if (*i + 1 >= n)
        return false;
    if (const char next = name.at(*i + 1); next < '0' || next > '9') {
        label->append(next);
        *i += 2;
        return true;
    }
    if (*i + EscapeDigits >= n)
        return false;
    int value = 0;
    for (int k = 1; k <= EscapeDigits; ++k) {
        const char d = name.at(*i + k);
        if (d < '0' || d > '9')
            return false;
        value = value * DecimalBase + (d - '0');
    }
    if (value > MaxEscapeValue)
        return false;
    label->append(static_cast<char>(value));
    *i += 1 + EscapeDigits;
    return true;
}

}
QList<QByteArray> splitName(const QByteArray &name, bool *ok)
{
    QList<QByteArray> labels;
    QByteArray current;
    bool good = true;
    int i = 0;
    while (good && i < name.size()) {
        const char c = name.at(i);
        if (c == '.') {
            good = !current.isEmpty();
            labels.append(current);
            current.clear();
            ++i;
        } else if (c == '\\') {
            good = parseEscape(name, &i, &current);
        } else {
            current.append(c);
            ++i;
        }
    }
    if (!current.isEmpty())
        labels.append(current);
    if (ok)
        *ok = good;
    return labels;
}

QByteArray joinName(const QList<QByteArray> &labels)
{
    QByteArray out;
    for (const QByteArray &label : labels) {
        if (!out.isEmpty())
            out.append('.');
        for (const char c : label)
            appendEscaped(&out, c);
    }
    return out;
}

QByteArray canonicalName(const QByteArray &name)
{
    return name.toLower();
}

}