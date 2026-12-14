// SPDX-License-Identifier: LGPL-2.1-or-later
#include "sshkeys.h"
#include "netvfs_rs.h"
#include "rsloader.h"
#include "secure.h"
#include "transfer.h"

#include <QtCore/QBuffer>

#include <cstddef>

namespace NetVfs {

const char KeySecretPrefix[] = "netvfs-key-v1:";
const char KeyTooCostlyDetail[] = "too costly";

namespace {
const char SshDir[] = ".ssh";
const char AuthorizedKeys[] = ".ssh/authorized_keys";
constexpr qint64 AuthorizedKeysCap = 1024 * 1024;

static_assert(sizeof(void *) != 8 || offsetof(nvr_table, authorized_keys_has) == 328);

nvb_bytes bytesOf(const QByteArray &b)
{
    return nvb_bytes { reinterpret_cast<const uint8_t *>(b.constData()), static_cast<size_t>(b.size()) };
}
}

SshKeyMaterial::SshKeyMaterial(const SshKeyMaterial &other)
    : privateKey(other.privateKey.constData(), other.privateKey.size())
    , algorithm(other.algorithm)
    , publicLine(other.publicLine)
    , fingerprint(other.fingerprint)
{
}

SshKeyMaterial &SshKeyMaterial::operator=(const SshKeyMaterial &other)
{
    if (this != &other) {
        wipe();
        privateKey = QByteArray(other.privateKey.constData(), other.privateKey.size());
        algorithm = other.algorithm;
        publicLine = other.publicLine;
        fingerprint = other.fingerprint;
    }
    return *this;
}

SshKeyMaterial::~SshKeyMaterial()
{
    wipe();
}

void SshKeyMaterial::wipe()
{
    secureWipe(privateKey);
}

SshKeyTools::~SshKeyTools() = default;

QByteArray encodeKeySecret(const QByteArray &privateKey)
{
    return QByteArray(KeySecretPrefix) + privateKey.toBase64();
}

bool isKeySecret(const QByteArray &secret)
{
    return secret.startsWith(KeySecretPrefix);
}

bool decodeKeySecret(const QByteArray &secret, QByteArray *privateKey)
{
    if (!isKeySecret(secret))
        return false;
    const QByteArray encoded = secret.mid(static_cast<int>(sizeof(KeySecretPrefix)) - 1);
    QByteArray decoded = QByteArray::fromBase64(encoded);
    if (decoded.isEmpty() || decoded.toBase64() != encoded) {
        secureWipe(decoded);
        return false;
    }
    if (privateKey)
        *privateKey = QByteArray(decoded.constData(), decoded.size());
    secureWipe(decoded);
    return true;
}

Result installAuthorizedKey(Backend *backend, const QString &publicLine)
{
    Result loaded;
    const nvr_table *table = Rs::table(&loaded);
    if (!table)
        return loaded;
    const QByteArray line = publicLine.trimmed().toUtf8();
    if (table->authorized_keys_has(bytesOf(QByteArray()), bytesOf(line)) < 0)
        return Result(Error::Internal, QStringLiteral("Not an authorized_keys line"));

    Result r = backend->makePath(QLatin1String(SshDir));
    if (!r.ok())
        return r;

    QByteArray existing;
    Entry entry;
    r = backend->stat(QLatin1String(AuthorizedKeys), &entry);
    if (r.ok()) {
        QBuffer sink(&existing);
        sink.open(QIODevice::WriteOnly);
        DownloadOptions options;
        options.length = AuthorizedKeysCap + 1;
        r = backend->download(QLatin1String(AuthorizedKeys), &sink, options, nullptr);
        if (!r.ok())
            return r;
        if (existing.size() > AuthorizedKeysCap)
            return Result(Error::Unsupported, QStringLiteral("authorized_keys on the server is larger than 1 MiB"));
    } else if (r.error() != Error::NotFound) {
        return r;
    }

    if (table->authorized_keys_has(bytesOf(existing), bytesOf(line)) > 0)
        return Result::success();

    QByteArray updated = existing;
    if (!updated.isEmpty() && !updated.endsWith('\n'))
        updated.append('\n');
    updated.append(line).append('\n');
    QBuffer source(&updated);
    source.open(QIODevice::ReadOnly);
    return Transfer::upload(backend, &source, updated.size(), QLatin1String(AuthorizedKeys));
}

}