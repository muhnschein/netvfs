// SPDX-License-Identifier: LGPL-2.1-or-later
#include "sshkeys.h"
#include "secure.h"
#include "transfer.h"

#include <QtCore/QBuffer>

namespace NetVfs {

const char KeySecretPrefix[] = "netvfs-key-v1:";
const char KeyTooCostlyDetail[] = "too costly";

namespace {
const char SshDir[] = ".ssh";
const char AuthorizedKeys[] = ".ssh/authorized_keys";
constexpr qint64 AuthorizedKeysCap = 1024 * 1024;

QByteArray keyPart(const QByteArray &line)
{
    const QList<QByteArray> fields = line.simplified().split(' ');
    for (int i = 0; i + 1 < fields.size(); ++i) {
        if (fields.at(i).startsWith("ssh-") || fields.at(i).startsWith("ecdsa-")
                || fields.at(i).startsWith("sk-"))
            return fields.at(i) + ' ' + fields.at(i + 1);
    }
    return QByteArray();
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
    const QByteArray line = publicLine.trimmed().toUtf8();
    const QByteArray key = keyPart(line);
    if (key.isEmpty() || line.contains('\n'))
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

    for (const QByteArray &present : existing.split('\n')) {
        if (keyPart(present) == key)
            return Result::success();
    }

    QByteArray updated = existing;
    if (!updated.isEmpty() && !updated.endsWith('\n'))
        updated.append('\n');
    updated.append(line).append('\n');
    QBuffer source(&updated);
    source.open(QIODevice::ReadOnly);
    return Transfer::upload(backend, &source, updated.size(), QLatin1String(AuthorizedKeys));
}

}