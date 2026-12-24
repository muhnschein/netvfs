// SPDX-License-Identifier: LGPL-2.1-or-later
#include "sshkeys.h"
#include "netvfs_rs.h"
#include "paths.h"
#include "rsloader.h"
#include "secure.h"
#include "transfer.h"

#include <QtCore/QBuffer>

#include <cstddef>

namespace NetVfs {

const char KeySecretPrefix[] = "netvfs-key-v1:";
const char KeyTooCostlyDetail[] = "too costly";
const char KeyPublicDetail[] = "public key";
const char KeyPuttyDetail[] = "putty key";
const char KeyNoneDetail[] = "not a key";
const char KeyNotAcceptedDetail[] = "key not accepted";

namespace {
const char SshDir[] = ".ssh";
const char HomeDir[] = "home";
const char AuthorizedKeys[] = "authorized_keys";
constexpr int Rfc4716LineLength = 70;
constexpr qint64 AuthorizedKeysCap = 1024 * 1024;

static_assert(sizeof(void *) != 8 || offsetof(nvr_table, authorized_keys_has) == 328);

nvb_bytes bytesOf(const QByteArray &b)
{
    return nvb_bytes { reinterpret_cast<const uint8_t *>(b.constData()), static_cast<size_t>(b.size()) };
}

Result makeKeyFolder(Backend *backend, QString *path)
{
    QString folder = QLatin1String(SshDir);
    Result r = backend->makePath(folder);
    if (Entry home; r.error() == Error::PermissionDenied
                    && backend->stat(QLatin1String(HomeDir), &home).ok() && home.isDir()) {
        folder = Paths::join(QLatin1String(HomeDir), folder);
        r = backend->makePath(folder);
    }
    *path = Paths::join(folder, QLatin1String(AuthorizedKeys));
    return r;
}

Result readKeys(Backend *backend, const QString &path, QByteArray *keys)
{
    Entry entry;
    Result r = backend->stat(path, &entry);
    if (r.error() == Error::NotFound)
        return Result::success();
    if (!r.ok())
        return r;
    QBuffer sink(keys);
    sink.open(QIODevice::WriteOnly);
    DownloadOptions options;
    options.length = AuthorizedKeysCap + 1;
    r = backend->download(path, &sink, options, nullptr);
    if (r.ok() && keys->size() > AuthorizedKeysCap)
        return Result(Error::Unsupported, QStringLiteral("authorized_keys on the server is larger than 1 MiB"));
    return r;
}

Result writeKeys(Backend *backend, const QString &path, QByteArray keys)
{
    QBuffer source(&keys);
    source.open(QIODevice::ReadOnly);
    return Transfer::upload(backend, &source, keys.size(), path);
}

QByteArray withLine(QByteArray keys, const QByteArray &line)
{
    if (!keys.isEmpty() && !keys.endsWith('\n'))
        keys.append('\n');
    return keys.append(line).append('\n');
}

QByteArray rfc4716(const QByteArray &line)
{
    const QList<QByteArray> fields = line.split(' ');
    QByteArray block("---- BEGIN SSH2 PUBLIC KEY ----\n");
    block.append("Comment: \"").append(fields.value(2)).append("\"\n");
    const QByteArray key = fields.value(1);
    for (int at = 0; at < key.size(); at += Rfc4716LineLength)
        block.append(key.mid(at, Rfc4716LineLength)).append('\n');
    return block.append("---- END SSH2 PUBLIC KEY ----");
}

Result addBlock(Backend *backend, const QString &path, const QByteArray &block, bool *added)
{
    QByteArray keys;
    Result r = readKeys(backend, path, &keys);
    if (r.ok() && !keys.contains(block)) {
        r = writeKeys(backend, path, withLine(keys, block));
        *added = r.ok();
    }
    return r;
}

Result removeBlock(Backend *backend, const QString &path, const QByteArray &block)
{
    QByteArray keys;
    const Result r = readKeys(backend, path, &keys);
    const int at = keys.indexOf(block + '\n');
    if (!r.ok() || at < 0)
        return r;
    return writeKeys(backend, path, keys.remove(at, block.size() + 1));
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

Result installAuthorizedKey(Backend *backend, const QString &publicLine, const std::function<Result()> &signIn)
{
    Result loaded;
    const nvr_table *table = Rs::table(&loaded);
    if (!table)
        return loaded;
    const QByteArray line = publicLine.trimmed().toUtf8();
    if (table->authorized_keys_has(bytesOf(QByteArray()), bytesOf(line)) < 0)
        return Result(Error::Internal, QStringLiteral("Not an authorized_keys line"));

    QString path;
    Result r = makeKeyFolder(backend, &path);
    if (!r.ok())
        return r;
    QByteArray keys;
    r = readKeys(backend, path, &keys);
    if (!r.ok())
        return r;
    if (table->authorized_keys_has(bytesOf(keys), bytesOf(line)) <= 0) {
        keys = withLine(keys, line);
        r = writeKeys(backend, path, keys);
        if (!r.ok())
            return r;
    }
    if (!signIn || signIn().error() != Error::AuthFailed)
        return Result::success();

    const QByteArray block = rfc4716(line);
    bool added = false;
    r = addBlock(backend, path, block, &added);
    if (added) {
        if (signIn().error() != Error::AuthFailed)
            return Result::success();
        r = removeBlock(backend, path, block);
    }
    return Result(Error::AuthFailed, r.message(), QString::fromLatin1(KeyNotAcceptedDetail));
}

}
