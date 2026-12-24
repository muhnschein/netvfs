// SPDX-License-Identifier: LGPL-2.1-or-later
#ifndef NETVFS_SSHKEYS_H
#define NETVFS_SSHKEYS_H

#include "backend.h"

#include <QtCore/QObject>

#include <functional>

namespace NetVfs {

// Private part wiped on destruction; copies are deep.
struct NETVFS_EXPORT SshKeyMaterial {
    SshKeyMaterial() = default;
    SshKeyMaterial(const SshKeyMaterial &other);
    SshKeyMaterial &operator=(const SshKeyMaterial &other);
    ~SshKeyMaterial();

    QByteArray privateKey;
    QString algorithm;
    QString publicLine;
    QString fingerprint;
    void wipe();
};

// SSH key operations (rust/netvfs-sftp), implemented by the SFTP plugin's root object so SSH code
// lives only in the SFTP package. Obtain with BackendLoader::sshKeyTools().
class NETVFS_EXPORT SshKeyTools
{
public:
    virtual ~SshKeyTools();

    virtual Result generate(SshKeyMaterial *out) = 0;
    // Accepts Ed25519 and ECDSA in OpenSSH, PKCS#8 or SEC1 format. AuthFailed when encrypted and
    // `passphrase` missing or wrong; Unsupported for other types and formats, with a Key*Detail
    // where the file needs its own explanation.
    virtual Result importKey(const QByteArray &fileContents, const QByteArray &passphrase,
                             SshKeyMaterial *out) = 0;
    virtual Result describe(const QByteArray &privateKey, SshKeyMaterial *out) = 0;
};

// Secret = "netvfs-key-v1:" + base64(private key, OpenSSH format).
NETVFS_EXPORT extern const char KeySecretPrefix[];
NETVFS_EXPORT QByteArray encodeKeySecret(const QByteArray &privateKey);
NETVFS_EXPORT bool isKeySecret(const QByteArray &secret);
NETVFS_EXPORT bool decodeKeySecret(const QByteArray &secret, QByteArray *privateKey);

// Result::detail() of importKey refusing a key that would take too long to open, a public key or
// certificate, a PuTTY key, a file that is no key.
NETVFS_EXPORT extern const char KeyTooCostlyDetail[];
NETVFS_EXPORT extern const char KeyPublicDetail[];
NETVFS_EXPORT extern const char KeyPuttyDetail[];
NETVFS_EXPORT extern const char KeyNoneDetail[];
// Result::detail() of installAuthorizedKey when the key is saved but `signIn` is refused.
NETVFS_EXPORT extern const char KeyNotAcceptedDetail[];

// On an authenticated backend: creates ".ssh" (0700), appends `publicLine` to
// ".ssh/authorized_keys" (0600) unless present. File replaced via .partial and rename. Where the
// start folder takes no ".ssh" but holds a folder "home" (Synology), "home/.ssh" is used.
// `signIn` signs in with the key: AuthFailed once more adds the key as an RFC 4716 block (ProFTPD,
// Hetzner), and takes it back when that does not help. Its other errors prove nothing: success.
NETVFS_EXPORT Result installAuthorizedKey(Backend *backend, const QString &publicLine,
                                          const std::function<Result()> &signIn = std::function<Result()>());

}
Q_DECLARE_INTERFACE(NetVfs::SshKeyTools, "org.netvfs.SshKeyTools")

#endif
