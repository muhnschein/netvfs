// SPDX-License-Identifier: LGPL-2.1-or-later
#ifndef NETVFS_SECRETSOURCE_H
#define NETVFS_SECRETSOURCE_H

#include "error.h"
#include "types.h"

#include <QtCore/QObject>
#include <QtCore/QPointer>

QT_BEGIN_NAMESPACE
class QTimer;
QT_END_NAMESPACE

namespace SignOn {
class Identity;
class AuthSession;
class Error;
class SessionData;
}

namespace NetVfs {

class NETVFS_EXPORT SecretSource : public QObject
{
    Q_OBJECT
public:
    explicit SecretSource(QObject *parent = nullptr);
    ~SecretSource() override;

    virtual void fetch(quint32 credentialsId) = 0;

    // Account legitimately has no stored secret (secretOptional()): missing identity or empty
    // secret is then fetched() with empty secret, not AuthFailed. Set before fetch().
    void setSecretOptional(bool optional) { m_secretOptional = optional; }
    bool secretOptional() const { return m_secretOptional; }

Q_SIGNALS:
    void fetched(const NetVfs::Credentials &credentials);
    void failed(const NetVfs::Result &result);

private:
    bool m_secretOptional = false;
};

// signond implementation: password method, NoUserInteractionPolicy. Missing identity or empty
// secret is AuthFailed unless optional. A signond outage fails in both cases. An attempt without
// answer within the attempt timeout starts over; after Attempts of them the lookup fails with Timeout.
class NETVFS_EXPORT SignonSecretSource : public SecretSource
{
    Q_OBJECT
public:
    static constexpr int Attempts = 3;
    static constexpr int DefaultAttemptTimeoutMs = 10000;

    explicit SignonSecretSource(QObject *parent = nullptr);
    ~SignonSecretSource() override;

    void fetch(quint32 credentialsId) override;
    void setAttemptTimeout(int ms);

private:
    void attempt();
    void onStalled();
    void onResponse(const SignOn::SessionData &data);
    void onError(const SignOn::Error &error);
    void lookupDone();
    void finish();
    void noSecret(const NetVfs::Result &lookup, const QString &userName = QString());

    SignOn::Identity *m_identity = nullptr;
    QPointer<SignOn::AuthSession> m_session;
    QTimer *m_stall = nullptr;
    quint32 m_credentialsId = 0;
    int m_attempt = 0;
};

NETVFS_EXPORT Result secretErrorFromSignon(int signonErrorType);
// Drops the dead peer connections named prefix<from>, prefix<from+1>, ... below the first live one and returns
// its index; without a live one drops nothing and returns from.
NETVFS_EXPORT int closeDeadPeerConnections(const QString &prefix, int from);

// Whether a lookup without usable secret still yields credentials: only for an optional secret,
// only when there is no secret (AuthFailed), never on an outage.
NETVFS_EXPORT bool acceptsMissingSecret(const Result &lookup, bool secretOptional);

}
Q_DECLARE_METATYPE(NetVfs::Credentials)
Q_DECLARE_METATYPE(NetVfs::Result)

#endif
