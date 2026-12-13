// SPDX-License-Identifier: LGPL-2.1-or-later
#include "secretsource.h"
#include "logging.h"
#include "secure.h"

#include <SignOn/AuthSession>
#include <SignOn/Error>
#include <SignOn/Identity>
#include <SignOn/SessionData>

#include <QtCore/QTimer>
#include <QtDBus/QDBusConnection>

namespace NetVfs {

namespace {
const char AuthMethod[] = "password";
const char SignonPeerPrefix[] = "libsignon-qt";

void closeDeadSignonPeers()
{
    static int next = 0;
    next = closeDeadPeerConnections(QLatin1String(SignonPeerPrefix), next);
}
}

int closeDeadPeerConnections(const QString &prefix, int from)
{
    int live = from;
    for (;; ++live) {
        const QDBusConnection connection(prefix + QString::number(live));
        if (connection.name().isEmpty())
            return from;
        if (connection.isConnected())
            break;
    }
    for (int i = from; i < live; ++i)
        QDBusConnection::disconnectFromPeer(prefix + QString::number(i));
    return live;
}

SecretSource::SecretSource(QObject *parent)
    : QObject(parent)
{
    qRegisterMetaType<NetVfs::Credentials>();
    qRegisterMetaType<NetVfs::Result>();
}

SecretSource::~SecretSource() = default;

SignonSecretSource::SignonSecretSource(QObject *parent)
    : SecretSource(parent)
    , m_stall(new QTimer(this))
{
    m_stall->setSingleShot(true);
    m_stall->setInterval(DefaultAttemptTimeoutMs);
    connect(m_stall, &QTimer::timeout, this, &SignonSecretSource::onStalled);
}

SignonSecretSource::~SignonSecretSource()
{
    finish();
}

void SignonSecretSource::setAttemptTimeout(int ms)
{
    m_stall->setInterval(ms);
}

void SignonSecretSource::fetch(quint32 credentialsId)
{
    finish();
    m_credentialsId = credentialsId;
    m_attempt = 0;
    if (credentialsId == 0) {
        noSecret(Result(Error::AuthFailed, QStringLiteral("The account has no stored credentials")));
        return;
    }
    attempt();
}

void SignonSecretSource::attempt()
{
    ++m_attempt;
    m_identity = SignOn::Identity::existingIdentity(m_credentialsId, this);
    if (!m_identity) {
        noSecret(Result(Error::AuthFailed, QStringLiteral("The stored credentials are missing")));
        return;
    }
    m_session = m_identity->createSession(QLatin1String(AuthMethod));
    if (!m_session) {
        finish();
        emit failed(Result(Error::Internal, QStringLiteral("Cannot open a credentials session")));
        return;
    }
    connect(m_session.data(), &SignOn::AuthSession::response, this, &SignonSecretSource::onResponse);
    connect(m_session.data(), &SignOn::AuthSession::error, this, &SignonSecretSource::onError);

    SignOn::SessionData data;
    data.setUiPolicy(SignOn::NoUserInteractionPolicy);
    m_stall->start();
    m_session->process(data, QLatin1String(AuthMethod));
}

void SignonSecretSource::onStalled()
{
    qCWarning(lcNetVfsCore) << "Credentials lookup got no answer, attempt" << m_attempt << "of" << Attempts;
    finish();
    if (m_attempt < Attempts)
        attempt();
    else
        emit failed(Result(Error::Timeout, QStringLiteral("The credentials service did not answer")));
}

void SignonSecretSource::onResponse(const SignOn::SessionData &data)
{
    QString secret = data.Secret();
    QByteArray bytes = secret.toUtf8();
    secureWipe(secret);
    const Credentials credentials(data.UserName(), bytes);
    secureWipe(bytes);
    lookupDone();
    if (credentials.secret.isEmpty())
        noSecret(Result(Error::AuthFailed, QStringLiteral("The stored secret is empty")), credentials.userName);
    else
        emit fetched(credentials);
}

bool acceptsMissingSecret(const Result &lookup, bool secretOptional)
{
    return secretOptional && lookup.error() == Error::AuthFailed;
}

void SignonSecretSource::noSecret(const Result &lookup, const QString &userName)
{
    if (acceptsMissingSecret(lookup, secretOptional()))
        emit fetched(Credentials(userName, QByteArray()));
    else
        emit failed(lookup);
}

Result secretErrorFromSignon(int signonErrorType)
{
    switch (signonErrorType) {
    case SignOn::Error::PermissionDenied:
    case SignOn::Error::IdentityNotFound:
    case SignOn::Error::CredentialsNotAvailable:
    case SignOn::Error::MissingData:
    case SignOn::Error::InvalidCredentials:
    case SignOn::Error::NotAuthorized:
    case SignOn::Error::UserInteraction:
        return Result(Error::AuthFailed, QStringLiteral("The stored credentials cannot be used"));
    default:
        return Result(Error::Internal, QStringLiteral("The credentials service is not available"));
    }
}

void SignonSecretSource::onError(const SignOn::Error &error)
{
    qCWarning(lcNetVfsCore) << "Credentials lookup failed with signond error" << error.type();
    qCDebug(lcNetVfsCore) << "signond:" << error.message();
    lookupDone();
    noSecret(secretErrorFromSignon(error.type()));
}

void SignonSecretSource::lookupDone()
{
    finish();
    closeDeadSignonPeers();
}

void SignonSecretSource::finish()
{
    m_stall->stop();
    if (m_identity) {
        if (m_session)
            m_identity->destroySession(m_session);
        m_identity->deleteLater();
    }
    m_identity = nullptr;
    m_session.clear();
}

}