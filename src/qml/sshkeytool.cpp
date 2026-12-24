// SPDX-License-Identifier: LGPL-2.1-or-later
#include "sshkeytool.h"
#include "backendloader.h"
#include "errortexts.h"
#include "identity.h"
#include "logging.h"
#include "netvfshelpers.h"
#include "probe.h"
#include "secure.h"

#include <QtCore/QFile>
#include <QtCore/QUrl>

#include <memory>

using namespace NetVfs;

namespace NetVfsUi {

namespace {
constexpr qint64 MaxKeyFileSize = 64 * 1024;

struct InstallOutcome {
    Result result;
    bool signedIn = false;
};

struct KeyOutcome {
    Result result;
    SshKeyMaterial material;
};

QString localPath(const QString &path)
{
    if (path.startsWith(QLatin1String("file:")))
        return QUrl(path).toLocalFile();
    return path;
}

QString keyFileText(const QString &detail)
{
    if (detail == QLatin1String(KeyTooCostlyDetail))
        return keyTooCostlyText();
    if (detail == QLatin1String(KeyPublicDetail)) {
        //% "This is a public key. Choose the private key file."
        return qtTrId("settings-accounts-netvfs-la-error_key_public");
    }
    if (detail == QLatin1String(KeyPuttyDetail)) {
        //% "PuTTY keys are not supported. Export the key in OpenSSH format."
        return qtTrId("settings-accounts-netvfs-la-error_key_putty");
    }
    if (detail == QLatin1String(KeyNoneDetail))
        return userErrorText(Error::Internal, Activity::KeyFile);
    return QString();
}

Result signInWithKey(ConnectionParams params, const Credentials &key, CancelToken *token)
{
    params.options.insert(QStringLiteral("auth_mode"), QStringLiteral("publickey"));
    Result r;
    const std::unique_ptr<Backend> backend(BackendLoader::create(params.provider, &r));
    if (!backend)
        return r;
    token->attach(backend.get());
    r = establish(backend.get(), params, key);
    if (r.ok())
        backend->disconnect();
    token->detach();
    return r;
}

bool isTransient(Error error)
{
    switch (error) {
    case Error::Canceled:
    case Error::NetworkUnreachable:
    case Error::Timeout:
    case Error::ConnectionLost:
    case Error::NoSpace:
    case Error::ReadOnlyFilesystem:
        return true;
    default:
        return false;
    }
}

QString installText(const Result &result, bool signedIn)
{
    if (result.detail() == QLatin1String(KeyNotAcceptedDetail)) {
        //% "The key was saved, but the server does not accept it. Check the SSH settings on the server."
        return qtTrId("settings-accounts-netvfs-la-error_install_not_accepted");
    }
    if (signedIn && !isTransient(result.error())) {
        //% "Could not save the key on the server. Add it there yourself."
        return qtTrId("settings-accounts-netvfs-la-error_install_save");
    }
    return userErrorText(result.error(), Activity::InstallKey);
}
}

Result readKeyFile(const QString &path, QByteArray *contents)
{
    QFile file(localPath(path));
    if (!file.open(QIODevice::ReadOnly))
        return Result(Error::NotFound, file.errorString());
    if (file.size() > MaxKeyFileSize)
        return Result(Error::Internal, QStringLiteral("The file is too large to be a private key"));
    *contents = file.readAll();
    return Result::success();
}

SshKeyTool::SshKeyTool(QObject *parent)
    : SshKeyTool(BackendLoader::sshKeyTools(), parent)
{
    if (!m_tools)
        qCWarning(lcNetVfsUi) << "SSH key support is not available: the SFTP backend is not installed";
}

SshKeyTool::SshKeyTool(SshKeyTools *tools, QObject *parent)
    : QObject(parent)
    , m_tools(tools)
{
}

SshKeyTool::~SshKeyTool()
{
    m_keyJobs.cancel();
    m_installJobs.cancel();
    m_key.wipe();
}

void SshKeyTool::generate()
{
    SshKeyTools *tools = m_tools;
    runKeyJob([tools](SshKeyMaterial *out) { return tools->generate(out); }, KeyJob::Generate);
}

void SshKeyTool::importFile(const QString &path, const QString &passphrase)
{
    SshKeyTools *tools = m_tools;
    const auto secret = std::make_shared<Credentials>(QString(), passphrase.toUtf8());
    runKeyJob([tools, path, secret](SshKeyMaterial *out) {
        QByteArray contents;
        Result r = readKeyFile(path, &contents);
        if (r.ok())
            r = tools->importKey(contents, secret->secret, out);
        secureWipe(contents);
        secret->wipe();
        return r;
    }, passphrase.isEmpty() ? KeyJob::Import : KeyJob::ImportWithPassphrase);
}

void SshKeyTool::runKeyJob(const std::function<Result(SshKeyMaterial *)> &operation, KeyJob job)
{
    m_keyJobs.cancel();
    if (!m_tools) {
        setFailed(backendMissingText(), QString());
        return;
    }
    m_state = State::Working;
    emit stateChanged();
    auto outcome = std::make_shared<KeyOutcome>();
    m_keyJobs.start([operation, outcome](CancelToken *) {
        outcome->result = operation(&outcome->material);
    }, [this, outcome, job]() {
        finishKeyJob(outcome->result, outcome->material, job);
        outcome->material.wipe();
    });
}

void SshKeyTool::finishKeyJob(const Result &result, const SshKeyMaterial &material, KeyJob job)
{
    m_key.wipe();
    m_key = SshKeyMaterial();
    if (result.ok()) {
        m_key = material;
        m_state = State::Ready;
        m_errorText.clear();
        m_errorDetail.clear();
        emit stateChanged();
        return;
    }
    if (job != KeyJob::Generate && result.error() == Error::AuthFailed) {
        m_state = State::NeedsPassphrase;
        m_errorText = job == KeyJob::ImportWithPassphrase ? userErrorText(Error::AuthFailed, Activity::KeyFile)
                                                          : QString();
        m_errorDetail.clear();
        emit stateChanged();
        return;
    }
    const QString text = keyFileText(result.detail());
    if (!text.isEmpty()) {
        setFailed(text, QString());
        return;
    }
    setFailed(userErrorText(result.error(), job == KeyJob::Generate ? Activity::Connect : Activity::KeyFile),
              result.message());
}

void SshKeyTool::setFailed(const QString &text, const QString &detail)
{
    qCWarning(lcNetVfsUi) << "SSH key action failed:" << detail;
    m_state = State::Failed;
    m_errorText = text;
    m_errorDetail = detail;
    emit stateChanged();
}

QString SshKeyTool::secret() const
{
    if (m_state != State::Ready || m_key.privateKey.isEmpty())
        return QString();
    QByteArray encoded = encodeKeySecret(m_key.privateKey);
    const QString value = QString::fromLatin1(encoded);
    secureWipe(encoded);
    return value;
}

void SshKeyTool::installWithPassword(const QVariantMap &paramsMap, const QString &password)
{
    m_installJobs.cancel();
    if (m_state != State::Ready) {
        finishInstall(Result(Error::Internal, QStringLiteral("No key to install")), false);
        return;
    }
    ConnectionParams params = paramsFromVariant(paramsMap);
    params.options.insert(QStringLiteral("auth_mode"), QStringLiteral("password"));
    params = withBackupDirMode(params);
    Result result;
    Backend *backend = BackendLoader::create(params.provider, &result);
    if (!backend) {
        m_installState = InstallState::InstallFailed;
        m_installErrorText = backendMissingText();
        m_installErrorDetail = result.message();
        emit installStateChanged();
        return;
    }
    QByteArray bytes = password.toUtf8();
    const auto credentials = std::make_shared<Credentials>(params.username, bytes);
    secureWipe(bytes);
    const QString publicLine = m_key.publicLine;
    const auto key = std::make_shared<Credentials>(params.username, encodeKeySecret(m_key.privateKey));
    auto outcome = std::make_shared<InstallOutcome>();
    setInstallState(InstallState::Installing);
    m_installJobs.start([backend, params, credentials, key, publicLine, outcome](CancelToken *token) {
        std::unique_ptr<Backend> owned(backend);
        token->attach(backend);
        outcome->result = establish(backend, params, *credentials);
        credentials->wipe();
        outcome->signedIn = outcome->result.ok();
        if (outcome->signedIn) {
            outcome->result = installAuthorizedKey(backend, publicLine, [backend, params, key, token]() {
                const Result r = signInWithKey(params, *key, token);
                token->attach(backend);
                return r;
            });
            backend->disconnect();
        }
        key->wipe();
        token->detach();
    }, [this, outcome]() { finishInstall(outcome->result, outcome->signedIn); });
}

void SshKeyTool::finishInstall(const Result &result, bool signedIn)
{
    if (result.ok()) {
        m_installErrorText.clear();
        m_installErrorDetail.clear();
        setInstallState(InstallState::Installed);
        return;
    }
    m_installErrorText = installText(result, signedIn);
    m_installErrorDetail = result.message();
    setInstallState(InstallState::InstallFailed);
}

void SshKeyTool::setInstallState(InstallState state)
{
    m_installState = state;
    emit installStateChanged();
}

void SshKeyTool::cancel()
{
    if (m_keyJobs.isRunning()) {
        m_keyJobs.cancel();
        m_state = m_key.privateKey.isEmpty() ? State::Empty : State::Ready;
        emit stateChanged();
    }
    if (m_installJobs.isRunning()) {
        m_installJobs.cancel();
        setInstallState(InstallState::InstallIdle);
    }
}

void SshKeyTool::clear()
{
    m_keyJobs.cancel();
    m_installJobs.cancel();
    m_key.wipe();
    m_key = SshKeyMaterial();
    m_state = State::Empty;
    m_errorText.clear();
    m_errorDetail.clear();
    m_installState = InstallState::InstallIdle;
    m_installErrorText.clear();
    m_installErrorDetail.clear();
    emit stateChanged();
    emit installStateChanged();
}

}