// SPDX-License-Identifier: LGPL-2.1-or-later
#include "cli.h"

#include "backendloader.h"
#include "cliformat.h"
#include "cliprompt.h"
#include "clicontext.h"
#include "clisignals.h"
#include "identity.h"
#include "secure.h"
#include "sshkeys.h"
#include "url.h"

#include <QtCore/QFileDevice>
#include <QtCore/QIODevice>

namespace NetVfs::Cli {

namespace {

const int ExitUsage = 2;
const int ExitErrorBase = 10;
const int MaxPort = 65535;

const char Usage[] =
    "usage: netvfs-cli (--url URL | --provider P --host H [--port N] [--user U])\n"
    "                  [--option KEY=VALUE]... [--host-key PIN] [--profile PROFILE]\n"
    "                  [--secret-env VAR] [--prompt] COMMAND [FLAGS] [ARGS]\n"
    "       netvfs-cli discover [--seconds N]\n"
    "\n"
    "A location is a URL (sftp://, smb://host[/share[/path]], davs:// or https://,\n"
    "ftps://, file://; a user name is fine, a password is refused) or\n"
    "--provider/--host/--port/--user. Relative paths resolve against the URL's path.\n"
    "The secret is read from the environment variable named by --secret-env (default\n"
    "NETVFS_SECRET), never from the command line; --prompt answers server questions\n"
    "(keyboard-interactive) on the terminal. For SFTP the secret can be the content of\n"
    "an SSH private key file without a passphrase. --option sets provider keys such as\n"
    "auth_mode (SFTP: password, publickey, interactive), share, domain, base_path;\n"
    "--host-key PIN pins the server's SSH key or TLS public key (not needed for a\n"
    "certificate the system trusts); --profile is the SMB security profile (strict,\n"
    "signed, guest).\n"
    "\n"
    "commands:\n"
    "  identify                     connect without credentials, print the server identity\n"
    "                               (fingerprint, pin)\n"
    "  verify DIR                   sign in, create DIR, write and delete a probe file\n"
    "  ls [-l] [--json] DIR         list; -l: mode owner group size mtime(UTC) flags name\n"
    "  stat [--json] PATH           the same full entry, following symlinks\n"
    "  lstat [--json] PATH          the entry itself\n"
    "  cat [--offset N] [--length N] PATH   write the file (or a range) to stdout\n"
    "  put LOCAL REMOTE             upload via REMOTE.partial, then rename (Nextcloud: straight to\n"
    "                               REMOTE, which is replaced in one step and keeps its share\n"
    "                               links); a REMOTE that is a folder gets the file under its\n"
    "                               own name\n"
    "  get REMOTE LOCAL             download via LOCAL.partial, then rename; the same for a\n"
    "                               LOCAL that is a folder\n"
    "  mkdir [-p] [--exclusive] DIR create a folder (-p: with parents)\n"
    "  rm [-r] PATH                 remove a file or link (-r: a tree, links are not followed)\n"
    "  rmdir DIR                    remove an empty folder\n"
    "  mv [--replace] FROM TO       rename; an existing TO is an error unless --replace\n"
    "  cp [-r] [--replace] [--to-url URL [--to-secret-env VAR] [--to-host-key PIN]\n"
    "     [--to-option K=V]] FROM TO\n"
    "                               copy on the server if it can, else across two connections;\n"
    "                               --to-url needs --to-secret-env, unless FROM is on this\n"
    "                               phone or both are the same server and user; across\n"
    "                               connections -r names what it cannot copy and goes on\n"
    "  chmod MODE PATH              set permission bits (octal)\n"
    "  touch [--mtime ISO8601] PATH set the modification time; creates an empty file\n"
    "  ln [-s] TARGET LINK          symbolic (-s) or hard link\n"
    "  readlink PATH                print a link's target\n"
    "  df [--all] DIR               free bytes (--all: free, total, used)\n"
    "  sum [--algo ALGO] PATH       checksum by the server (default sha256)\n"
    "  caps [--json]                capabilities, checksum algorithms, name length limit\n"
    "  shares [--json]              SMB: list the shares of the server\n"
    "  discover [--seconds N]       find servers with mDNS (default 3 seconds)\n"
    "\n"
    "exit codes: 0 success, 2 usage error, 10 + error number for failures\n"
    "(14 identity unknown, 15 identity changed, 16 authentication failed, ...).\n";

bool takesNoValue(const QString &arg)
{
    return arg == QLatin1String("--prompt") || arg == QLatin1String("--help") || arg == QLatin1String("-h");
}

bool validProfile(const QString &profile)
{
    return profile == QLatin1String("strict") || profile == QLatin1String("signed")
        || profile == QLatin1String("guest");
}

bool applyLocationOption(const QString &arg, const QString &value, Options *options, QString *error)
{
    ConnectionParams &params = options->main.params;
    options->explicitLocation = true;
    if (arg == QLatin1String("--provider")) {
        params.provider = value;
    } else if (arg == QLatin1String("--host")) {
        params.host = value;
    } else if (arg == QLatin1String("--user")) {
        params.username = value;
    } else {
        bool ok = false;
        params.port = value.toInt(&ok);
        if (!ok || params.port < 1 || params.port > MaxPort) {
            *error = QStringLiteral("invalid port");
            return false;
        }
    }
    return true;
}

bool applyValueOption(const QString &arg, const QString &value, Options *options, QString *error)
{
    if (arg == QLatin1String("--option")) {
        const int eq = value.indexOf(QLatin1Char('='));
        if (eq <= 0) {
            *error = QStringLiteral("--option needs KEY=VALUE");
            return false;
        }
        options->overrides.insert(value.left(eq), value.mid(eq + 1));
    } else if (arg == QLatin1String("--host-key")) {
        if (ServerIdentity::fromPin(value).isEmpty()) {
            *error = QStringLiteral("--host-key needs a pin as printed by identify");
            return false;
        }
        options->overrides.insert(QStringLiteral("host_key"), value);
    } else if (arg == QLatin1String("--profile")) {
        if (!validProfile(value)) {
            *error = QStringLiteral("--profile must be strict, signed or guest");
            return false;
        }
        options->overrides.insert(QStringLiteral("security_profile"), value);
    } else if (arg == QLatin1String("--secret-env")) {
        options->main.secretEnv = value;
    } else if (arg == QLatin1String("--url")) {
        options->url = value;
    } else if (arg == QLatin1String("--provider") || arg == QLatin1String("--host")
               || arg == QLatin1String("--port") || arg == QLatin1String("--user")) {
        return applyLocationOption(arg, value, options, error);
    } else {
        *error = QStringLiteral("unknown option ") + arg;
        return false;
    }
    return true;
}

bool parse(const QStringList &arguments, Options *options, QString *error)
{
    int next = 0;
    while (next < arguments.size()) {
        const QString arg = arguments.at(next++);
        if (!arg.startsWith(QLatin1Char('-'))) {
            options->command = arg;
            options->args = arguments.mid(next);
            break;
        }
        if (takesNoValue(arg)) {
            options->prompt = options->prompt || arg == QLatin1String("--prompt");
            options->help = options->help || arg != QLatin1String("--prompt");
            continue;
        }
        if (next >= arguments.size()) {
            *error = arg + QStringLiteral(" needs a value");
            return false;
        }
        if (!applyValueOption(arg, arguments.at(next++), options, error))
            return false;
    }
    if (options->help)
        return true;
    if (options->command.isEmpty()) {
        *error = QStringLiteral("a command is required");
        return false;
    }
    if (!options->url.isEmpty() && options->explicitLocation) {
        *error = QStringLiteral("--url cannot be combined with --provider, --host, --port or --user");
        return false;
    }
    return true;
}

int fail(QTextStream &err, const Result &result, const QString &pinOption = QStringLiteral("--host-key"))
{
    err << "error: " << sanitizeForTerminal(result.toString()) << '\n';
    if (result.error() == Error::ServerIdentityUnknown) {
        err << "hint: run `netvfs-cli ... identify`, check the fingerprint, then pass the pin with " << pinOption
            << '\n';
    }
    err.flush();
    return ExitErrorBase + static_cast<int>(result.error());
}

int usageError(QTextStream &err, const QString &message)
{
    err << "netvfs-cli: " << message << "\n\n" << Usage;
    err.flush();
    return ExitUsage;
}

bool locationGiven(const ConnectionParams &params)
{
    if (params.provider.isEmpty())
        return false;
    return !params.host.isEmpty() || params.provider == QLatin1String("local");
}

struct Prepared {
    const CommandSpec *spec = nullptr;
    CommandLine cmd;
};

Result resolveRemotePaths(const Options &options, Prepared *prepared)
{
    const QByteArray kinds = prepared->spec->kinds;
    for (int i = 0; i < kinds.size(); ++i) {
        if (kinds.at(i) != 'r')
            continue;
        QString path;
        if (const Result resolved = resolvePath(options.main.basePath, prepared->cmd.positional.at(i), &path);
            !resolved.ok())
            return resolved;
        prepared->cmd.positional[i] = path;
    }
    return Result::success();
}

class PromptSetup
{
public:
    PromptSetup(bool wanted, QIODevice *input, QTextStream *prompts)
    {
        if (!wanted)
            return;
        if (input) {
            m_prompter.reset(new TerminalPrompter(input, prompts, nullptr));
        } else if (m_terminal.open()) {
            m_prompter.reset(new TerminalPrompter(m_terminal.device(), prompts, &m_terminal));
        } else {
            m_failed = true;
        }
    }
    AuthPrompter *prompter() const { return m_prompter.data(); }
    bool failed() const { return m_failed; }

private:
    Terminal m_terminal;
    QScopedPointer<TerminalPrompter> m_prompter;
    bool m_failed = false;
};

int finish(QTextStream &out, QTextStream &err, const Result &result,
           const QString &pinOption = QStringLiteral("--host-key"))
{
    out.flush();
    auto *file = qobject_cast<QFileDevice *>(out.device());
    const bool written = (!file || file->flush()) && out.status() == QTextStream::Ok;
    if (file)
        endIfReaderIsGone(file);
    if (!result.ok())
        return fail(err, result, pinOption);
    if (written)
        return 0;
    const bool full = file && file->error() == QFileDevice::ResourceError;
    return fail(err, Result(full ? Error::NoSpace : Error::Internal, QStringLiteral("Cannot write to stdout")));
}

int runWithBackend(const Prepared &prepared, const Options *options, const Connector &connector, QTextStream &out,
                   QTextStream &err)
{
    Result r;
    QString pinOption = QStringLiteral("--host-key");
    QScopedPointer<Backend> backend(BackendLoader::create(options->main.params.provider, &r));
    if (!backend)
        return fail(err, r);
    if (prepared.spec->needs == Needs::Session)
        r = connector.establishOn(backend.data(), options->main);
    if (r.ok()) {
        const Context context { backend.data(), *options, prepared.cmd, connector, out, err, &pinOption };
        r = prepared.spec->handler(context);
    }
    backend->disconnect();
    return finish(out, err, r, pinOption);
}

Result useKeyFile(QByteArray *secret, ConnectionParams *params)
{
    if (params->provider != QLatin1String("sftp") || !secret->startsWith("-----BEGIN")
        || params->options.value(QStringLiteral("auth_mode")).toString() == QLatin1String("password"))
        return Result::success();
    SshKeyTools *tools = BackendLoader::sshKeyTools();
    if (!tools)
        return Result(Error::Unsupported, QStringLiteral("SSH keys need the SFTP backend"));
    SshKeyMaterial key;
    if (const Result imported = tools->importKey(*secret, QByteArray(), &key); !imported.ok())
        return imported;
    secureWipe(*secret);
    *secret = encodeKeySecret(key.privateKey);
    if (!params->options.contains(QStringLiteral("auth_mode")))
        params->options.insert(QStringLiteral("auth_mode"), QStringLiteral("publickey"));
    return Result::success();
}

}
Result Connector::establishOn(Backend *backend, const Location &location) const
{
    ConnectionParams params = location.params;
    QByteArray secret = qgetenv(location.secretEnv.toLocal8Bit().constData());
    const Result usable = useKeyFile(&secret, &params);
    const Credentials credentials(params.username, secret);
    secureWipe(secret);
    return usable.ok() ? establish(backend, params, credentials, nullptr, m_prompter) : usable;
}

Result Connector::open(const Location &location, QScopedPointer<Backend> *backend) const
{
    Result r;
    backend->reset(BackendLoader::create(location.params.provider, &r));
    if (!*backend)
        return r;
    r = establishOn(backend->data(), location);
    if (!r.ok())
        backend->reset();
    return r;
}

Result resolveLocation(Location *location, const QString &url, const QVariantMap &overrides)
{
    if (!url.isEmpty()) {
        QString path;
        if (const Result parsed = Url::parse(url, &location->params, &path); !parsed.ok())
            return parsed;
        location->basePath = path;
    }
    for (auto it = overrides.constBegin(); it != overrides.constEnd(); ++it)
        location->params.options.insert(it.key(), it.value());
    return Result::success();
}

int run(const QStringList &arguments, QTextStream &out, QTextStream &err, QIODevice *promptInput)
{
    Options options;
    QString error;
    if (!parse(arguments, &options, &error))
        return usageError(err, error);
    if (options.help) {
        out << Usage;
        return finish(out, err, Result::success());
    }
    Prepared prepared;
    prepared.spec = findCommand(options.command);
    if (!prepared.spec)
        return usageError(err, QStringLiteral("unknown command ") + options.command);
    if (!parseCommandLine(*prepared.spec, options.args, &prepared.cmd, &error))
        return usageError(err, error);
    if (prepared.spec->check) {
        error = prepared.spec->check(prepared.cmd, options);
        if (!error.isEmpty())
            return usageError(err, error);
    }
    if (prepared.spec->adjust)
        prepared.spec->adjust(&options);

    PromptSetup prompt(options.prompt, promptInput, &err);
    if (prompt.failed())
        return fail(err, Result(Error::AuthFailed, QStringLiteral("--prompt needs a terminal")));
    const Connector connector(prompt.prompter());
    const Context nothing { nullptr, options, prepared.cmd, connector, out, err, nullptr };
    if (prepared.spec->needs == Needs::Nothing) {
        const Result r = prepared.spec->handler(nothing);
        return finish(out, err, r);
    }

    if (const Result located = resolveLocation(&options.main, options.url, options.overrides); !located.ok())
        return fail(err, located);
    if (!locationGiven(options.main.params))
        return usageError(err, QStringLiteral("--url, or --provider and --host, is required"));
    if (const Result resolved = resolveRemotePaths(options, &prepared); !resolved.ok())
        return fail(err, resolved);
    return runWithBackend(prepared, &options, connector, out, err);
}

}