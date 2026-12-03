// SPDX-License-Identifier: LGPL-2.1-or-later
#include "cliprompt.h"

#include "cliformat.h"
#include "secure.h"

#include <array>
#include <csignal>

#include <fcntl.h>
#include <termios.h>
#include <unistd.h>

namespace NetVfs::Cli {

namespace {
constexpr std::array EndingSignals { SIGINT, SIGTERM, SIGHUP, SIGQUIT };

struct HiddenEcho
{
    volatile sig_atomic_t fd = -1;
    termios shown = {};
    std::array<struct sigaction, EndingSignals.size()> previous = {};
};

HiddenEcho &hiddenEcho()
{
    static HiddenEcho state;
    return state;
}

void restoreEchoAndEnd(int signal)
{
    HiddenEcho &state = hiddenEcho();
    if (state.fd >= 0)
        ::tcsetattr(state.fd, TCSAFLUSH, &state.shown);
    state.fd = -1;
    for (size_t i = 0; i < EndingSignals.size(); ++i) {
        if (EndingSignals[i] == signal)
            ::sigaction(signal, &state.previous[i], nullptr);
    }
    ::raise(signal);
}

void restoreEchoOnSignals(int fd, const termios &shown)
{
    HiddenEcho &state = hiddenEcho();
    if (state.fd >= 0)
        return;
    state.shown = shown;
    state.fd = fd;
    struct sigaction action = {};
    action.sa_handler = restoreEchoAndEnd;
    ::sigemptyset(&action.sa_mask);
    for (size_t i = 0; i < EndingSignals.size(); ++i)
        ::sigaction(EndingSignals[i], &action, &state.previous[i]);
}

void releaseSignals()
{
    HiddenEcho &state = hiddenEcho();
    if (state.fd < 0)
        return;
    for (size_t i = 0; i < EndingSignals.size(); ++i)
        ::sigaction(EndingSignals[i], &state.previous[i], nullptr);
    state.fd = -1;
}
}

bool Terminal::open()
{
    const int fd = ::open("/dev/tty", O_RDWR);
    if (fd < 0)
        return false;
    if (!adopt(fd)) {
        ::close(fd);
        return false;
    }
    return true;
}

bool Terminal::adopt(int fd)
{
    return m_file.open(fd, QIODevice::ReadOnly, QFile::AutoCloseHandle);
}

bool Terminal::setEcho(bool on)
{
    termios settings;
    const int fd = m_file.handle();
    if (fd < 0 || ::tcgetattr(fd, &settings) != 0)
        return false;
    if (on) {
        settings.c_lflag |= ECHO;
        const bool set = ::tcsetattr(fd, TCSAFLUSH, &settings) == 0;
        releaseSignals();
        return set;
    }
    restoreEchoOnSignals(fd, settings);
    settings.c_lflag &= ~static_cast<tcflag_t>(ECHO);
    if (::tcsetattr(fd, TCSAFLUSH, &settings) == 0)
        return true;
    releaseSignals();
    return false;
}

TerminalPrompter::TerminalPrompter(QIODevice *input, QTextStream *prompts, EchoControl *echo)
    : m_input(input)
    , m_prompts(prompts)
    , m_echo(echo)
{
}

bool TerminalPrompter::readAnswer(const AuthPrompt &prompt, QByteArray *answer) const
{
    *m_prompts << sanitizeForTerminal(prompt.text);
    m_prompts->flush();
    const bool hide = !prompt.echo && m_echo;
    if (hide && !m_echo->setEcho(false))
        return false;
    QByteArray line = m_input->readLine();
    if (hide) {
        m_echo->setEcho(true);
        *m_prompts << '\n';
        m_prompts->flush();
    }
    const bool complete = !line.isEmpty();
    while (line.endsWith('\n') || line.endsWith('\r'))
        line.chop(1);
    *answer = QByteArray(line.constData(), line.size());
    secureWipe(line);
    return complete;
}

bool TerminalPrompter::answer(const QString &name, const QString &instruction, const QVector<AuthPrompt> &prompts,
                              QVector<QByteArray> *answers)
{
    if (!name.isEmpty())
        *m_prompts << sanitizeForTerminal(name) << '\n';
    if (!instruction.isEmpty())
        *m_prompts << sanitizeForTerminal(instruction) << '\n';
    answers->clear();
    for (const AuthPrompt &prompt : prompts) {
        QByteArray reply;
        if (!readAnswer(prompt, &reply)) {
            for (QByteArray &given : *answers)
                secureWipe(given);
            answers->clear();
            return false;
        }
        answers->append(reply);
    }
    return true;
}

}