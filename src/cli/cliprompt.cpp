// SPDX-License-Identifier: LGPL-2.1-or-later
#include "cliprompt.h"

#include "cliformat.h"
#include "secure.h"

#include <csignal>
#include <iterator>

#include <fcntl.h>
#include <termios.h>
#include <unistd.h>

namespace NetVfs::Cli {

namespace {
constexpr int EndingSignals[] = { SIGINT, SIGTERM, SIGHUP, SIGQUIT };
volatile sig_atomic_t hiddenFd = -1;
termios shownSettings;
struct sigaction previousActions[std::size(EndingSignals)];

void restoreEchoAndEnd(int signal)
{
    if (hiddenFd >= 0)
        ::tcsetattr(hiddenFd, TCSAFLUSH, &shownSettings);
    for (size_t i = 0; i < std::size(EndingSignals); ++i) {
        if (EndingSignals[i] == signal)
            ::sigaction(signal, &previousActions[i], nullptr);
    }
    ::raise(signal);
}

void restoreEchoOnSignals(int fd, const termios &shown)
{
    if (hiddenFd >= 0)
        return;
    shownSettings = shown;
    hiddenFd = fd;
    struct sigaction action = {};
    action.sa_handler = restoreEchoAndEnd;
    ::sigemptyset(&action.sa_mask);
    for (size_t i = 0; i < std::size(EndingSignals); ++i)
        ::sigaction(EndingSignals[i], &action, &previousActions[i]);
}

void releaseSignals()
{
    if (hiddenFd < 0)
        return;
    for (size_t i = 0; i < std::size(EndingSignals); ++i)
        ::sigaction(EndingSignals[i], &previousActions[i], nullptr);
    hiddenFd = -1;
}
}

bool Terminal::open()
{
    const int fd = ::open("/dev/tty", O_RDWR);
    if (fd < 0)
        return false;
    if (!m_file.open(fd, QIODevice::ReadOnly, QFile::AutoCloseHandle)) {
        ::close(fd);
        return false;
    }
    return true;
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