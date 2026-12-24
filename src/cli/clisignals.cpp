// SPDX-License-Identifier: LGPL-2.1-or-later
#include "clisignals.h"

#include <atomic>
#include <cerrno>
#include <chrono>
#include <system_error>

#include <fcntl.h>
#include <poll.h>
#include <sys/eventfd.h>
#include <unistd.h>

namespace NetVfs::Cli {

namespace {

constexpr std::chrono::seconds CleanupTime(5);
constexpr unsigned char NoSignal = 0;

std::atomic<int> &wakeFd()
{
    static std::atomic<int> fd { -1 };
    return fd;
}

std::atomic<bool> &signalSeen()
{
    static std::atomic<bool> seen { false };
    return seen;
}

template <typename Handler>
void setHandler(int signal, Handler handler)
{
    struct sigaction action = {};
    action.sa_handler = handler;
    action.sa_flags = SA_RESTART;
    ::sigemptyset(&action.sa_mask);
    ::sigaction(signal, &action, nullptr);
}

template <typename Call>
void untilNotInterrupted(Call call)
{
    ssize_t count = 0;
    do {
        count = call();
    } while (count < 0 && errno == EINTR);
}

void wake(unsigned char what)
{
    untilNotInterrupted([&what] { return ::write(wakeFd(), &what, 1); });
}

void noteSignal(int signal)
{
    const int saved = errno;
    for (const int ending : { SIGINT, SIGTERM, SIGHUP })
        setHandler(ending, SIG_DFL);
    signalSeen() = true;
    wake(static_cast<unsigned char>(signal));
    errno = saved;
}

}

SignalCancel::SignalCancel(const QVector<Backend *> &backends) : m_backends(backends)
{
    std::array<int, 2> fds = { -1, -1 };
    if (::pipe2(fds.data(), O_CLOEXEC) != 0)
        return;
    m_canceledFd = ::eventfd(0, EFD_CLOEXEC);
    try {
        m_watcher = std::thread([this, fd = fds[0]] { watch(fd); });
    } catch (const std::system_error &) {
        ::close(fds[0]);
        ::close(fds[1]);
        ::close(m_canceledFd);
        m_canceledFd = -1;
        return;
    }
    wakeFd() = fds[1];
    signalSeen() = false;
    for (size_t i = 0; i < Signals.size(); ++i) {
        ::sigaction(Signals[i], nullptr, &m_previous[i]);
        if (m_previous[i].sa_handler != SIG_IGN)
            setHandler(Signals[i], noteSignal);
    }
}

SignalCancel::~SignalCancel()
{
    if (!m_watcher.joinable())
        return;
    {
        std::scoped_lock lock(m_mutex);
        m_finished = true;
    }
    m_ended.notify_all();
    restoreHandlers();
    wake(NoSignal);
    m_watcher.join();
    ::close(wakeFd().exchange(-1));
    ::close(m_canceledFd);
    if (m_signal != 0)
        ::raise(m_signal);
}

void SignalCancel::restoreHandlers() const
{
    for (size_t i = 0; i < Signals.size(); ++i)
        ::sigaction(Signals[i], &m_previous[i], nullptr);
}

void SignalCancel::waitIfCanceled()
{
    if (!signalSeen())
        return;
    std::unique_lock lock(m_mutex);
    m_ended.wait(lock, [this] { return m_canceled; });
}

qint64 SignalCancel::readUnlessCanceled(int fd, char *data, qint64 maxSize) const
{
    std::array<pollfd, 2> ready = { { { fd, POLLIN, 0 }, { m_canceledFd, POLLIN, 0 } } };
    qint64 count = 0;
    do {
        count = ::poll(ready.data(), ready.size(), -1);
        if (count > 0)
            count = ready[1].revents != 0 ? 0 : ::read(fd, data, static_cast<size_t>(maxSize));
    } while (count < 0 && errno == EINTR);
    return count;
}

qint64 CancelableFile::readData(char *data, qint64 maxSize)
{
    qint64 count = 0;
    if (isSequential()) {
        count = m_ending->readUnlessCanceled(handle(), data, maxSize);
        if (count < 0)
            setErrorString(qt_error_string(errno));
    } else {
        count = QFile::readData(data, maxSize);
    }
    m_ending->waitIfCanceled();
    return count;
}

void SignalCancel::watch(int fd)
{
    sigset_t ending;
    ::sigemptyset(&ending);
    for (const int signal : Signals)
        ::sigaddset(&ending, signal);
    ::pthread_sigmask(SIG_BLOCK, &ending, nullptr);
    unsigned char seen = NoSignal;
    untilNotInterrupted([fd, &seen] { return ::read(fd, &seen, 1); });
    if (seen != NoSignal) {
        m_signal = seen;
        for (Backend *backend : m_backends)
            backend->cancel();
        std::unique_lock lock(m_mutex);
        m_canceled = true;
        m_ended.notify_all();
        ::eventfd_write(m_canceledFd, 1);
        if (!m_ended.wait_for(lock, CleanupTime, [this] { return m_finished; }))
            ::kill(::getpid(), seen);
    }
    ::close(fd);
}

void ignoreBrokenPipes()
{
    setHandler(SIGPIPE, SIG_IGN);
}

void endIfReaderIsGone(const QFileDevice *output)
{
    if (output->error() == QFileDevice::NoError)
        return;
    if (pollfd state = { output->handle(), POLLOUT, 0 };
        ::poll(&state, 1, 0) < 1 || !(state.revents & POLLERR))
        return;
    setHandler(SIGPIPE, SIG_DFL);
    ::raise(SIGPIPE);
}

}
