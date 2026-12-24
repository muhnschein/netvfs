// SPDX-License-Identifier: LGPL-2.1-or-later
#ifndef NETVFS_CLI_SIGNALS_H
#define NETVFS_CLI_SIGNALS_H

#include "backend.h"

#include <QtCore/QFile>
#include <QtCore/QVector>

#include <array>
#include <condition_variable>
#include <csignal>
#include <mutex>
#include <thread>

namespace NetVfs::Cli {

class SignalCancel
{
public:
    explicit SignalCancel(const QVector<Backend *> &backends);
    ~SignalCancel();
    SignalCancel(const SignalCancel &) = delete;
    SignalCancel &operator=(const SignalCancel &) = delete;

    void waitIfCanceled();
    qint64 readUnlessCanceled(int fd, char *data, qint64 maxSize) const;

private:
    static constexpr std::array Signals { SIGINT, SIGTERM, SIGHUP };

    void watch(int fd);
    void restoreHandlers() const;

    QVector<Backend *> m_backends;
    std::array<struct sigaction, Signals.size()> m_previous = {};
    std::mutex m_mutex;
    std::condition_variable m_ended;
    bool m_canceled = false;
    bool m_finished = false;
    int m_signal = 0;
    int m_canceledFd = -1;
    std::thread m_watcher;
};

class CancelableFile : public QFile
{
public:
    CancelableFile(const QString &path, SignalCancel *ending) : QFile(path), m_ending(ending) {}

protected:
    qint64 readData(char *data, qint64 maxSize) override;

private:
    SignalCancel *m_ending;
};

void ignoreBrokenPipes();
void endIfReaderIsGone(const QFileDevice *output);

}
#endif
