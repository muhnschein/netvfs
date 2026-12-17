// SPDX-License-Identifier: LGPL-2.1-or-later
#ifndef NETVFS_TEST_WAITUNTIL_H
#define NETVFS_TEST_WAITUNTIL_H

#include <QtCore/QElapsedTimer>
#include <QtTest/QTest>

#include <chrono>
#include <functional>
#include <thread>

namespace TestWait {

constexpr int HangGuardMs = 30000;
constexpr int PollMs = 2;

inline bool waitUntil(const std::function<bool()> &done, int timeoutMs = HangGuardMs)
{
    QElapsedTimer waited;
    waited.start();
    while (!done()) {
        if (waited.elapsed() >= timeoutMs)
            return false;
        std::this_thread::sleep_for(std::chrono::milliseconds(PollMs));
    }
    return true;
}

inline bool pumpUntil(const std::function<bool()> &done, int timeoutMs = HangGuardMs)
{
    QElapsedTimer waited;
    waited.start();
    while (!done()) {
        if (waited.elapsed() >= timeoutMs)
            return false;
        QTest::qWait(PollMs);
    }
    return true;
}

inline bool stillAfter(int windowMs, const std::function<bool()> &holds)
{
    QTest::qWait(windowMs);
    return holds();
}

inline bool stillAfterBlocking(int windowMs, const std::function<bool()> &holds)
{
    std::this_thread::sleep_for(std::chrono::milliseconds(windowMs));
    return holds();
}

}

#endif
