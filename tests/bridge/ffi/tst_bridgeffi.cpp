// SPDX-License-Identifier: LGPL-2.1-or-later
#include "netvfs_bridge_ffi.h"
#include "nvb_fake.h"
#include "waituntil.h"

#include "marshal.h"
#include "discoverytransport.h"
#include "dnsmessage.h"

#include "fakebackend.h"

#include <QtCore/QElapsedTimer>
#include <QtCore/QFile>
#include <QtCore/QLocale>
#include <QtCore/QProcess>
#include <QtCore/QTemporaryDir>
#include <QtCore/QTimer>
#include <QtTest/QtTest>

#include <atomic>
#include <cstring>
#include <functional>
#include <memory>
#include <stdexcept>
#include <thread>
#include <vector>

#include <dlfcn.h>
#include <malloc.h>

namespace {

const nvb_ffi *t = nullptr;
const nvb_fake *f = nullptr;
void *ffiLibrary = nullptr;

namespace SecretScan {
const char Canary[] = "C4nary-0f-a-s3cret";
std::atomic<bool> armed { false };
std::atomic<int> hits { 0 };

void check(const volatile void *block, size_t size)
{
    const size_t length = sizeof(Canary) - 1;
    if (armed.load(std::memory_order_relaxed) && block && size >= length
            && memmem(const_cast<const void *>(block), size, Canary, length))
        hits.fetch_add(1);
}
}

}

#if defined(__SANITIZE_ADDRESS__)
extern "C" int __sanitizer_install_malloc_and_free_hooks(void (*mallocHook)(const volatile void *, size_t),
                                                         void (*freeHook)(const volatile void *));
extern "C" size_t __sanitizer_get_allocated_size(const volatile void *p);

namespace {
void scanFreed(const volatile void *block)
{
    SecretScan::check(block, __sanitizer_get_allocated_size(block));
}

void ignoreAllocated(const volatile void *, size_t)
{
}

void installSecretScan()
{
    static const bool installed = __sanitizer_install_malloc_and_free_hooks(ignoreAllocated, scanFreed) != 0;
    QVERIFY(installed);
}
}
#else
extern "C" void __libc_free(void *p);

extern "C" void free(void *p) noexcept
{
    if (p)
        SecretScan::check(p, malloc_usable_size(p));
    __libc_free(p);
}

namespace {
void installSecretScan()
{
}
}
#endif

namespace {


nvb_bytes bytes(const QByteArray &data)
{
    return nvb_bytes { reinterpret_cast<const uint8_t *>(data.constData()), static_cast<size_t>(data.size()) };
}

nvb_bytes lit(const char *text)
{
    return nvb_bytes { reinterpret_cast<const uint8_t *>(text), std::strlen(text) };
}

QByteArray toBytes(nvb_bytes b)
{
    return QByteArray(reinterpret_cast<const char *>(b.ptr), static_cast<int>(b.len));
}

struct Free {
    void operator()(void *p) const { t->free(p); }
};
template <typename T>
using Owned = std::unique_ptr<T, Free>;
using ErrorPtr = Owned<nvb_error>;

struct ConnFree {
    void operator()(nvb_conn *conn) const { t->conn_free(conn); }
};
using ConnPtr = std::unique_ptr<nvb_conn, ConnFree>;

QString nameOf(const nvb_error *error)
{
    return error ? QString::fromUtf8(toBytes(error->name)) : QString();
}

QString nameOf(const ErrorPtr &error)
{
    return nameOf(error.get());
}

struct AccessTexts {
    QString heading;
    QString summary;
    QString body;
};

AccessTexts accessTexts(const QLocale &locale, nvb_bytes translations, const char *app)
{
    const QLocale before;
    QLocale::setDefault(locale);
    nvb_access_request *raw = nullptr;
    const ErrorPtr error(t->access_request(translations, lit(app), &raw));
    QLocale::setDefault(before);
    const Owned<nvb_access_request> request(raw);
    if (error || !request)
        return {};
    return { QString::fromUtf8(toBytes(request->heading)), QString::fromUtf8(toBytes(request->summary)),
             QString::fromUtf8(toBytes(request->body)) };
}

struct Establish {
    QByteArray provider = "fake";
    QByteArray host = "fake.example";
    QByteArray user = "user";
    QByteArray secret = "secret";
    QByteArray pin;
    nvb_secret source {};
    nvb_establish_hooks hooks {};
    bool withHooks = false;
    uint32_t phase = 0;

    Establish() { source.source = NVB_SECRET_BYTES; }

    ErrorPtr run(nvb_conn *conn)
    {
        nvb_params params {};
        params.provider = bytes(provider);
        params.host = bytes(host);
        params.username = bytes(user);
        params.connect_timeout_ms = 15000;
        params.request_timeout_ms = 60000;
        source.user = bytes(user);
        source.secret = bytes(secret);
        return ErrorPtr(t->conn_establish(conn, &params, bytes(pin), &source, withHooks ? &hooks : nullptr,
                                          &phase));
    }
};

ConnPtr newConn()
{
    nvb_conn *conn = nullptr;
    const ErrorPtr error(t->conn_new(lit("fake"), &conn));
    return ConnPtr(error ? nullptr : conn);
}

ConnPtr connected()
{
    ConnPtr conn = newConn();
    Establish e;
    if (!conn || e.run(conn.get()))
        return ConnPtr();
    return conn;
}

int logCount(const char *prefix)
{
    return f->log_count(lit(prefix));
}

QByteArray pinFor(const QByteArray &key)
{
    return "ssh-ed25519 " + key.toBase64();
}

void offQtThread(const std::function<void()> &fn)
{
    std::thread worker;
    QTimer::singleShot(0, [&worker, fn]() {
        worker = std::thread([fn]() {
            fn();
            t->quit(0);
        });
    });
    t->run();
    worker.join();
}

struct ListSink {
    QVector<QStringList> batches;
    int stopAfter = -1;
    std::function<void()> onBatch;

    static int call(void *ctx, const nvb_entry *entries, size_t n)
    {
        auto *self = static_cast<ListSink *>(ctx);
        if (self->onBatch)
            self->onBatch();
        QStringList names;
        for (size_t i = 0; i < n; ++i)
            names << QString::fromUtf8(toBytes(entries[i].name));
        self->batches << names;
        return self->stopAfter < 0 || self->batches.size() < self->stopAfter ? 1 : 0;
    }
};

struct Memory {
    QByteArray data;
    qint64 maxWrite = -1;
    bool failWrites = false;
    int writes = 0;

    nvb_io io(bool forUpload)
    {
        nvb_io io {};
        io.ctx = this;
        io.size = forUpload ? data.size() : 0;
        io.read = read;
        io.write = write;
        return io;
    }

    static int64_t read(void *ctx, int64_t pos, uint8_t *buf, size_t cap)
    {
        const auto *self = static_cast<Memory *>(ctx);
        const qint64 n = qBound<qint64>(0, self->data.size() - pos, static_cast<qint64>(cap));
        std::memcpy(buf, self->data.constData() + pos, static_cast<size_t>(n));
        return n;
    }

    static int64_t write(void *ctx, int64_t pos, const uint8_t *buf, size_t len)
    {
        auto *self = static_cast<Memory *>(ctx);
        ++self->writes;
        if (self->failWrites)
            return -1;
        const qint64 n = self->maxWrite > 0 ? qMin<qint64>(self->maxWrite, static_cast<qint64>(len))
                                            : static_cast<qint64>(len);
        if (self->data.size() < pos + n)
            self->data.resize(static_cast<int>(pos + n));
        std::memcpy(self->data.data() + pos, buf, static_cast<size_t>(n));
        return n;
    }
};

QByteArray pattern(int size)
{
    QByteArray data(size, Qt::Uninitialized);
    for (int i = 0; i < size; ++i)
        data[i] = static_cast<char>((i * 7 + i / 251) & 0xff);
    return data;
}

bool insideBlock(const void *block, nvb_bytes b)
{
    const auto *start = static_cast<const uint8_t *>(block);
    const size_t size = malloc_usable_size(const_cast<void *>(block));
    return b.ptr >= start && b.ptr + b.len <= start + size;
}

}

class tst_BridgeFfi : public QObject
{
    Q_OBJECT

private slots:
    void init();

    void fakeSeed();
    void entry();
    void onlyOneSymbol();
    void freeNull();
    void connLifecycle();
    void establishIdentityHook_data();
    void establishIdentityHook();
    void establishTlsIdentity();
    void establishNoAuthenticateBeforeIdentity();
    void establishPromptReplySet();
    void establishSecretsWiped();
    void establishSignonId0Optional();
    void establishSignonCancel();
    void establishPhases();
    void listBatchesAndStop();
    void listResolvesLinkTargets();
    void walkVisitAndStop();
    void removeTreeCounts();
    void metadataAndNamespace();
    void handlesReadEof();
    void uploadDownloadViaIo();
    void replaceComparesEveryPartOfTheVersion();
    void cancelFromOtherThreadDuringList();
    void copyAcrossTwoConns();
    void urlParseFormat();
    void accessRequestSpeaksTheSystemLanguage_data();
    void accessRequestSpeaksTheSystemLanguage();
    void accessRequestMissingFromLanguageShowsInEnglish();
    void accessRequestKeepsTheAppName();
    void errorBlockContents();
    void mapValuesNotCarried();
    void exceptionsBecomeInternal();
    void discoveryStartStopFree();
    void aServerAnnouncedTwiceIsReportedOnceWithItsAddresses();
    void postAndQuit();
};

void tst_BridgeFfi::init()
{
    f->reset();
    SecretScan::armed = false;
    SecretScan::hits = 0;
}

void tst_BridgeFfi::fakeSeed()
{
    QTemporaryDir dir;
    QFile seed(dir.filePath(QStringLiteral("seed")));
    QVERIFY(seed.open(QIODevice::WriteOnly));
    seed.write("file " + QByteArray("/seeded/a\xff.txt").toHex() + " " + QByteArray("hello").toHex() + "\n");
    seed.write("dir " + QByteArray("/seeded/empty").toHex() + "\n");
    seed.write("credentials seeduser " + QByteArray("s3").toHex() + "\n");
    seed.write("identity " + pinFor("seeded-key") + "\n");
    seed.close();
    qputenv("NETVFS_FAKE_SEED", seed.fileName().toLocal8Bit());
    ConnPtr conn = newConn();
    qunsetenv("NETVFS_FAKE_SEED");
    QVERIFY(conn);
    QCOMPARE(f->exists(lit("/seeded/empty")), 1);
    const Owned<nvb_blob> data(f->file_data(lit("seeded/a\xff.txt")));
    QVERIFY(data);
    QCOMPARE(toBytes(data->data), QByteArray("hello"));
    Establish e;
    e.user = "seeduser";
    e.secret = "s3";
    e.pin = pinFor("seeded-key");
    const ErrorPtr error = e.run(conn.get());
    QVERIFY2(!error, qPrintable(nameOf(error)));
    QCOMPARE(e.phase, uint32_t(NVB_PHASE_DONE));
}

void tst_BridgeFfi::entry()
{
    const auto get = reinterpret_cast<nvb_ffi_get_fn>(dlsym(ffiLibrary, NVB_FFI_ENTRY));
    QVERIFY(get);
    QCOMPARE(get(), t);
    QCOMPARE(t->init(lit("again")), -1);
}

void tst_BridgeFfi::onlyOneSymbol()
{
    QProcess nm;
    nm.start(QStringLiteral("nm"), { QStringLiteral("-D"), QStringLiteral("--defined-only"),
                                     QStringLiteral(NETVFS_TEST_FFI_LIB) });
    if (!nm.waitForFinished() || nm.exitCode() != 0)
        QSKIP("nm is not available");
    QStringList symbols;
    for (const QByteArray &line : nm.readAllStandardOutput().split('\n')) {
        if (const QList<QByteArray> words = line.simplified().split(' '); words.size() == 3)
            symbols << QString::fromLatin1(words.at(2));
    }
    QCOMPARE(symbols, QStringList { QStringLiteral(NVB_FFI_ENTRY) });
}

void tst_BridgeFfi::freeNull()
{
    t->free(nullptr);
    f->free(nullptr);
    t->conn_free(nullptr);
    QVERIFY(!t->handle_close(nullptr));
    t->discovery_free(nullptr);
}

void tst_BridgeFfi::connLifecycle()
{
    nvb_conn *none = reinterpret_cast<nvb_conn *>(0x1);
    const ErrorPtr unknown(t->conn_new(lit("nosuchprovider"), &none));
    QCOMPARE(nameOf(unknown), QStringLiteral("Unsupported"));
    QVERIFY(!none);
    QCOMPARE(t->provider_available(lit("fake")), 1);
    QCOMPARE(t->provider_available(lit("nosuchprovider")), 0);

    ConnPtr conn = connected();
    QVERIFY(conn);
    QCOMPARE(f->live_backends(), 1);
    f->add_file(lit("/a"), lit("0123456789"));
    nvb_handle *handle = nullptr;
    int64_t size = -1;
    const ErrorPtr opened(t->conn_open_read(conn.get(), lit("/a"), &handle, &size));
    QVERIFY(!opened);
    QVERIFY(handle);
    QCOMPARE(size, int64_t(10));
    conn.reset();
    QCOMPARE(logCount("close:a"), 1);
    QCOMPARE(f->live_backends(), 0);
    QCOMPARE(logCount("disconnect"), 1);

    QCOMPARE(t->conn_alive(nullptr), 0);
    conn = connected();
    QCOMPARE(t->conn_alive(conn.get()), 1);
    QVERIFY(!ErrorPtr(t->conn_keep_alive(conn.get())));
    f->restart();
    QCOMPARE(nameOf(ErrorPtr(t->conn_keep_alive(conn.get()))), QStringLiteral("ConnectionLost"));
    QCOMPARE(t->conn_alive(conn.get()), 0);
}

void tst_BridgeFfi::establishIdentityHook_data()
{
    QTest::addColumn<QByteArray>("serverKey");
    QTest::addColumn<QByteArray>("pinKey");
    QTest::addColumn<uint>("verdict");
    QTest::addColumn<QString>("checkName");
    QTest::addColumn<QString>("error");
    QTest::addColumn<uint>("phase");

    const uint useCheck = NVB_ID_USE_CHECK;
    const uint accept = NVB_ID_ACCEPT_UNKNOWN;
    const uint cancel = NVB_ID_CANCEL;
    const QString unknown = QStringLiteral("ServerIdentityUnknown");
    const QString changed = QStringLiteral("ServerIdentityChanged");
    QTest::newRow("pinned") << QByteArray("k1") << QByteArray("k1") << useCheck << QString() << QString()
                            << uint(NVB_PHASE_DONE);
    QTest::newRow("unknown, check stands") << QByteArray("k1") << QByteArray() << useCheck << unknown << unknown
                                           << uint(NVB_PHASE_IDENTITY);
    QTest::newRow("unknown, accepted") << QByteArray("k1") << QByteArray() << accept << unknown << QString()
                                       << uint(NVB_PHASE_DONE);
    QTest::newRow("changed, accept ignored") << QByteArray("k1") << QByteArray("k2") << accept << changed
                                             << changed << uint(NVB_PHASE_IDENTITY);
    QTest::newRow("canceled") << QByteArray("k1") << QByteArray("k1") << cancel << QString()
                              << QStringLiteral("Canceled") << uint(NVB_PHASE_IDENTITY);
    QTest::newRow("unknown verdict value") << QByteArray("k1") << QByteArray() << 77u << unknown << unknown
                                           << uint(NVB_PHASE_IDENTITY);
}

namespace {

struct IdentitySeen {
    uint32_t verdict = NVB_ID_USE_CHECK;
    int calls = 0;
    int authenticatedBefore = -1;
    QString checkName;
    QByteArray pin;
    QByteArray fingerprint;
    uint32_t kind = 0;

    static uint32_t hook(void *ctx, const nvb_identity *seen, const nvb_error *check)
    {
        auto *self = static_cast<IdentitySeen *>(ctx);
        ++self->calls;
        self->authenticatedBefore = logCount("authenticate");
        self->checkName = nameOf(check);
        self->pin = toBytes(seen->pin);
        self->fingerprint = toBytes(seen->fingerprint);
        self->kind = seen->kind;
        return self->verdict;
    }
};

}

void tst_BridgeFfi::establishIdentityHook()
{
    QFETCH(QByteArray, serverKey);
    QFETCH(QByteArray, pinKey);
    QFETCH(uint, verdict);
    QFETCH(QString, checkName);
    QFETCH(QString, error);
    QFETCH(uint, phase);

    f->set_identity_pin(bytes(pinFor(serverKey)));
    IdentitySeen seen;
    seen.verdict = verdict;
    Establish e;
    e.withHooks = true;
    e.hooks.ctx = &seen;
    e.hooks.identity = IdentitySeen::hook;
    e.pin = pinKey.isEmpty() ? QByteArray() : pinFor(pinKey);
    ConnPtr conn = newConn();
    const ErrorPtr result = e.run(conn.get());

    QCOMPARE(nameOf(result), error);
    QCOMPARE(e.phase, uint32_t(phase));
    QCOMPARE(seen.calls, 1);
    QCOMPARE(seen.checkName, checkName);
    QCOMPARE(seen.pin, pinFor(serverKey));
    QCOMPARE(seen.kind, uint32_t(NVB_IDENTITY_SSH));
    QCOMPARE(seen.fingerprint, "SHA256:" + QCryptographicHash::hash(serverKey, QCryptographicHash::Sha256)
                                               .toBase64(QByteArray::OmitTrailingEquals));
    QCOMPARE(seen.authenticatedBefore, 0);
    QCOMPARE(logCount("authenticate"), error.isEmpty() ? 1 : 0);
    QCOMPARE(logCount("disconnect"), error.isEmpty() ? 0 : 1);
}

void tst_BridgeFfi::establishTlsIdentity()
{
    const QByteArray pin = "tls-spki-sha256 " + QByteArray("spki").toBase64();
    f->set_identity_pin(bytes(pin));
    IdentitySeen seen;
    Establish e;
    e.withHooks = true;
    e.hooks.ctx = &seen;
    e.hooks.identity = IdentitySeen::hook;
    ConnPtr conn = newConn();
    QCOMPARE(nameOf(e.run(conn.get())), QStringLiteral("ServerIdentityUnknown"));
    QCOMPARE(seen.kind, uint32_t(NVB_IDENTITY_TLS));
    QCOMPARE(seen.pin, pin);
    QCOMPARE(seen.fingerprint, "SHA256:" + QCryptographicHash::hash("spki", QCryptographicHash::Sha256)
                                               .toBase64(QByteArray::OmitTrailingEquals));
    e.pin = pin;
    QVERIFY(!e.run(newConn().get()));
}

void tst_BridgeFfi::establishNoAuthenticateBeforeIdentity()
{
    f->set_identity_pin(bytes(pinFor("k1")));
    ConnPtr conn = newConn();
    Establish e;
    QCOMPARE(nameOf(e.run(conn.get())), QStringLiteral("ServerIdentityUnknown"));
    QCOMPARE(e.phase, uint32_t(NVB_PHASE_IDENTITY));
    QCOMPARE(logCount("connect"), 1);
    QCOMPARE(logCount("authenticate"), 0);
    QCOMPARE(logCount("disconnect"), 1);
}

namespace {

struct Prompted {
    std::vector<std::vector<QByteArray>> replies;
    int answer = 1;
    int calls = 0;
    QByteArray name;
    QByteArray text;
    uint8_t echo = 1;

    static int hook(void *ctx, nvb_bytes name, nvb_bytes, const nvb_prompt *prompts, size_t n, nvb_reply *reply)
    {
        auto *self = static_cast<Prompted *>(ctx);
        ++self->calls;
        self->name = toBytes(name);
        if (n > 0) {
            self->text = toBytes(prompts[0].text);
            self->echo = prompts[0].echo;
        }
        for (const std::vector<QByteArray> &set : self->replies) {
            std::vector<nvb_bytes> answers;
            for (const QByteArray &a : set)
                answers.push_back(bytes(a));
            t->reply_set(reply, answers.data(), answers.size());
        }
        return self->answer;
    }
};

}

void tst_BridgeFfi::establishPromptReplySet()
{
    const QByteArray otp = QByteArray(SecretScan::Canary) + "-1";
    f->set_otp(bytes(otp));
    struct Case {
        const char *name;
        std::vector<std::vector<QByteArray>> replies;
        int answer;
        const char *error;
        int delivered;
    };
    const QByteArray old = QByteArray(SecretScan::Canary) + "-old";
    const std::vector<Case> cases = {
        { "accepted", { { otp } }, 1, "", 1 },
        { "replaced, the last one counts", { { old }, { otp } }, 1, "", 1 },
        { "count mismatch declines", { { otp, otp } }, 1, "AuthFailed", 0 },
        { "hook declines", { { otp } }, 0, "AuthFailed", 0 },
        { "no answers", {}, 1, "AuthFailed", 0 },
    };
    installSecretScan();
    for (const Case &c : cases) {
        f->reset();
        f->set_otp(bytes(otp));
        Prompted prompted;
        prompted.replies = c.replies;
        prompted.answer = c.answer;
        Establish e;
        e.withHooks = true;
        e.hooks.ctx = &prompted;
        e.hooks.prompt = Prompted::hook;
        ConnPtr conn = newConn();
        SecretScan::hits = 0;
        SecretScan::armed = true;
        const ErrorPtr error = e.run(conn.get());
        SecretScan::armed = false;
        QVERIFY2(nameOf(error) == QLatin1String(c.error), c.name);
        QVERIFY2(prompted.calls == 1, c.name);
        QCOMPARE(prompted.name, QByteArray("fake"));
        QCOMPARE(prompted.text, QByteArray("Verification code: "));
        QCOMPARE(prompted.echo, uint8_t(0));
        QVERIFY2(logCount("answers:") == c.delivered, c.name);
        QVERIFY2(SecretScan::hits == 0, c.name);
    }

    f->reset();
    f->set_otp(bytes(otp));
    ConnPtr conn = newConn();
    Establish e;
    QCOMPARE(nameOf(e.run(conn.get())), QStringLiteral("AuthFailed"));
    QCOMPARE(e.phase, uint32_t(NVB_PHASE_AUTHENTICATE));
    QCOMPARE(logCount("disconnect"), 1);
}

void tst_BridgeFfi::establishSecretsWiped()
{
    const QByteArray secret = QByteArray(SecretScan::Canary) + "-pw";
    f->set_credentials(lit("user"), bytes(secret));
    installSecretScan();
    for (const char *right : { "yes", "no" }) {
        ConnPtr conn = newConn();
        Establish e;
        e.secret = qstrcmp(right, "yes") == 0 ? secret : QByteArray(SecretScan::Canary) + "-wrong";
        SecretScan::hits = 0;
        SecretScan::armed = true;
        const ErrorPtr error = e.run(conn.get());
        conn.reset();
        SecretScan::armed = false;
        QCOMPARE(nameOf(error), qstrcmp(right, "yes") == 0 ? QString() : QStringLiteral("AuthFailed"));
        QCOMPARE(SecretScan::hits.load(), 0);
    }
}

void tst_BridgeFfi::establishSignonId0Optional()
{
    f->set_credentials(lit("user"), lit(""));
    for (const bool optional : { true, false }) {
        f->reset();
        f->set_credentials(lit("user"), lit(""));
        ConnPtr conn = newConn();
        Establish e;
        e.source.source = NVB_SECRET_SIGNON;
        e.source.credentials_id = 0;
        e.source.secret_optional = optional ? 1 : 0;
        ErrorPtr error;
        offQtThread([&error, &e, &conn]() { error = e.run(conn.get()); });
        if (optional) {
            QVERIFY2(!error, qPrintable(nameOf(error)));
            QCOMPARE(e.phase, uint32_t(NVB_PHASE_DONE));
            QCOMPARE(logCount("authenticate"), 1);
        } else {
            QCOMPARE(nameOf(error), QStringLiteral("AuthFailed"));
            QCOMPARE(e.phase, uint32_t(NVB_PHASE_CREDENTIALS));
            QCOMPARE(logCount("authenticate"), 0);
            QCOMPARE(logCount("disconnect"), 1);
        }
    }

    ConnPtr conn = newConn();
    Establish e;
    e.source.source = NVB_SECRET_SIGNON;
    e.source.secret_optional = 1;
    QCOMPARE(nameOf(e.run(conn.get())), QStringLiteral("Internal"));
    QCOMPARE(e.phase, uint32_t(NVB_PHASE_CREDENTIALS));
}

namespace {
struct Blocker {
    std::atomic<bool> release { false };

    static void fn(void *ctx)
    {
        const auto *self = static_cast<Blocker *>(ctx);
        TestWait::waitUntil([self]() { return self->release.load(); });
    }
};

void cancelDelayed(nvb_conn *conn, QElapsedTimer *sinceCancel)
{
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    sinceCancel->start();
    t->conn_cancel(conn);
}

}

void tst_BridgeFfi::establishSignonCancel()
{
    Blocker blocker;
    ConnPtr conn = newConn();
    Establish e;
    e.source.source = NVB_SECRET_SIGNON;
    e.source.secret_optional = 1;
    f->set_credentials(lit("user"), lit(""));
    ErrorPtr error;
    QElapsedTimer sinceCancel;
    qint64 elapsed = -1;
    int32_t blocked = -1;
    std::atomic<bool> looping { false };
    QTimer::singleShot(0, [&looping]() { looping = true; });
    std::thread worker([&]() {
        TestWait::waitUntil([&looping]() { return looping.load(); });
        blocked = t->post(Blocker::fn, &blocker);
        std::thread canceler(cancelDelayed, conn.get(), &sinceCancel);
        error = e.run(conn.get());
        elapsed = sinceCancel.elapsed();
        canceler.join();
        blocker.release = true;
        t->quit(0);
    });
    t->run();
    worker.join();
    QCOMPARE(blocked, 1);
    QCOMPARE(nameOf(error), QStringLiteral("Canceled"));
    QCOMPARE(e.phase, uint32_t(NVB_PHASE_CREDENTIALS));
    QVERIFY2(elapsed >= 0 && elapsed < 2000, qPrintable(QString::number(elapsed)));
    QCOMPARE(logCount("authenticate"), 0);
    QCOMPARE(logCount("disconnect"), 1);
}

void tst_BridgeFfi::establishPhases()
{
    {
        f->fail_op(lit("connect"), lit("NetworkUnreachable"));
        ConnPtr conn = newConn();
        Establish e;
        QCOMPARE(nameOf(e.run(conn.get())), QStringLiteral("NetworkUnreachable"));
        QCOMPARE(e.phase, uint32_t(NVB_PHASE_CONNECT));
        QCOMPARE(logCount("disconnect"), 0);
    }
    f->reset();
    {
        ConnPtr conn = newConn();
        Establish e;
        e.secret = "wrong";
        QCOMPARE(nameOf(e.run(conn.get())), QStringLiteral("AuthFailed"));
        QCOMPARE(e.phase, uint32_t(NVB_PHASE_AUTHENTICATE));
        QCOMPARE(logCount("disconnect"), 1);
    }
    f->reset();
    {
        ConnPtr conn = newConn();
        Establish e;
        e.source.source = NVB_SECRET_NONE;
        f->set_credentials(lit("user"), lit(""));
        QVERIFY(!e.run(conn.get()));
        QCOMPARE(e.phase, uint32_t(NVB_PHASE_DONE));
    }
    {
        ConnPtr conn = newConn();
        Establish e;
        e.source.source = 99;
        QCOMPARE(nameOf(e.run(conn.get())), QStringLiteral("Internal"));
        QCOMPARE(e.phase, uint32_t(NVB_PHASE_CREDENTIALS));
    }
}

void tst_BridgeFfi::listBatchesAndStop()
{
    for (int i = 0; i < 10; ++i)
        f->add_file(bytes("/dir/f" + QByteArray::number(i)), lit("x"));
    f->add_file(lit("/dir/n\xff"), lit(""));
    ConnPtr conn = connected();
    QVERIFY(conn);
    ListSink sink;
    QVERIFY(!ErrorPtr(t->conn_list(conn.get(), lit("/dir"), 3, ListSink::call, &sink)));
    QCOMPARE(sink.batches.size(), 4);
    QCOMPARE(sink.batches.at(0).size(), 3);
    QCOMPARE(sink.batches.at(3).size(), 2);
    QCOMPARE(sink.batches.at(3).last().toUtf8(), QString::fromUtf8("n\xff").toUtf8());

    ListSink stopping;
    stopping.stopAfter = 1;
    QCOMPARE(nameOf(ErrorPtr(t->conn_list(conn.get(), lit("/dir"), 3, ListSink::call, &stopping))),
             QStringLiteral("Canceled"));
    QCOMPARE(stopping.batches.size(), 1);

    ListSink missing;
    QCOMPARE(nameOf(ErrorPtr(t->conn_list(conn.get(), lit("/nope"), 3, ListSink::call, &missing))),
             QStringLiteral("NotFound"));
}

void tst_BridgeFfi::listResolvesLinkTargets()
{
    f->add_dir(lit("/l/real"), -1);
    f->add_file(lit("/l/file"), lit("x"));
    f->add_symlink(lit("/l/to-dir"), lit("real"));
    f->add_symlink(lit("/l/to-file"), lit("file"));
    f->add_symlink(lit("/l/broken"), lit("gone"));
    ConnPtr conn = connected();
    QVERIFY(conn);
    QMap<QString, QPair<int, int>> seen;
    const nvb_list_sink_fn collect = [](void *ctx, const nvb_entry *entries, size_t n) -> int {
        auto *out = static_cast<QMap<QString, QPair<int, int>> *>(ctx);
        for (size_t i = 0; i < n; ++i)
            out->insert(QString::fromUtf8(toBytes(entries[i].name)),
                        qMakePair(int(entries[i].target_type), int(entries[i].flags)));
        return 1;
    };
    QVERIFY(!ErrorPtr(t->conn_list(conn.get(), lit("/l"), 8, collect, &seen)));
    using NetVfs::EntryType;
    const int unknown = int(NetVfs::EntryFlag::TargetUnknown);
    QCOMPARE(seen.value(QStringLiteral("to-dir")), qMakePair(int(EntryType::Directory), 0));
    QCOMPARE(seen.value(QStringLiteral("to-file")), qMakePair(int(EntryType::File), 0));
    QCOMPARE(seen.value(QStringLiteral("broken")), qMakePair(int(EntryType::Unknown), unknown));
}

namespace {

struct Walked {
    QStringList paths;
    int stopAfter = -1;

    static int visit(void *ctx, nvb_bytes path, const nvb_entry *entry)
    {
        auto *self = static_cast<Walked *>(ctx);
        self->paths << QString::fromLatin1(toBytes(path)) + (entry->type == 2 ? QStringLiteral("/") : QString());
        return self->stopAfter < 0 || self->paths.size() < self->stopAfter ? 1 : 0;
    }
};

}

void tst_BridgeFfi::walkVisitAndStop()
{
    f->add_file(lit("/t/a/one"), lit("1"));
    f->add_file(lit("/t/a/b/two"), lit("2"));
    f->add_file(lit("/t/three"), lit("3"));
    ConnPtr conn = connected();
    QVERIFY(conn);
    nvb_walk_opts opts { -1, 0, 0, 0 };
    Walked all;
    QVERIFY(!ErrorPtr(t->walk(conn.get(), lit("/t"), &opts, Walked::visit, &all)));
    all.paths.sort();
    QCOMPARE(all.paths, QStringList({ "/t/a/", "/t/a/b/", "/t/a/b/two", "/t/a/one", "/t/three" }));

    opts.max_depth = 0;
    Walked top;
    QVERIFY(!ErrorPtr(t->walk(conn.get(), lit("/t"), &opts, Walked::visit, &top)));
    top.paths.sort();
    QCOMPARE(top.paths, QStringList({ "/t/a/", "/t/three" }));

    opts.max_depth = -1;
    Walked stopped;
    stopped.stopAfter = 2;
    QCOMPARE(nameOf(ErrorPtr(t->walk(conn.get(), lit("/t"), &opts, Walked::visit, &stopped))),
             QStringLiteral("Canceled"));
    QCOMPARE(stopped.paths.size(), 2);
}

namespace {

struct Progressed {
    QVector<QPair<qint64, qint64>> updates;
    int cancelAfter = -1;

    nvb_progress progress()
    {
        return nvb_progress { this, update, canceled };
    }

    static void update(void *ctx, int64_t done, int64_t total)
    {
        static_cast<Progressed *>(ctx)->updates << qMakePair(qint64(done), qint64(total));
    }

    static int canceled(void *ctx)
    {
        const auto *self = static_cast<Progressed *>(ctx);
        return self->cancelAfter >= 0 && self->updates.size() >= self->cancelAfter ? 1 : 0;
    }
};

}

void tst_BridgeFfi::removeTreeCounts()
{
    f->add_file(lit("/r/a/one"), lit("1"));
    f->add_file(lit("/r/a/two"), lit("2"));
    f->add_file(lit("/r/three"), lit("3"));
    ConnPtr conn = connected();
    QVERIFY(conn);
    Progressed progressed;
    const nvb_progress progress = progressed.progress();
    int64_t files = -1;
    int64_t dirs = -1;
    f->fail_op(lit("removeTreeNative"), lit("Unsupported"));
    QVERIFY(!ErrorPtr(t->remove_tree(conn.get(), lit("/r"), &progress, &files, &dirs)));
    QCOMPARE(files, int64_t(3));
    QCOMPARE(dirs, int64_t(2));
    QCOMPARE(f->exists(lit("/r")), 0);
    QCOMPARE(progressed.updates.size(), 5);
    QCOMPARE(progressed.updates.last(), qMakePair(qint64(5), qint64(-1)));

    f->add_file(lit("/s/a"), lit("1"));
    f->add_file(lit("/s/b"), lit("2"));
    Progressed stopping;
    stopping.cancelAfter = 1;
    const nvb_progress stop = stopping.progress();
    f->fail_op(lit("removeTreeNative"), lit("Unsupported"));
    QCOMPARE(nameOf(ErrorPtr(t->remove_tree(conn.get(), lit("/s"), &stop, &files, &dirs))),
             QStringLiteral("Canceled"));
    QCOMPARE(files, int64_t(1));
    QCOMPARE(f->exists(lit("/s")), 1);

    QVERIFY(!ErrorPtr(t->remove_tree(conn.get(), lit("/s"), nullptr, &files, &dirs)));
    QCOMPARE(files, int64_t(0));
    QCOMPARE(dirs, int64_t(1));
    QCOMPARE(f->exists(lit("/s")), 0);
}

void tst_BridgeFfi::metadataAndNamespace()
{
    f->add_file(lit("/m/file"), lit("abc"));
    ConnPtr conn = connected();
    QVERIFY(conn);
    nvb_conn *c = conn.get();

    nvb_entry *raw = nullptr;
    QVERIFY(!ErrorPtr(t->conn_stat(c, lit("/m/file"), 1, &raw)));
    const Owned<nvb_entry> entry(raw);
    QCOMPARE(toBytes(entry->name), QByteArray("file"));
    QCOMPARE(entry->type, uint8_t(1));
    QCOMPARE(entry->size, int64_t(3));
    QCOMPARE(entry->mode, int32_t(0644));
    QVERIFY(entry->mtime_ms > 0);
    QCOMPARE(entry->uid, int64_t(-1));

    QVERIFY(!ErrorPtr(t->conn_make_dir(c, lit("/m/d"), 1)));
    QCOMPARE(nameOf(ErrorPtr(t->conn_make_dir(c, lit("/m/d"), 1))), QStringLiteral("AlreadyExists"));
    QVERIFY(!ErrorPtr(t->conn_rename(c, lit("/m/file"), lit("/m/d/moved"), 0)));
    QCOMPARE(f->exists(lit("/m/d/moved")), 1);
    QVERIFY(!ErrorPtr(t->conn_make_symlink(c, lit("d/moved"), lit("/m/link"))));
    nvb_blob *target = nullptr;
    QVERIFY(!ErrorPtr(t->conn_read_link(c, lit("/m/link"), &target)));
    QCOMPARE(toBytes(Owned<nvb_blob>(target)->data), QByteArray("d/moved"));
    QVERIFY(!ErrorPtr(t->conn_stat(c, lit("/m/link"), 0, &raw)));
    QCOMPARE(Owned<nvb_entry>(raw)->type, uint8_t(3));
    QVERIFY(!ErrorPtr(t->conn_make_hardlink(c, lit("/m/d/moved"), lit("/m/hard"))));
    QVERIFY(!ErrorPtr(t->conn_copy(c, lit("/m/d"), lit("/m/copy"), 1, 0)));
    QCOMPARE(f->exists(lit("/m/copy/moved")), 1);
    const nvb_attributes attributes { 0600, 1, 0, 1000, 0 };
    QVERIFY(!ErrorPtr(t->conn_set_attributes(c, lit("/m/hard"), &attributes)));
    QCOMPARE(f->node_mode(lit("/m/hard")), 0600);
    QVERIFY(!ErrorPtr(t->conn_stat(c, lit("/m/hard"), 1, &raw)));
    QCOMPARE(Owned<nvb_entry>(raw)->mtime_ms, int64_t(1000));

    nvb_blob *digest = nullptr;
    QVERIFY(!ErrorPtr(t->conn_checksum(c, lit("/m/hard"), lit("sha256"), &digest)));
    QCOMPARE(toBytes(Owned<nvb_blob>(digest)->data), QCryptographicHash::hash("abc", QCryptographicHash::Sha256));
    nvb_space space {};
    QVERIFY(!ErrorPtr(t->conn_space_info(c, lit("/m"), &space)));
    QCOMPARE(space.free_bytes, int64_t(1) << 40);
    nvb_capabilities *caps = nullptr;
    QVERIFY(!ErrorPtr(t->conn_capabilities(c, &caps)));
    const Owned<nvb_capabilities> owned(caps);
    QStringList flags;
    for (size_t i = 0; i < caps->n_flags; ++i)
        flags << QString::fromUtf8(toBytes(caps->flags[i]));
    QVERIFY(flags.contains(QStringLiteral("Symlinks")));
    QCOMPARE(caps->n_checksum_algorithms, size_t(2));
    QCOMPARE(caps->max_name_bytes, int64_t(255));

    QVERIFY(!ErrorPtr(t->conn_remove_file(c, lit("/m/hard"))));
    QCOMPARE(nameOf(ErrorPtr(t->conn_remove_dir(c, lit("/m/d")))), QStringLiteral("DirectoryNotEmpty"));
    QVERIFY(!ErrorPtr(t->conn_remove_file(c, lit("/m/d/moved"))));
    QVERIFY(!ErrorPtr(t->conn_remove_dir(c, lit("/m/d"))));
    QCOMPARE(f->exists(lit("/m/d")), 0);
}

void tst_BridgeFfi::handlesReadEof()
{
    f->add_file(lit("/h"), lit("0123456789"));
    ConnPtr conn = connected();
    QVERIFY(conn);
    nvb_handle *h = nullptr;
    int64_t size = 0;
    QVERIFY(!ErrorPtr(t->conn_open_read(conn.get(), lit("/h"), &h, &size)));
    QCOMPARE(size, int64_t(10));
    uint8_t buf[8] = {};
    size_t len = 99;
    QVERIFY(!ErrorPtr(t->handle_read(h, 2, buf, 4, &len)));
    QCOMPARE(len, size_t(4));
    QCOMPARE(QByteArray(reinterpret_cast<const char *>(buf), 4), QByteArray("2345"));
    QVERIFY(!ErrorPtr(t->handle_read(h, 7, buf, 8, &len)));
    QCOMPARE(len, size_t(3));
    QVERIFY(!ErrorPtr(t->handle_read(h, 40, buf, 8, &len)));
    QCOMPARE(len, size_t(0));
    t->handle_read_ahead(h, 0, 10);
    QVERIFY(!ErrorPtr(t->handle_close(h)));
    QCOMPARE(logCount("close:h"), 1);
    nvb_handle *missing = nullptr;
    QCOMPARE(nameOf(ErrorPtr(t->conn_open_read(conn.get(), lit("/nope"), &missing, &size))),
             QStringLiteral("NotFound"));
    QVERIFY(!missing);
}

void tst_BridgeFfi::uploadDownloadViaIo()
{
    ConnPtr conn = connected();
    QVERIFY(conn);
    const QByteArray data = pattern(200000);

    Memory source;
    source.data = data;
    const nvb_io in = source.io(true);
    nvb_upload_opts opts { NVB_DISPOSITION_CREATE_NEW, -1, 0, data.size(), 1, 5000 };
    Progressed progressed;
    const nvb_progress progress = progressed.progress();
    QVERIFY(!ErrorPtr(t->conn_upload(conn.get(), lit("/up"), &opts, &in, &progress)));
    const Owned<nvb_blob> stored(f->file_data(lit("/up")));
    QVERIFY(stored);
    QCOMPARE(toBytes(stored->data), data);
    QVERIFY(!progressed.updates.isEmpty());
    QCOMPARE(progressed.updates.last().first, qint64(data.size()));
    nvb_entry *raw = nullptr;
    QVERIFY(!ErrorPtr(t->conn_stat(conn.get(), lit("/up"), 1, &raw)));
    QCOMPARE(Owned<nvb_entry>(raw)->mtime_ms, int64_t(5000));

    Memory sink;
    sink.maxWrite = 1000;
    const nvb_io out = sink.io(false);
    QVERIFY(!ErrorPtr(t->conn_download(conn.get(), lit("/up"), 100, 70000, &out, nullptr)));
    QCOMPARE(sink.data, data.mid(100, 70000));
    QVERIFY(sink.writes >= 70);

    Memory failing;
    failing.failWrites = true;
    const nvb_io broken = failing.io(false);
    QVERIFY(ErrorPtr(t->conn_download(conn.get(), lit("/up"), 0, -1, &broken, nullptr)));

    Memory again;
    again.data = data;
    const nvb_io in2 = again.io(true);
    Progressed stopping;
    stopping.cancelAfter = 1;
    const nvb_progress stop = stopping.progress();
    opts.disposition = NVB_DISPOSITION_TRUNCATE;
    QCOMPARE(nameOf(ErrorPtr(t->conn_upload(conn.get(), lit("/up"), &opts, &in2, &stop))),
             QStringLiteral("Canceled"));
}

void tst_BridgeFfi::replaceComparesEveryPartOfTheVersion()
{
    f->add_file(lit("/doc"), lit("old"));
    ConnPtr conn = connected();
    QVERIFY(conn);
    nvb_entry *raw = nullptr;
    QVERIFY(!ErrorPtr(t->conn_stat(conn.get(), lit("/doc"), 1, &raw)));
    const int64_t mtime = Owned<nvb_entry>(raw)->mtime_ms;
    const nvb_upload_opts opts { NVB_DISPOSITION_TRUNCATE, -1, 0, 5, 1, 5000 };
    const auto replace = [&conn, &opts](const nvb_version *known, nvb_entry **out) {
        Memory source;
        source.data = "newer";
        const nvb_io in = source.io(true);
        return nameOf(ErrorPtr(t->conn_replace(conn.get(), lit("/doc"), &opts, known, &in, nullptr, out)));
    };
    const QString changed = QStringLiteral("TargetChanged");
    const nvb_version none { {}, 0, 0, -1 };
    const nvb_version etag { lit("other"), 1, mtime, 3 };
    const nvb_version time { {}, 1, mtime + 1, 3 };
    const nvb_version size { {}, 1, mtime, 4 };
    const nvb_version same { {}, 1, mtime, 3 };
    QCOMPARE(replace(nullptr, nullptr), QStringLiteral("Internal"));
    QCOMPARE(replace(&none, nullptr), QStringLiteral("Internal"));
    for (const nvb_version *other : { &etag, &time, &size }) {
        raw = reinterpret_cast<nvb_entry *>(&raw);
        QCOMPARE(replace(other, &raw), changed);
        QVERIFY(!raw);
    }
    QCOMPARE(replace(&same, &raw), QString());
    const Owned<nvb_entry> written(raw);
    QVERIFY(written);
    QCOMPARE(written->size, int64_t(5));
    QCOMPARE(written->mtime_ms, int64_t(5000));
    const Owned<nvb_blob> stored(f->file_data(lit("/doc")));
    QCOMPARE(toBytes(stored->data), QByteArray("newer"));
}

void tst_BridgeFfi::cancelFromOtherThreadDuringList()
{
    for (int i = 0; i < 40; ++i)
        f->add_file(bytes("/slow/f" + QByteArray::number(i)), lit("x"));
    ConnPtr conn = connected();
    QVERIFY(conn);
    f->set_chunk_delay_ms(100);
    ListSink sink;
    std::atomic<int> seen { 0 };
    sink.onBatch = [&seen]() { ++seen; };
    QElapsedTimer sinceCancel;
    std::thread canceler([&conn, &seen, &sinceCancel]() {
        TestWait::waitUntil([&seen]() { return seen.load() >= 3; });
        sinceCancel.start();
        t->conn_cancel(conn.get());
    });
    const ErrorPtr error(t->conn_list(conn.get(), lit("/slow"), 1, ListSink::call, &sink));
    const qint64 elapsed = sinceCancel.elapsed();
    canceler.join();
    QCOMPARE(nameOf(error), QStringLiteral("Canceled"));
    QVERIFY2(elapsed < 2000, qPrintable(QString::number(elapsed)));
    QVERIFY(sink.batches.size() < 40);
    t->conn_reset_cancel(conn.get());
    f->set_chunk_delay_ms(0);
    ListSink after;
    QVERIFY(!ErrorPtr(t->conn_list(conn.get(), lit("/slow"), 64, ListSink::call, &after)));
    QCOMPARE(after.batches.size(), 1);
}

void tst_BridgeFfi::copyAcrossTwoConns()
{
    const QByteArray data = pattern(300000);
    f->add_file(lit("/src/big"), bytes(data));
    f->add_file(lit("/src/tree/a"), lit("a"));
    f->add_dir(lit("/dst"), -1);
    ConnPtr source = connected();
    ConnPtr destination = connected();
    QVERIFY(source && destination);
    Progressed progressed;
    const nvb_progress progress = progressed.progress();
    const nvb_copy_opts once { 0, 0, 0 };
    const nvb_copy_opts replacing { 0, 1, 0 };
    const nvb_copy_opts tree { 1, 0, 0 };
    const ErrorPtr copied(t->copy_across(source.get(), lit("/src/big"), destination.get(), lit("/dst/big"), &once,
                                         &progress));
    QVERIFY2(!copied, qPrintable(nameOf(copied)));
    QCOMPARE(toBytes(Owned<nvb_blob>(f->file_data(lit("/dst/big")))->data), data);
    QVERIFY(!progressed.updates.isEmpty());
    QCOMPARE(nameOf(ErrorPtr(t->copy_across(source.get(), lit("/src/big"), destination.get(), lit("/dst/big"),
                                            nullptr, nullptr))),
             QStringLiteral("AlreadyExists"));
    QVERIFY(!ErrorPtr(t->copy_across(source.get(), lit("/src/big"), destination.get(), lit("/dst/big"), &replacing,
                                     nullptr)));
    QVERIFY(!ErrorPtr(t->copy_across(source.get(), lit("/src/tree"), destination.get(), lit("/dst/tree"), &tree,
                                     nullptr)));
    QCOMPARE(f->exists(lit("/dst/tree/a")), 1);
}

namespace {

QMap<QString, QString> optionsOf(const nvb_params &params)
{
    QMap<QString, QString> options;
    for (size_t i = 0; i < params.n_options; ++i) {
        const nvb_kv &kv = params.options[i];
        if (kv.value.kind == NVB_VALUE_STRING)
            options.insert(QString::fromUtf8(toBytes(kv.key)), QString::fromUtf8(toBytes(kv.value.bytes)));
    }
    return options;
}

}

void tst_BridgeFfi::urlParseFormat()
{
    nvb_url *raw = nullptr;
    QVERIFY(!ErrorPtr(t->url_parse(lit("sftp://alice@host.example:2222/home/a%FFb"), &raw)));
    Owned<nvb_url> url(raw);
    QCOMPARE(toBytes(url->params.provider), QByteArray("sftp"));
    QCOMPARE(toBytes(url->params.host), QByteArray("host.example"));
    QCOMPARE(url->params.port, 2222);
    QCOMPARE(toBytes(url->params.username), QByteArray("alice"));
    QCOMPARE(toBytes(url->path), QByteArray("/home/a\xff" "b"));
    QCOMPARE(url->params.connect_timeout_ms, 15000);

    nvb_blob *formatted = nullptr;
    QVERIFY(!ErrorPtr(t->url_format(&url->params, url->path, &formatted)));
    QCOMPARE(toBytes(Owned<nvb_blob>(formatted)->data), QByteArray("sftp://alice@host.example:2222/home/a%FFb"));

    nvb_url *none = reinterpret_cast<nvb_url *>(0x1);
    QCOMPARE(nameOf(ErrorPtr(t->url_parse(lit("sftp://alice:pw@host/"), &none))), QStringLiteral("SecurityPolicy"));
    QVERIFY(!none);
    QVERIFY(!ErrorPtr(t->url_parse(lit("sftp://xn--bcher-kva.de/x"), &raw)));
    url.reset(raw);
    QCOMPARE(QString::fromUtf8(toBytes(url->params.host)), QString::fromUtf8("b\xC3\xBC" "cher.de"));
    QVERIFY(!ErrorPtr(t->url_parse(lit("smb://nas/share/dir"), &raw)));
    url.reset(raw);
    QCOMPARE(optionsOf(url->params).value(QStringLiteral("share")), QStringLiteral("share"));
    QCOMPARE(toBytes(url->path), QByteArray("/dir"));
    QVERIFY(!ErrorPtr(t->url_format(&url->params, url->path, &formatted)));
    QCOMPARE(toBytes(Owned<nvb_blob>(formatted)->data), QByteArray("smb://nas/share/dir"));
    QVERIFY(!ErrorPtr(t->url_parse(lit("file:///tmp/x"), &raw)));
    url.reset(raw);
    QCOMPARE(toBytes(url->params.provider), QByteArray("local"));
    QCOMPARE(nameOf(ErrorPtr(t->url_parse(lit("gopher://h/"), &raw))), QStringLiteral("Unsupported"));

    nvb_params unknown {};
    unknown.provider = lit("fake");
    QCOMPARE(nameOf(ErrorPtr(t->url_format(&unknown, lit("/"), &formatted))), QStringLiteral("Unsupported"));
    QVERIFY(!formatted);
}

void tst_BridgeFfi::accessRequestSpeaksTheSystemLanguage_data()
{
    QTest::addColumn<QLocale>("locale");
    QTest::addColumn<QString>("heading");
    QTest::addColumn<QString>("summary");
    QTest::addColumn<QString>("body");

    QTest::newRow("German in Austria") << QLocale(QLocale::German, QLocale::Austria) << QStringLiteral("App-Zugriff")
                                       << QStringLiteral("Lautta möchte deine Konten verwenden")
                                       << QStringLiteral("Tippe, um auszuwählen, worauf die App zugreifen darf");
    QTest::newRow("Swedish in Finland") << QLocale(QLocale::Swedish, QLocale::Finland) << QStringLiteral("Appåtkomst")
                                        << QStringLiteral("Lautta vill använda dina konton")
                                        << QStringLiteral("Tryck för att välja vad appen ska ha åtkomst till");
    QTest::newRow("English") << QLocale(QLocale::English, QLocale::UnitedKingdom) << QStringLiteral("App access")
                             << QStringLiteral("Lautta wants to use your accounts")
                             << QStringLiteral("Tap to choose what it can access");
    QTest::newRow("language without catalogue") << QLocale(QLocale::Japanese) << QStringLiteral("App access")
                                                << QStringLiteral("Lautta wants to use your accounts")
                                                << QStringLiteral("Tap to choose what it can access");
}

void tst_BridgeFfi::accessRequestSpeaksTheSystemLanguage()
{
    QFETCH(QLocale, locale);
    const AccessTexts texts = accessTexts(locale, lit(NETVFS_TEST_TRANSLATIONS), "Lautta");
    QTEST(texts.heading, "heading");
    QTEST(texts.summary, "summary");
    QTEST(texts.body, "body");
}

void tst_BridgeFfi::accessRequestMissingFromLanguageShowsInEnglish()
{
    QTemporaryDir dir;
    QVERIFY(dir.isValid());
    const QString built = QStringLiteral(NETVFS_TEST_TRANSLATIONS "/");
    QVERIFY(QFile::copy(built + QStringLiteral("netvfs_eng_en.qm"), dir.filePath(QStringLiteral("netvfs_eng_en.qm"))));
    const QByteArray path = dir.path().toLocal8Bit();
    QCOMPARE(accessTexts(QLocale(QLocale::German), bytes(path), "Lautta").summary,
             QStringLiteral("Lautta wants to use your accounts"));
}

void tst_BridgeFfi::accessRequestKeepsTheAppName()
{
    const AccessTexts texts = accessTexts(QLocale(QLocale::English), lit(NETVFS_TEST_TRANSLATIONS), "Käsi %1 & %2");
    QCOMPARE(texts.summary, QStringLiteral("Käsi %1 & %2 wants to use your accounts"));
}

void tst_BridgeFfi::errorBlockContents()
{
    NetVfs::Test::FakeServer *server = NetVfs::Test::FakeServer::instance();
    ConnPtr conn = connected();
    QVERIFY(conn);
    {
        QMutexLocker lock(&server->mutex);
        server->failOps.insert(QStringLiteral("stat"),
                               NetVfs::Result(NetVfs::Error::RateLimited, QStringLiteral("slow döwn"),
                                              QStringLiteral("HTTP 429"), 1500));
    }
    nvb_entry *entry = reinterpret_cast<nvb_entry *>(0x1);
    const ErrorPtr error(t->conn_stat(conn.get(), lit("/x"), 1, &entry));
    QVERIFY(error);
    QVERIFY(!entry);
    QCOMPARE(toBytes(error->name), QByteArray("RateLimited"));
    QCOMPARE(QString::fromUtf8(toBytes(error->message)), QStringLiteral("slow döwn"));
    QCOMPARE(toBytes(error->detail), QByteArray("HTTP 429"));
    QCOMPARE(error->retry_after_ms, int64_t(1500));
    QVERIFY(insideBlock(error.get(), error->name));
    QVERIFY(insideBlock(error.get(), error->message));
    QVERIFY(insideBlock(error.get(), error->detail));

    f->add_file(lit("/e"), lit("e"));
    nvb_capabilities *caps = nullptr;
    QVERIFY(!ErrorPtr(t->conn_capabilities(conn.get(), &caps)));
    const Owned<nvb_capabilities> owned(caps);
    QVERIFY(caps->n_flags > 0);
    for (size_t i = 0; i < caps->n_flags; ++i)
        QVERIFY(insideBlock(caps, caps->flags[i]));
    QVERIFY(insideBlock(caps, nvb_bytes { reinterpret_cast<const uint8_t *>(caps->flags),
                                          caps->n_flags * sizeof(nvb_bytes) }));
    nvb_url *url = nullptr;
    QVERIFY(!ErrorPtr(t->url_parse(lit("smb://nas/share/dir"), &url)));
    const Owned<nvb_url> ownedUrl(url);
    QCOMPARE(url->params.n_options, size_t(1));
    for (size_t i = 0; i < url->params.n_options; ++i) {
        QVERIFY(insideBlock(url, url->params.options[i].key));
        QVERIFY(insideBlock(url, url->params.options[i].value.bytes));
    }
    QVERIFY(insideBlock(url, url->path));
    QCOMPARE(optionsOf(url->params).value(QStringLiteral("share")), QStringLiteral("share"));
}

void tst_BridgeFfi::mapValuesNotCarried()
{
    using namespace NetVfs::Ffi;
    const auto packed = [](const QVariantMap &map) {
        return Owned<nvb_params>(pack<nvb_params>([&map](auto &arena, nvb_params *out) {
            out->options = fillMap(arena, map, &out->n_options);
        }));
    };
    QVariantMap map;
    map.insert(QStringLiteral("a"), 1.5);
    map.insert(QStringLiteral("b"), QStringLiteral("x"));
    map.insert(QStringLiteral("c"), QVariant::fromValue(QPoint(1, 2)));
    map.insert(QStringLiteral("d"), 7);
    const Owned<nvb_params> mixed = packed(map);
    QCOMPARE(mixed->n_options, size_t(2));
    QCOMPARE(toBytes(mixed->options[0].key), QByteArray("b"));
    QCOMPARE(mixed->options[0].value.kind, uint32_t(NVB_VALUE_STRING));
    QCOMPARE(toBytes(mixed->options[0].value.bytes), QByteArray("x"));
    QCOMPARE(toBytes(mixed->options[1].key), QByteArray("d"));
    QCOMPARE(mixed->options[1].value.kind, uint32_t(NVB_VALUE_INT));
    QCOMPARE(mixed->options[1].value.number, int64_t(7));
    QVERIFY(insideBlock(mixed.get(), nvb_bytes { reinterpret_cast<const uint8_t *>(mixed->options),
                                                 mixed->n_options * sizeof(nvb_kv) }));
    for (size_t i = 0; i < mixed->n_options; ++i)
        QVERIFY(insideBlock(mixed.get(), mixed->options[i].key));

    map.remove(QStringLiteral("b"));
    map.remove(QStringLiteral("d"));
    for (const QVariantMap &none : { map, QVariantMap() }) {
        const Owned<nvb_params> empty = packed(none);
        QCOMPARE(empty->n_options, size_t(0));
        QVERIFY(empty->options);
        QVERIFY(insideBlock(empty.get(), nvb_bytes { reinterpret_cast<const uint8_t *>(empty->options), 0 }));
        HoldArena arena;
        size_t count = 99;
        QVERIFY(fillMap(arena, none, &count));
        QCOMPARE(count, size_t(0));
    }
}

void tst_BridgeFfi::exceptionsBecomeInternal()
{
    f->add_file(lit("/x/a"), lit("a"));
    ConnPtr conn = connected();
    QVERIFY(conn);
    const nvb_list_sink_fn throwing = [](void *, const nvb_entry *, size_t) -> int {
        throw std::runtime_error("sink failed");
    };
    const ErrorPtr error(t->conn_list(conn.get(), lit("/x"), 8, throwing, nullptr));
    QCOMPARE(nameOf(error), QStringLiteral("Internal"));
    QVERIFY(toBytes(error->message).contains("sink failed"));
    const nvb_walk_visit_fn notStd = [](void *, nvb_bytes, const nvb_entry *) -> int { throw 42; };
    const nvb_walk_opts opts { -1, 0, 0, 0 };
    QCOMPARE(nameOf(ErrorPtr(t->walk(conn.get(), lit("/x"), &opts, notStd, nullptr))), QStringLiteral("Internal"));
    nvb_entry *entry = nullptr;
    QCOMPARE(nameOf(ErrorPtr(t->conn_stat(nullptr, lit("/x"), 1, &entry))), QStringLiteral("Internal"));
    QCOMPARE(nameOf(ErrorPtr(t->conn_list(conn.get(), lit("/x"), 8, nullptr, nullptr))),
             QStringLiteral("Internal"));
    ListSink sink;
    QVERIFY(!ErrorPtr(t->conn_list(conn.get(), lit("/x"), 8, ListSink::call, &sink)));
}

namespace {

struct Nearby {
    int calls = 0;
    QStringList servers;

    static void changed(void *ctx, const nvb_nearby *items, size_t n)
    {
        auto *self = static_cast<Nearby *>(ctx);
        ++self->calls;
        self->servers.clear();
        for (size_t i = 0; i < n; ++i) {
            self->servers << QString::fromUtf8(toBytes(items[i].provider) + '|' + toBytes(items[i].host) + '|'
                                               + QByteArray::number(items[i].port) + '|' + toBytes(items[i].addresses));
        }
    }
};

void announce(NetVfs::Dns::Message *message, const QByteArray &type)
{
    using namespace NetVfs;
    Dns::Record pointer;
    pointer.name = type + ".local";
    pointer.type = Dns::TypePtr;
    pointer.ttl = 120;
    pointer.target = "nvbtest." + pointer.name;
    Dns::Record service;
    service.name = pointer.target;
    service.type = Dns::TypeSrv;
    service.ttl = 120;
    service.port = 22;
    service.target = "nvbtest.local";
    message->answers << pointer << service;
}

}

void tst_BridgeFfi::discoveryStartStopFree()
{
    Nearby nearby;
    const nvb_discovery_hooks hooks { &nearby, Nearby::changed };
    nvb_discovery *d = t->discovery_new(&hooks);
    QVERIFY(d);
    const int32_t open = t->discovery_set_running(d, 1);
    QVERIFY(open == 0 || open == 1);
    QCOMPARE(t->discovery_set_running(d, 1), open);
    QCoreApplication::processEvents(QEventLoop::AllEvents, 50);
    QCOMPARE(t->discovery_set_running(d, 0), 0);
    QCOMPARE(t->discovery_set_running(d, 0), 0);
    QCOMPARE(t->discovery_set_running(d, 1), open);
    t->discovery_free(d);
    const int calls = nearby.calls;
    QVERIFY(TestWait::stillAfter(100, [&nearby, calls]() { return nearby.calls == calls; }));
}

void tst_BridgeFfi::aServerAnnouncedTwiceIsReportedOnceWithItsAddresses()
{
    using namespace NetVfs;
    Dns::Message message;
    message.flags = Dns::FlagResponse;
    announce(&message, "_ssh._tcp");
    announce(&message, "_sftp-ssh._tcp");
    for (const char *address : { "192.0.2.10", "192.0.2.11" }) {
        Dns::Record record;
        record.name = "nvbtest.local";
        record.type = Dns::TypeA;
        record.ttl = 120;
        record.address = QHostAddress(QString::fromLatin1(address));
        message.answers << record;
    }
    const QByteArray packet = Dns::encode(message);
    QVERIFY(!packet.isEmpty());

    MulticastTransport network;
    bool heard = false;
    connect(&network, &DiscoveryTransport::datagramReceived, this,
            [&heard, &packet](const QByteArray &data, const QHostAddress &) { heard = heard || data == packet; });
    if (network.open())
        network.send(packet);
    if (!TestWait::pumpUntil([&heard]() { return heard; }, 5000))
        QSKIP("This computer has no network that carries multicast");

    qputenv("NETVFS_RS_LIB", NETVFS_TEST_RS_LIB);
    Nearby nearby;
    const nvb_discovery_hooks hooks { &nearby, Nearby::changed };
    nvb_discovery *d = t->discovery_new(&hooks);
    QCOMPARE(t->discovery_set_running(d, 1), 1);
    network.send(packet);
    const auto ours = [&nearby]() { return nearby.servers.filter(QStringLiteral("nvbtest")); };
    const bool found = TestWait::pumpUntil([&ours]() { return ours().join(QString()).contains(QStringLiteral("192")); });
    t->discovery_free(d);
    QVERIFY(found);
    QCOMPARE(ours(), QStringList(QStringLiteral("sftp|nvbtest.local|22|192.0.2.10 192.0.2.11")));
}

namespace {

struct Posted {
    std::atomic<int> runs { 0 };
    QThread *thread = nullptr;
    int32_t quitWith = -1;

    static void fn(void *ctx)
    {
        auto *self = static_cast<Posted *>(ctx);
        self->thread = QThread::currentThread();
        ++self->runs;
        if (self->quitWith >= 0)
            t->quit(self->quitWith);
    }
};

}

void tst_BridgeFfi::postAndQuit()
{
    QCOMPARE(t->post(nullptr, nullptr), 0);
    Posted posted;
    posted.quitWith = 7;
    int32_t queued = -1;
    std::thread worker;
    QTimer::singleShot(0, [&worker, &posted, &queued]() {
        worker = std::thread([&posted, &queued]() {
            queued = t->post(Posted::fn, &posted);
            if (queued != 1)
                t->quit(-1);
        });
    });
    const int32_t exitCode = t->run();
    worker.join();
    QCOMPARE(exitCode, 7);
    QCOMPARE(queued, 1);
    QCOMPARE(posted.runs.load(), 1);
    QCOMPARE(posted.thread, QThread::currentThread());

    Posted late;
    QCOMPARE(t->post(Posted::fn, &late), 0);

    t->quit(5);
    QCOMPARE(t->run(), 5);
    QCOMPARE(late.runs.load(), 0);
    Posted first;
    first.quitWith = 3;
    QCOMPARE(t->post(Posted::fn, &first), 0);
}

int main(int argc, char **argv)
{
    ffiLibrary = dlopen(NETVFS_TEST_FFI_LIB, RTLD_NOW | RTLD_LOCAL);
    void *fakeLibrary = dlopen(NETVFS_TEST_FFI_FAKE_LIB, RTLD_NOW | RTLD_LOCAL);
    if (!ffiLibrary || !fakeLibrary) {
        qCritical("Cannot load the libraries: %s", dlerror());
        return 1;
    }
    const auto getTable = reinterpret_cast<nvb_ffi_get_fn>(dlsym(ffiLibrary, NVB_FFI_ENTRY));
    const auto getFake = reinterpret_cast<nvb_fake_get_fn>(dlsym(fakeLibrary, NVB_FAKE_ENTRY));
    if (!getTable || !getFake)
        return 1;
    t = getTable();
    f = getFake();
    qputenv("NETVFS_BACKEND_PATH", NETVFS_TEST_FAKE_BACKEND_DIR);
    if (t->init(lit("tst_bridgeffi")) != 0)
        return 1;
    int rc = 0;
    {
        tst_BridgeFfi test;
        rc = QTest::qExec(&test, argc, argv);
    }
    t->shutdown();
    return rc;
}

#include "tst_bridgeffi.moc"
