// SPDX-License-Identifier: LGPL-2.1-or-later
#ifndef NETVFS_TEST_MEMORYBACKEND_H
#define NETVFS_TEST_MEMORYBACKEND_H

#include "backend.h"

#include <atomic>
#include <functional>
#include <map>

class MemoryBackend : public NetVfs::Backend
{
public:
    struct Node {
        NetVfs::EntryType type = NetVfs::EntryType::File;
        QByteArray data;
        qint64 size = 0;
        quint64 hash = 0;
        QString target;
        QDateTime modified;
        qint64 generated = -1;
        qint32 mode = -1;
    };

    MemoryBackend();

    void addDir(const QString &path, qint32 mode = -1);
    void addFile(const QString &path, const QByteArray &data, qint32 mode = -1);
    void addGenerated(const QString &path, qint64 size);
    void addSymlink(const QString &path, const QString &target);
    void addSpecial(const QString &path);
    bool exists(const QString &path) const;
    Node node(const QString &path) const;
    QByteArray fileData(const QString &path) const;
    QStringList paths() const;
    static quint64 patternHash(qint64 size);
    static char patternByte(qint64 offset);
    static quint64 hashOf(const QByteArray &data);

    NetVfs::Capabilities caps;
    QStringList log;
    std::function<NetVfs::Result(const QString &op, const QString &path)> intercept;
    bool listSymlinksAsTargets = false;
    bool listSymlinksAsEither = false;
    QSet<QString> certainLinks;
    QStringList mayBeLinks;
    bool discardData = false;
    qint64 chunkSize = 16 * 1024;
    int chunkDelayUs = 0;
    qint64 failDownloadAfter = -1;
    qint64 failUploadAfter = -1;
    std::atomic<qint64> bytesWritten { 0 };
    std::atomic<qint64> bytesRead { 0 };

    using Backend::authenticate;
    using Backend::list;
    NetVfs::Result connect(const NetVfs::ConnectionParams &params, NetVfs::ServerIdentity *seen) override;
    NetVfs::Result authenticate(const NetVfs::Credentials &credentials, NetVfs::AuthPrompter *prompter) override;
    NetVfs::Capabilities capabilities() const override { return caps; }
    NetVfs::Result stat(const QString &path, NetVfs::Entry *out) override;
    NetVfs::Result lstat(const QString &path, NetVfs::Entry *out) override;
    NetVfs::Result list(const QString &dir, NetVfs::ListSink *sink, const NetVfs::ListOptions &options) override;
    NetVfs::Result makeDir(const QString &path, bool exclusive) override;
    NetVfs::Result removeFile(const QString &path) override;
    NetVfs::Result removeDir(const QString &path) override;
    NetVfs::Result removeTreeNative(const QString &path) override;
    NetVfs::Result rename(const QString &from, const QString &to, NetVfs::RenameMode mode) override;
    NetVfs::Result setAttributes(const QString &path, const NetVfs::AttributeChanges &changes) override;
    NetVfs::Result readLink(const QString &path, QString *target) override;
    NetVfs::Result upload(QIODevice *source, const QString &path, const NetVfs::UploadOptions &options,
                          NetVfs::Progress *progress) override;
    NetVfs::Result download(const QString &path, QIODevice *sink, const NetVfs::DownloadOptions &options,
                            NetVfs::Progress *progress) override;
    NetVfs::Result keepAlive() override { return NetVfs::Result::success(); }
    bool isAlive() override { return true; }
    void cancel() override { m_canceled = true; }
    void resetCancel() override { m_canceled = false; }
    void disconnect() override {}

private:
    NetVfs::Result begin(const char *op, const QString &path, QString *key);
    NetVfs::Result resolve(const QString &key, bool followLast, QString *out, int hops = 0) const;
    NetVfs::Entry entryFor(const QString &name, const Node &node) const;
    NetVfs::Result find(const char *op, const QString &path, bool followLast, QString *key, Node **node);
    bool isEmptyDir(const QString &key) const;
    NetVfs::Result checkWritable(const QString &key, const NetVfs::WriteOptions &options);

    std::map<QString, Node> m_nodes;
    std::atomic<bool> m_canceled { false };
};

#endif
