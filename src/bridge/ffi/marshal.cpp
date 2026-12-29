// SPDX-License-Identifier: LGPL-2.1-or-later
#include "marshal.h"

#include <climits>
#include <cstddef>
#include <stdexcept>

namespace NetVfs::Ffi {

static_assert(sizeof(void *) != 8
              || (sizeof(nvb_bytes) == 16
                  && alignof(nvb_bytes) == 8
                  && offsetof(nvb_bytes, ptr) == 0
                  && offsetof(nvb_bytes, len) == 8));
static_assert(sizeof(void *) != 8
              || (sizeof(nvb_error) == 56
                  && alignof(nvb_error) == 8
                  && offsetof(nvb_error, name) == 0
                  && offsetof(nvb_error, message) == 16
                  && offsetof(nvb_error, detail) == 32
                  && offsetof(nvb_error, retry_after_ms) == 48));
static_assert(sizeof(void *) != 8
              || (sizeof(nvb_blob) == 16
                  && alignof(nvb_blob) == 8
                  && offsetof(nvb_blob, data) == 0));
static_assert(sizeof(void *) != 8
              || (sizeof(nvb_value) == 48
                  && alignof(nvb_value) == 8
                  && offsetof(nvb_value, kind) == 0
                  && offsetof(nvb_value, number) == 8
                  && offsetof(nvb_value, bytes) == 16
                  && offsetof(nvb_value, items) == 32
                  && offsetof(nvb_value, n_items) == 40));
static_assert(sizeof(void *) != 8
              || (sizeof(nvb_kv) == 64
                  && alignof(nvb_kv) == 8
                  && offsetof(nvb_kv, key) == 0
                  && offsetof(nvb_kv, value) == 16));
static_assert(sizeof(void *) != 8
              || (sizeof(nvb_params) == 80
                  && alignof(nvb_params) == 8
                  && offsetof(nvb_params, provider) == 0
                  && offsetof(nvb_params, host) == 16
                  && offsetof(nvb_params, port) == 32
                  && offsetof(nvb_params, username) == 40
                  && offsetof(nvb_params, options) == 56
                  && offsetof(nvb_params, n_options) == 64
                  && offsetof(nvb_params, connect_timeout_ms) == 72
                  && offsetof(nvb_params, request_timeout_ms) == 76));
static_assert(sizeof(void *) != 8
              || (sizeof(nvb_url) == 96
                  && alignof(nvb_url) == 8
                  && offsetof(nvb_url, params) == 0
                  && offsetof(nvb_url, path) == 80));
static_assert(sizeof(void *) != 8
              || (sizeof(nvb_entry) == 136
                  && alignof(nvb_entry) == 8
                  && offsetof(nvb_entry, name) == 0
                  && offsetof(nvb_entry, type) == 16
                  && offsetof(nvb_entry, target_type) == 17
                  && offsetof(nvb_entry, flags) == 18
                  && offsetof(nvb_entry, mode) == 20
                  && offsetof(nvb_entry, size) == 24
                  && offsetof(nvb_entry, mtime_ms) == 32
                  && offsetof(nvb_entry, ctime_ms) == 40
                  && offsetof(nvb_entry, atime_ms) == 48
                  && offsetof(nvb_entry, uid) == 56
                  && offsetof(nvb_entry, gid) == 64
                  && offsetof(nvb_entry, owner) == 72
                  && offsetof(nvb_entry, group) == 88
                  && offsetof(nvb_entry, etag) == 104
                  && offsetof(nvb_entry, content_type) == 120));
static_assert(sizeof(void *) != 8
              || (sizeof(nvb_capabilities) == 40
                  && alignof(nvb_capabilities) == 8
                  && offsetof(nvb_capabilities, flags) == 0
                  && offsetof(nvb_capabilities, n_flags) == 8
                  && offsetof(nvb_capabilities, checksum_algorithms) == 16
                  && offsetof(nvb_capabilities, n_checksum_algorithms) == 24
                  && offsetof(nvb_capabilities, max_name_bytes) == 32));
static_assert(sizeof(void *) != 8
              || (sizeof(nvb_space) == 24
                  && alignof(nvb_space) == 8
                  && offsetof(nvb_space, free_bytes) == 0
                  && offsetof(nvb_space, total_bytes) == 8
                  && offsetof(nvb_space, used_bytes) == 16));
static_assert(sizeof(void *) != 8
              || (sizeof(nvb_attributes) == 24
                  && alignof(nvb_attributes) == 8
                  && offsetof(nvb_attributes, mode) == 0
                  && offsetof(nvb_attributes, has_mtime) == 4
                  && offsetof(nvb_attributes, has_atime) == 5
                  && offsetof(nvb_attributes, mtime_ms) == 8
                  && offsetof(nvb_attributes, atime_ms) == 16));
static_assert(sizeof(void *) != 8
              || (sizeof(nvb_identity) == 112
                  && alignof(nvb_identity) == 8
                  && offsetof(nvb_identity, kind) == 0
                  && offsetof(nvb_identity, algorithm) == 8
                  && offsetof(nvb_identity, public_key) == 24
                  && offsetof(nvb_identity, fingerprint) == 40
                  && offsetof(nvb_identity, pin) == 56
                  && offsetof(nvb_identity, cert_name) == 72
                  && offsetof(nvb_identity, cert_sha256) == 88
                  && offsetof(nvb_identity, cert_expires_ms) == 104));
static_assert(sizeof(void *) != 8
              || (sizeof(nvb_secret) == 48
                  && alignof(nvb_secret) == 8
                  && offsetof(nvb_secret, source) == 0
                  && offsetof(nvb_secret, user) == 8
                  && offsetof(nvb_secret, secret) == 24
                  && offsetof(nvb_secret, credentials_id) == 40
                  && offsetof(nvb_secret, secret_optional) == 44));
static_assert(sizeof(void *) != 8
              || (sizeof(nvb_prompt) == 24
                  && alignof(nvb_prompt) == 8
                  && offsetof(nvb_prompt, text) == 0
                  && offsetof(nvb_prompt, echo) == 16));
static_assert(sizeof(void *) != 8
              || (sizeof(nvb_establish_hooks) == 24
                  && alignof(nvb_establish_hooks) == 8
                  && offsetof(nvb_establish_hooks, ctx) == 0
                  && offsetof(nvb_establish_hooks, identity) == 8
                  && offsetof(nvb_establish_hooks, prompt) == 16));
static_assert(sizeof(void *) != 8
              || (sizeof(nvb_walk_opts) == 8
                  && alignof(nvb_walk_opts) == 4
                  && offsetof(nvb_walk_opts, max_depth) == 0
                  && offsetof(nvb_walk_opts, follow_symlinks) == 4
                  && offsetof(nvb_walk_opts, post_order) == 5
                  && offsetof(nvb_walk_opts, stop_on_list_error) == 6));
static_assert(sizeof(nvb_copy_opts) == 3
              && alignof(nvb_copy_opts) == 1
              && offsetof(nvb_copy_opts, recursive) == 0
              && offsetof(nvb_copy_opts, replace) == 1
              && offsetof(nvb_copy_opts, same_place) == 2);
static_assert(sizeof(void *) != 8
              || (sizeof(nvb_progress) == 24
                  && alignof(nvb_progress) == 8
                  && offsetof(nvb_progress, ctx) == 0
                  && offsetof(nvb_progress, update) == 8
                  && offsetof(nvb_progress, canceled) == 16));
static_assert(sizeof(void *) != 8
              || (sizeof(nvb_io) == 40
                  && alignof(nvb_io) == 8
                  && offsetof(nvb_io, ctx) == 0
                  && offsetof(nvb_io, sequential) == 8
                  && offsetof(nvb_io, size) == 16
                  && offsetof(nvb_io, read) == 24
                  && offsetof(nvb_io, write) == 32));
static_assert(sizeof(void *) != 8
              || (sizeof(nvb_upload_opts) == 56
                  && alignof(nvb_upload_opts) == 8
                  && offsetof(nvb_upload_opts, disposition) == 0
                  && offsetof(nvb_upload_opts, create_mode) == 4
                  && offsetof(nvb_upload_opts, resume_offset) == 8
                  && offsetof(nvb_upload_opts, expected_size) == 16
                  && offsetof(nvb_upload_opts, has_mtime) == 24
                  && offsetof(nvb_upload_opts, mtime_ms) == 32
                  && offsetof(nvb_upload_opts, if_etag) == 40));
static_assert(sizeof(void *) != 8
              || (sizeof(nvb_version) == 40
                  && alignof(nvb_version) == 8
                  && offsetof(nvb_version, etag) == 0
                  && offsetof(nvb_version, has_mtime) == 16
                  && offsetof(nvb_version, mtime_ms) == 24
                  && offsetof(nvb_version, size) == 32));
static_assert(sizeof(void *) != 8
              || (sizeof(nvb_nearby) == 72
                  && alignof(nvb_nearby) == 8
                  && offsetof(nvb_nearby, name) == 0
                  && offsetof(nvb_nearby, provider) == 16
                  && offsetof(nvb_nearby, host) == 32
                  && offsetof(nvb_nearby, addresses) == 48
                  && offsetof(nvb_nearby, port) == 64));
static_assert(sizeof(void *) != 8
              || (sizeof(nvb_discovery_hooks) == 16
                  && alignof(nvb_discovery_hooks) == 8
                  && offsetof(nvb_discovery_hooks, ctx) == 0
                  && offsetof(nvb_discovery_hooks, changed) == 8));
static_assert(sizeof(void *) != 8
              || (sizeof(nvb_access_request) == 48
                  && alignof(nvb_access_request) == 8
                  && offsetof(nvb_access_request, heading) == 0
                  && offsetof(nvb_access_request, summary) == 16
                  && offsetof(nvb_access_request, body) == 32));
static_assert(sizeof(void *) != 8
              || (sizeof(nvb_ffi) == 368
                  && alignof(nvb_ffi) == 8
                  && offsetof(nvb_ffi, init) == 0
                  && offsetof(nvb_ffi, run) == 8
                  && offsetof(nvb_ffi, quit) == 16
                  && offsetof(nvb_ffi, post) == 24
                  && offsetof(nvb_ffi, shutdown) == 32
                  && offsetof(nvb_ffi, free) == 40
                  && offsetof(nvb_ffi, provider_available) == 48
                  && offsetof(nvb_ffi, url_parse) == 56
                  && offsetof(nvb_ffi, url_format) == 64
                  && offsetof(nvb_ffi, conn_new) == 72
                  && offsetof(nvb_ffi, conn_free) == 80
                  && offsetof(nvb_ffi, conn_cancel) == 88
                  && offsetof(nvb_ffi, conn_reset_cancel) == 96
                  && offsetof(nvb_ffi, conn_establish) == 104
                  && offsetof(nvb_ffi, reply_set) == 112
                  && offsetof(nvb_ffi, conn_capabilities) == 120
                  && offsetof(nvb_ffi, conn_stat) == 128
                  && offsetof(nvb_ffi, conn_list) == 136
                  && offsetof(nvb_ffi, conn_read_link) == 144
                  && offsetof(nvb_ffi, conn_space_info) == 152
                  && offsetof(nvb_ffi, conn_checksum) == 160
                  && offsetof(nvb_ffi, conn_make_dir) == 168
                  && offsetof(nvb_ffi, conn_remove_file) == 176
                  && offsetof(nvb_ffi, conn_remove_dir) == 184
                  && offsetof(nvb_ffi, conn_rename) == 192
                  && offsetof(nvb_ffi, conn_set_attributes) == 200
                  && offsetof(nvb_ffi, conn_make_symlink) == 208
                  && offsetof(nvb_ffi, conn_make_hardlink) == 216
                  && offsetof(nvb_ffi, conn_copy) == 224
                  && offsetof(nvb_ffi, conn_open_read) == 232
                  && offsetof(nvb_ffi, handle_read) == 240
                  && offsetof(nvb_ffi, handle_read_ahead) == 248
                  && offsetof(nvb_ffi, handle_close) == 256
                  && offsetof(nvb_ffi, conn_upload) == 264
                  && offsetof(nvb_ffi, conn_download) == 272
                  && offsetof(nvb_ffi, remove_tree) == 280
                  && offsetof(nvb_ffi, walk) == 288
                  && offsetof(nvb_ffi, copy_across) == 296
                  && offsetof(nvb_ffi, discovery_new) == 304
                  && offsetof(nvb_ffi, discovery_set_running) == 312
                  && offsetof(nvb_ffi, discovery_free) == 320
                  && offsetof(nvb_ffi, conn_search) == 328
                  && offsetof(nvb_ffi, conn_alive) == 336
                  && offsetof(nvb_ffi, access_request) == 344
                  && offsetof(nvb_ffi, conn_keep_alive) == 352
                  && offsetof(nvb_ffi, conn_replace) == 360));

QByteArray toByteArray(nvb_bytes bytes)
{
    if (bytes.len > static_cast<size_t>(INT_MAX))
        throw std::length_error("byte string too long");
    if (bytes.len == 0)
        return QByteArray();
    return QByteArray(reinterpret_cast<const char *>(bytes.ptr), static_cast<int>(bytes.len));
}

QString toUtf8String(nvb_bytes bytes)
{
    return QString::fromUtf8(toByteArray(bytes));
}

QString toPath(nvb_bytes bytes)
{
    return Names::decode(toByteArray(bytes));
}

QDateTime fromMs(int64_t ms)
{
    return QDateTime::fromMSecsSinceEpoch(ms, Qt::UTC);
}

qint64 toMs(const QDateTime &time)
{
    return time.isValid() ? time.toMSecsSinceEpoch() : -1;
}

namespace {

QStringList toStringList(const nvb_value &value)
{
    QStringList list;
    for (size_t i = 0; i < value.n_items; ++i)
        list << toUtf8String(value.items[i]);
    return list;
}

bool toVariant(const nvb_value &value, QVariant *out)
{
    switch (value.kind) {
    case NVB_VALUE_STRING:
        *out = toUtf8String(value.bytes);
        return true;
    case NVB_VALUE_BOOL:
        *out = value.number != 0;
        return true;
    case NVB_VALUE_INT:
        *out = static_cast<qlonglong>(value.number);
        return true;
    case NVB_VALUE_BYTES:
        *out = toByteArray(value.bytes);
        return true;
    case NVB_VALUE_STRING_LIST:
        *out = toStringList(value);
        return true;
    default:
        return false;
    }
}

}
Result toParams(const nvb_params &in, ConnectionParams *out)
{
    ConnectionParams params;
    params.provider = toUtf8String(in.provider);
    params.host = toUtf8String(in.host);
    params.port = in.port;
    params.username = toUtf8String(in.username);
    params.connectTimeoutMs = in.connect_timeout_ms;
    params.requestTimeoutMs = in.request_timeout_ms;
    for (size_t i = 0; i < in.n_options; ++i) {
        QVariant value;
        if (!toVariant(in.options[i].value, &value))
            return Result(Error::ProtocolError, QStringLiteral("Unknown option value kind"));
        params.options.insert(toUtf8String(in.options[i].key), value);
    }
    *out = params;
    return Result::success();
}

uint32_t valueKind(const QVariant &value)
{
    switch (static_cast<int>(value.type())) {
    case QMetaType::QString:
    case QMetaType::QDateTime:
        return NVB_VALUE_STRING;
    case QMetaType::Bool:
        return NVB_VALUE_BOOL;
    case QMetaType::Int:
    case QMetaType::UInt:
    case QMetaType::LongLong:
    case QMetaType::ULongLong:
        return NVB_VALUE_INT;
    case QMetaType::QByteArray:
        return NVB_VALUE_BYTES;
    case QMetaType::QStringList:
        return NVB_VALUE_STRING_LIST;
    default:
        return 0;
    }
}

nvb_error *packError(const Result &result)
{
    if (result.ok())
        return nullptr;
    return pack<nvb_error>([&result](auto &arena, nvb_error *out) { fillError(arena, out, result); });
}

nvb_blob *packBlob(const QByteArray &data)
{
    return pack<nvb_blob>([&data](auto &arena, nvb_blob *out) { out->data = arena.bytes(data); });
}

nvb_entry *packEntry(const Entry &entry)
{
    return pack<nvb_entry>([&entry](auto &arena, nvb_entry *out) { fillEntry(arena, out, entry); });
}

namespace {

template <typename Arena>
const nvb_bytes *fillStrings(Arena &arena, const QStringList &strings, size_t *count)
{
    nvb_bytes *items = arena.template array<nvb_bytes>(static_cast<size_t>(strings.size()));
    for (int i = 0; i < strings.size(); ++i)
        items[i] = arena.bytes(strings.at(i).toUtf8());
    *count = static_cast<size_t>(strings.size());
    return items;
}

}
nvb_capabilities *packCapabilities(const Capabilities &capabilities)
{
    return pack<nvb_capabilities>([&capabilities](auto &arena, nvb_capabilities *out) {
        out->flags = fillStrings(arena, capabilities.names(), &out->n_flags);
        out->checksum_algorithms = fillStrings(arena, capabilities.checksumAlgorithms,
                                               &out->n_checksum_algorithms);
        out->max_name_bytes = capabilities.maxNameBytes;
    });
}

nvb_url *packUrl(const ConnectionParams &params, const QString &path)
{
    return pack<nvb_url>([&params, &path](auto &arena, nvb_url *out) {
        nvb_params &p = out->params;
        p.provider = arena.bytes(params.provider.toUtf8());
        p.host = arena.bytes(params.host.toUtf8());
        p.port = params.port;
        p.username = arena.bytes(params.username.toUtf8());
        p.options = fillMap(arena, params.options, &p.n_options);
        p.connect_timeout_ms = params.connectTimeoutMs;
        p.request_timeout_ms = params.requestTimeoutMs;
        out->path = arena.bytes(Names::encode(path));
    });
}

}