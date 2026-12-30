// SPDX-License-Identifier: LGPL-2.1-or-later
#include "rsmarshal.h"

#include <cstddef>

namespace NetVfs::Rs {

using Ffi::toByteArray;
using Ffi::toUtf8String;

static_assert(static_cast<uint32_t>(WriteOptions::Disposition::CreateNew) == NVB_DISPOSITION_CREATE_NEW);
static_assert(static_cast<uint32_t>(WriteOptions::Disposition::Truncate) == NVB_DISPOSITION_TRUNCATE);
static_assert(static_cast<uint32_t>(WriteOptions::Disposition::Resume) == NVB_DISPOSITION_RESUME);
static_assert(sizeof(void *) != 8
              || (sizeof(nvr_credentials) == 48
                  && alignof(nvr_credentials) == 8
                  && offsetof(nvr_credentials, user) == 0
                  && offsetof(nvr_credentials, secret) == 16
                  && offsetof(nvr_credentials, domain) == 32));
static_assert(sizeof(void *) != 8
              || (sizeof(nvr_prompter) == 16
                  && alignof(nvr_prompter) == 8
                  && offsetof(nvr_prompter, ctx) == 0
                  && offsetof(nvr_prompter, prompt) == 8));
static_assert(sizeof(void *) != 8
              || (sizeof(nvr_write_opts) == 40
                  && alignof(nvr_write_opts) == 8
                  && offsetof(nvr_write_opts, disposition) == 0
                  && offsetof(nvr_write_opts, create_mode) == 4
                  && offsetof(nvr_write_opts, resume_offset) == 8
                  && offsetof(nvr_write_opts, expected_size) == 16
                  && offsetof(nvr_write_opts, has_mtime) == 24
                  && offsetof(nvr_write_opts, mtime_ms) == 32));
static_assert(sizeof(void *) != 8
              || (sizeof(nvr_key) == 64
                  && alignof(nvr_key) == 8
                  && offsetof(nvr_key, private_key) == 0
                  && offsetof(nvr_key, algorithm) == 16
                  && offsetof(nvr_key, public_line) == 32
                  && offsetof(nvr_key, fingerprint) == 48));
static_assert(sizeof(void *) != 8
              || (sizeof(nvr_table) == 344
                  && alignof(nvr_table) == 8
                  && offsetof(nvr_table, free) == 0
                  && offsetof(nvr_table, reply_set) == 8
                  && offsetof(nvr_table, conn_new) == 16
                  && offsetof(nvr_table, conn_free) == 24
                  && offsetof(nvr_table, cancel) == 32
                  && offsetof(nvr_table, reset_cancel) == 40
                  && offsetof(nvr_table, connect) == 48
                  && offsetof(nvr_table, authenticate) == 56
                  && offsetof(nvr_table, capabilities) == 64
                  && offsetof(nvr_table, disconnect) == 72
                  && offsetof(nvr_table, keep_alive) == 80
                  && offsetof(nvr_table, stat) == 88
                  && offsetof(nvr_table, list) == 96
                  && offsetof(nvr_table, make_dir) == 104
                  && offsetof(nvr_table, remove_file) == 112
                  && offsetof(nvr_table, remove_dir) == 120
                  && offsetof(nvr_table, rename) == 128
                  && offsetof(nvr_table, set_attributes) == 136
                  && offsetof(nvr_table, read_link) == 144
                  && offsetof(nvr_table, make_symlink) == 152
                  && offsetof(nvr_table, make_hardlink) == 160
                  && offsetof(nvr_table, copy) == 168
                  && offsetof(nvr_table, checksum) == 176
                  && offsetof(nvr_table, space_info) == 184
                  && offsetof(nvr_table, open_read) == 192
                  && offsetof(nvr_table, read) == 200
                  && offsetof(nvr_table, read_ahead) == 208
                  && offsetof(nvr_table, read_close) == 216
                  && offsetof(nvr_table, open_write) == 224
                  && offsetof(nvr_table, write) == 232
                  && offsetof(nvr_table, position) == 240
                  && offsetof(nvr_table, commit) == 248
                  && offsetof(nvr_table, abort) == 256
                  && offsetof(nvr_table, upload) == 264
                  && offsetof(nvr_table, download) == 272
                  && offsetof(nvr_table, key_generate) == 280
                  && offsetof(nvr_table, key_import) == 288
                  && offsetof(nvr_table, key_describe) == 296
                  && offsetof(nvr_table, search) == 304
                  && offsetof(nvr_table, alive) == 312
                  && offsetof(nvr_table, dns_decode) == 320
                  && offsetof(nvr_table, authorized_keys_has) == 328
                  && offsetof(nvr_table, remove_tree) == 336));

namespace {
QDateTime timeOf(int64_t ms)
{
    return ms == -1 ? QDateTime() : Ffi::fromMs(ms);
}

}
nvb_bytes view(const QByteArray &data)
{
    return nvb_bytes { reinterpret_cast<const uint8_t *>(data.constData()), static_cast<size_t>(data.size()) };
}

Result encodePath(const QString &path, QByteArray *out)
{
    if (!Names::isEncodable(path))
        return Result(Error::InvalidName, QStringLiteral("%1 is not a name the server can store").arg(Names::display(path)));
    *out = Names::encode(path);
    return Result::success();
}

Result resultOf(const nvr_table *table, nvb_error *error)
{
    if (!error)
        return Result::success();
    const Block<nvb_error> block(error, Free(table));
    return Result(errorFromName(toUtf8String(error->name)), toUtf8String(error->message),
                  toUtf8String(error->detail), error->retry_after_ms);
}

Entry entryOf(const nvb_entry &entry)
{
    Entry out;
    out.name = Names::decode(toByteArray(entry.name));
    out.type = static_cast<EntryType>(entry.type);
    out.targetType = static_cast<EntryType>(entry.target_type);
    out.flags = EntryFlags(QFlag(entry.flags));
    out.mode = entry.mode;
    out.size = entry.size;
    out.modified = timeOf(entry.mtime_ms);
    out.created = timeOf(entry.ctime_ms);
    out.accessed = timeOf(entry.atime_ms);
    out.uid = entry.uid;
    out.gid = entry.gid;
    out.owner = toUtf8String(entry.owner);
    out.group = toUtf8String(entry.group);
    out.etag = toByteArray(entry.etag);
    out.contentType = toUtf8String(entry.content_type);
    return out;
}

Capabilities capabilitiesOf(const nvb_capabilities &capabilities)
{
    Capabilities out;
    for (size_t i = 0; i < capabilities.n_flags; ++i) {
        Capability flag {};
        if (capabilityFromName(toUtf8String(capabilities.flags[i]), &flag))
            out.flags.insert(flag);
    }
    for (size_t i = 0; i < capabilities.n_checksum_algorithms; ++i)
        out.checksumAlgorithms << toUtf8String(capabilities.checksum_algorithms[i]);
    out.maxNameBytes = capabilities.max_name_bytes;
    return out;
}

ServerIdentity identityOf(const nvb_identity &identity)
{
    ServerIdentity out;
    switch (identity.kind) {
    case NVB_IDENTITY_SSH:
        out.kind = ServerIdentity::Kind::SshHostKey;
        break;
    case NVB_IDENTITY_TLS:
        out.kind = ServerIdentity::Kind::TlsCertificate;
        break;
    default:
        out.kind = ServerIdentity::Kind::None;
    }
    out.algorithm = toUtf8String(identity.algorithm);
    out.publicKey = toByteArray(identity.public_key);
    out.fingerprint = toUtf8String(identity.fingerprint);
    out.certificateName = toUtf8String(identity.cert_name);
    out.certificateSha256 = toByteArray(identity.cert_sha256);
    out.certificateExpiresMs = identity.cert_expires_ms;
    return out;
}

SshKeyMaterial keyOf(const nvr_key &key)
{
    SshKeyMaterial out;
    out.privateKey = toByteArray(key.private_key);
    out.algorithm = toUtf8String(key.algorithm);
    out.publicLine = toUtf8String(key.public_line);
    out.fingerprint = toUtf8String(key.fingerprint);
    return out;
}

nvb_params paramsOf(Ffi::HoldArena &arena, const ConnectionParams &params)
{
    nvb_params out {};
    out.provider = arena.bytes(params.provider.toUtf8());
    out.host = arena.bytes(params.host.toUtf8());
    out.port = params.port;
    out.username = arena.bytes(params.username.toUtf8());
    out.options = Ffi::fillMap(arena, params.options, &out.n_options);
    out.connect_timeout_ms = params.connectTimeoutMs;
    out.request_timeout_ms = params.requestTimeoutMs;
    return out;
}

nvb_attributes attributesOf(const AttributeChanges &changes)
{
    nvb_attributes out {};
    out.mode = changes.mode;
    out.has_mtime = changes.modified.isValid() ? 1 : 0;
    out.mtime_ms = Ffi::toMs(changes.modified);
    out.has_atime = changes.accessed.isValid() ? 1 : 0;
    out.atime_ms = Ffi::toMs(changes.accessed);
    return out;
}

nvr_write_opts writeOptionsOf(const WriteOptions &options)
{
    nvr_write_opts out {};
    out.disposition = static_cast<uint32_t>(options.disposition);
    out.create_mode = options.createMode;
    out.resume_offset = options.resumeOffset;
    out.expected_size = options.expectedSize;
    out.has_mtime = options.modified.isValid() ? 1 : 0;
    out.mtime_ms = Ffi::toMs(options.modified);
    return out;
}

nvb_upload_opts uploadOptionsOf(const WriteOptions &options)
{
    const nvr_write_opts write = writeOptionsOf(options);
    nvb_upload_opts out {};
    out.disposition = write.disposition;
    out.create_mode = write.create_mode;
    out.resume_offset = write.resume_offset;
    out.expected_size = write.expected_size;
    out.has_mtime = write.has_mtime;
    out.mtime_ms = write.mtime_ms;
    out.if_etag = view(options.ifEtag);
    return out;
}

}