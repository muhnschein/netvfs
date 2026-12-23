// SPDX-License-Identifier: LGPL-2.1-or-later
#include "ffi_p.h"

#include <QtCore/QLocale>
#include <QtCore/QTranslator>

namespace NetVfs::Ffi {

namespace {

class Catalogues
{
public:
    explicit Catalogues(const QString &directory)
    {
        m_english.load(QStringLiteral("netvfs_eng_en"), directory);
        m_local.load(QLocale(), QStringLiteral("netvfs"), QStringLiteral("-"), directory);
    }

    QString text(const char *id) const
    {
        if (const QString local = m_local.translate(nullptr, id); !local.isEmpty())
            return local;
        const QString english = m_english.translate(nullptr, id);
        return english.isEmpty() ? QString::fromLatin1(id) : english;
    }

private:
    QTranslator m_english;
    QTranslator m_local;
};

}
nvb_error *accessRequest(nvb_bytes translations, nvb_bytes appName, nvb_access_request **out) noexcept
{
    if (out)
        *out = nullptr;
    return guarded([translations, appName, out]() {
        const Catalogues catalogues(toPath(translations));
        //% "App access"
        const QString heading = catalogues.text(QT_TRID_NOOP("settings-accounts-netvfs-he-consent_page"));
        //% "%1 wants to use your accounts"
        const QString summary = catalogues.text(QT_TRID_NOOP("settings-accounts-netvfs-no-access_request"));
        //% "Tap to choose what it can access"
        const QString body = catalogues.text(QT_TRID_NOOP("settings-accounts-netvfs-no-access_request_body"));
        if (out) {
            *out = pack<nvb_access_request>([&heading, &summary, &body, appName](auto &arena, nvb_access_request *request) {
                request->heading = arena.bytes(heading.toUtf8());
                request->summary = arena.bytes(summary.arg(toUtf8String(appName)).toUtf8());
                request->body = arena.bytes(body.toUtf8());
            });
        }
        return Result::success();
    });
}

}
