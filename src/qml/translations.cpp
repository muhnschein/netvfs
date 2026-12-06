// SPDX-License-Identifier: LGPL-2.1-or-later
#include "translations.h"

#include <QtCore/QCoreApplication>
#include <QtCore/QLocale>
#include <QtCore/QTranslator>

#include <memory>

namespace NetVfsUi {
namespace {
class InstalledTranslator : public QTranslator
{
    Q_DISABLE_COPY(InstalledTranslator)
public:
    using QTranslator::QTranslator;

    ~InstalledTranslator() override
    {
        if (m_installed)
            QCoreApplication::removeTranslator(this);
    }

    void install()
    {
        m_installed = QCoreApplication::installTranslator(this);
    }

private:
    bool m_installed = false;
};

}

void installTranslations(QObject *owner, const QString &directory)
{
    auto english = std::make_unique<InstalledTranslator>(owner);
    if (english->load(QStringLiteral("netvfs_eng_en"), directory))
        english->install();
    english.release();
    auto local = std::make_unique<InstalledTranslator>(owner);
    if (local->load(QLocale(), QStringLiteral("netvfs"), QStringLiteral("-"), directory))
        local->install();
    local.release();
}

}
