// SPDX-License-Identifier: LGPL-2.1-or-later
#include "ffi_p.h"

#include "discovery.h"

struct nvb_discovery {
    nvb_discovery_hooks hooks {};
    std::unique_ptr<NetVfs::Discovery> discovery;
    bool running = false;
    bool open = false;
};

namespace NetVfs::Ffi {

namespace {

void report(const nvb_discovery *d)
{
    if (!d->hooks.changed)
        return;
    const QVector<ServiceEndpoint> services = mergeByEndpoint(d->discovery->services());
    HoldArena arena;
    std::vector<nvb_nearby> items(static_cast<size_t>(services.size()));
    for (int i = 0; i < services.size(); ++i) {
        const DiscoveredService &s = services.at(i).service;
        QStringList addresses;
        for (const QHostAddress &address : s.addresses)
            addresses << address.toString();
        nvb_nearby &item = items[static_cast<size_t>(i)];
        item.name = arena.bytes(s.instanceName.toUtf8());
        item.provider = arena.bytes(s.provider.toUtf8());
        item.host = arena.bytes(s.host.toUtf8());
        item.addresses = arena.bytes(addresses.join(QLatin1Char(' ')).toUtf8());
        item.port = static_cast<uint16_t>(s.port);
    }
    d->hooks.changed(d->hooks.ctx, items.data(), items.size());
}

}
nvb_discovery *discoveryNew(const nvb_discovery_hooks *hooks) noexcept
{
    return guardedValue<nvb_discovery *>(nullptr, [hooks]() {
        auto d = std::make_unique<nvb_discovery>();
        if (hooks)
            d->hooks = *hooks;
        d->discovery = std::make_unique<Discovery>();
        const nvb_discovery *self = d.get();
        const Discovery *discovery = d->discovery.get();
        QObject::connect(discovery, &Discovery::found, discovery, [self]() { report(self); });
        QObject::connect(discovery, &Discovery::updated, discovery, [self]() { report(self); });
        QObject::connect(discovery, &Discovery::lost, discovery, [self]() { report(self); });
        return d.release();
    });
}

int32_t discoverySetRunning(nvb_discovery *d, int32_t on) noexcept
{
    return guardedValue<int32_t>(0, [d, on]() {
        if (!d)
            return 0;
        if (on && !d->running) {
            d->running = true;
            d->open = d->discovery->start();
        } else if (!on && d->running) {
            d->running = false;
            d->open = false;
            d->discovery->stop();
        }
        return d->running && d->open ? 1 : 0;
    });
}

void discoveryFree(nvb_discovery *d) noexcept
{
    guardedVoid([d]() {
        std::unique_ptr<nvb_discovery> owned(d);
        if (owned && owned->running)
            owned->discovery->stop();
    });
}

}