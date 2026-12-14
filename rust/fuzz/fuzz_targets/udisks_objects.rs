// SPDX-License-Identifier: LGPL-2.1-or-later
#![no_main]

use libfuzzer_sys::fuzz_target;
use netvfs_bridge::drives::classify::{ManagedObjects, drives};
use zbus::wire::LE;
use zbus::wire::serialized::{Context, Data};

fuzz_target!(|data: &[u8]| {
    let Ok((objects, _)) = Data::new(data, Context::new(LE, 0)).deserialize::<ManagedObjects>() else {
        return;
    };
    for drive in drives(&objects) {
        let _ = drive.wire();
    }
});
