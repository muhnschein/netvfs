// SPDX-License-Identifier: LGPL-2.1-or-later
#![no_main]

use libfuzzer_sys::fuzz_target;
use rustls_pki_types::CertificateDer;

fuzz_target!(|data: &[u8]| {
    let ours = netvfs_tls::cert_spki(data);
    if let Some(spki) = ours {
        assert!(
            data.as_ptr_range().start <= spki.as_ptr() && spki.as_ptr_range().end <= data.as_ptr_range().end
        );
        assert_eq!(spki.first(), Some(&0x30));
    }
    if let (Ok(cert), Some(spki)) = (webpki::EndEntityCert::try_from(&CertificateDer::from(data)), ours) {
        assert_eq!(cert.subject_public_key_info().as_ref(), spki);
    }
    let info = netvfs_tls::cert_info(data);
    assert!(info.name.len() <= netvfs_tls::MAX_NAME_BYTES);
    assert!(!info.name.chars().any(char::is_control));
    assert!(info.expires_ms >= 0);
    assert_eq!(info.sha256.len(), 32);
});
