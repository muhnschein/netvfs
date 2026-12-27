// SPDX-License-Identifier: LGPL-2.1-or-later
//! Certificates and a server side for the tests of the TLS-based backends.
#![allow(clippy::missing_panics_doc, clippy::unwrap_used, reason = "tests")]

use crate::{ALGORITHM, Anchors, cert_spki, provider};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{RootCertStore, ServerConfig};
use std::sync::Arc;

/// The test CA.
pub const CA: &[u8] = include_bytes!("../testdata/ca.der");
/// A certificate for `localhost` the test CA signed.
pub const LEAF: &[u8] = include_bytes!("../testdata/leaf.der");
/// The key of [`LEAF`].
pub const LEAF_KEY: &[u8] = include_bytes!("../testdata/leaf.key.der");
/// A self-signed certificate.
pub const SELF: &[u8] = include_bytes!("../testdata/self.der");
/// The key of [`SELF`].
pub const SELF_KEY: &[u8] = include_bytes!("../testdata/self.key.der");

/// Which certificate a fake server shows.
#[derive(Debug, Clone, Copy)]
pub enum Cert {
    /// [`LEAF`].
    Trusted,
    /// [`SELF`].
    SelfSigned,
}

/// A TLS 1.3 server that shows `cert`.
#[must_use]
pub fn server_config(cert: Cert) -> ServerConfig {
    let (cert, key) = match cert {
        Cert::Trusted => (LEAF, LEAF_KEY),
        Cert::SelfSigned => (SELF, SELF_KEY),
    };
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.to_vec()));
    ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![CertificateDer::from(cert.to_vec())], key)
        .unwrap()
}

/// Trust in the CA certificate `ca` alone.
#[must_use]
pub fn trusting(ca: &[u8]) -> Anchors {
    let mut store = RootCertStore::empty();
    store.add(CertificateDer::from(ca.to_vec())).unwrap();
    Anchors::Custom(Arc::new(store))
}

/// Trust in the test CA alone.
#[must_use]
pub fn anchors() -> Anchors {
    trusting(CA)
}

/// The public key of `cert`.
#[must_use]
pub fn spki(cert: &[u8]) -> Vec<u8> {
    cert_spki(cert).unwrap().to_vec()
}

/// The pin of the public key `spki`.
#[must_use]
pub fn pin_of(spki: &[u8]) -> String {
    format!("{ALGORITHM} {}", data_encoding::BASE64.encode(spki))
}

/// The pin of `cert`.
#[must_use]
pub fn pin(cert: &[u8]) -> String {
    pin_of(&spki(cert))
}
