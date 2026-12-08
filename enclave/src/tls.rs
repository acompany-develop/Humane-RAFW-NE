// SPDX-License-Identifier: MIT

//! TLS 1.3 server configuration and the exporter-based attestation binding.

use anyhow::Result;
use rustls::crypto::{CryptoProvider, aws_lc_rs};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection};
use std::sync::Arc;

/// Exporter label (RFC 8446 Section 7.5) dedicated to the attestation binding.
/// The `EXPERIMENTAL` prefix marks a private-use label (RFC 5705 Section 4).
const EXPORTER_LABEL: &[u8] = b"EXPERIMENTAL-Humane-RAFW-NE-attestation";

/// Length of the exporter value placed in the attestation document's `user_data`.
pub(crate) const EXPORTER_LEN: usize = 32;

/// Subject name of the self-signed certificate. Clients do not validate it.
const CERT_NAME: &str = "rafwne-enclave";

/// Build the TLS server configuration.
///
/// - TLS 1.3 only, and the only key exchange group offered is the hybrid
///   post-quantum X25519MLKEM768, so a classical-only handshake cannot be negotiated.
/// - The certificate is self-signed with a key generated at startup. It carries no
///   trust by itself: clients authenticate the enclave through an attestation
///   document bound to the TLS session (see [`attestation_binding`]).
/// - Session resumption is disabled, so every session is a full handshake.
pub(crate) fn server_config() -> Result<Arc<ServerConfig>> {
    let provider = CryptoProvider {
        kx_groups: vec![aws_lc_rs::kx_group::X25519MLKEM768],
        ..aws_lc_rs::default_provider()
    };

    let rcgen::CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(vec![CERT_NAME.to_string()])?;
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(signing_key.serialize_der()));

    let mut config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(vec![cert.der().clone()], key)?;
    config.send_tls13_tickets = 0;

    Ok(Arc::new(config))
}

/// Derive the value that binds an attestation document to this TLS session.
///
/// The TLS 1.3 exporter depends on the whole handshake transcript, so it is
/// unique to the session and known only to its two endpoints. Must be called
/// after the handshake has completed.
pub(crate) fn attestation_binding(conn: &ServerConnection) -> Result<[u8; EXPORTER_LEN]> {
    Ok(conn.export_keying_material([0u8; EXPORTER_LEN], EXPORTER_LABEL, None)?)
}
