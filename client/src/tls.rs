// SPDX-License-Identifier: MIT

//! TLS 1.3 client configuration and the exporter-based attestation binding.

use anyhow::Result;
use rustls::client::Resumption;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{
    CryptoProvider, WebPkiSupportedAlgorithms, aws_lc_rs, verify_tls12_signature,
    verify_tls13_signature,
};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, Error, SignatureScheme};
use std::sync::Arc;

/// Exporter label (RFC 8446 Section 7.5) dedicated to the attestation binding.
/// The `EXPERIMENTAL` prefix marks a private-use label (RFC 5705 Section 4).
const EXPORTER_LABEL: &[u8] = b"EXPERIMENTAL-Humane-RAFW-NE-attestation";

/// Length of the exporter value expected in the attestation document's `user_data`.
pub(crate) const EXPORTER_LEN: usize = 32;

/// Name sent in the TLS handshake. The enclave has no DNS identity, and its
/// certificate is not validated against this name.
const SERVER_NAME: &str = "rafwne-enclave";

/// Accepts any server certificate.
///
/// The enclave presents a self-signed certificate that carries no trust by
/// itself, so there is nothing to validate during the handshake. The peer is
/// authenticated afterwards, by verifying an attestation document whose
/// `user_data` equals this TLS session's exporter value. No secret may be sent
/// before that check succeeds.
#[derive(Debug)]
struct AttestedAfterHandshake(WebPkiSupportedAlgorithms);

impl ServerCertVerifier for AttestedAfterHandshake {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(message, cert, dss, &self.0)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(message, cert, dss, &self.0)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.supported_schemes()
    }
}

/// Build the TLS client configuration.
///
/// - TLS 1.3 only, and the only key exchange group offered is the hybrid
///   post-quantum X25519MLKEM768, so a classical-only handshake cannot be negotiated.
/// - Session resumption is disabled, so every session is a full handshake.
pub(crate) fn client_config() -> Result<Arc<ClientConfig>> {
    let provider = CryptoProvider {
        kx_groups: vec![aws_lc_rs::kx_group::X25519MLKEM768],
        ..aws_lc_rs::default_provider()
    };
    let verifier = AttestedAfterHandshake(provider.signature_verification_algorithms);

    let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    config.resumption = Resumption::disabled();

    Ok(Arc::new(config))
}

pub(crate) fn server_name() -> Result<ServerName<'static>> {
    Ok(ServerName::try_from(SERVER_NAME)?)
}

/// Derive the value that binds an attestation document to this TLS session.
///
/// The TLS 1.3 exporter depends on the whole handshake transcript, so it is
/// unique to the session and known only to its two endpoints. Must be called
/// after the handshake has completed.
pub(crate) fn attestation_binding(conn: &ClientConnection) -> Result<[u8; EXPORTER_LEN]> {
    Ok(conn.export_keying_material([0u8; EXPORTER_LEN], EXPORTER_LABEL, None)?)
}
