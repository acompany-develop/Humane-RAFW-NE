// SPDX-License-Identifier: MIT

//! This is the main client program.

use anyhow::{Result, anyhow};
use rustls::{ClientConnection, Stream};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;

mod attestation;
mod tls;
mod types;

const LENGTH_PREFIX_SIZE: usize = 4;

/// Upper bound on a response message, so the peer cannot make us allocate arbitrarily.
const MAX_RESPONSE_SIZE: usize = 64 * 1024;

#[derive(Debug, Deserialize)]
struct ClientConfig {
    #[serde(rename = "server-ip")]
    server_ip: String,
    #[serde(rename = "server-port")]
    server_port: u16,
    #[serde(rename = "PCRs")]
    pcrs: BTreeMap<String, String>,
    #[serde(rename = "print-attestation-json")]
    print_attestation_json: bool,
}

fn parse_pcrs(cfg: &ClientConfig) -> Result<BTreeMap<u32, Vec<u8>>> {
    let mut out = BTreeMap::new();
    for (k, hex_str) in &cfg.pcrs {
        let idx: u32 = k.parse()?;
        let bytes = hex::decode(hex_str)?;
        out.insert(idx, bytes);
    }
    Ok(out)
}

/// Send one request and read one response over the TLS session.
/// Each message is a 4-byte big-endian length prefix followed by JSON.
fn call(tls: &mut (impl Read + Write), request: &types::Request) -> Result<types::Response> {
    let body = request.to_json()?;
    let mut frame = Vec::with_capacity(LENGTH_PREFIX_SIZE + body.len());
    frame.extend_from_slice(&(body.len() as u32).to_be_bytes());
    frame.extend_from_slice(body.as_bytes());
    tls.write_all(&frame)?;
    tls.flush()?;

    let mut len_buf = [0u8; LENGTH_PREFIX_SIZE];
    tls.read_exact(&mut len_buf)?;
    let resp_len = u32::from_be_bytes(len_buf) as usize;
    if resp_len > MAX_RESPONSE_SIZE {
        return Err(anyhow!(
            "response too large: {resp_len} > {MAX_RESPONSE_SIZE}"
        ));
    }

    let mut buf = vec![0u8; resp_len];
    tls.read_exact(&mut buf)?;
    types::Response::from_json(std::str::from_utf8(&buf)?)
}

fn main() -> Result<()> {
    // Load config
    let cfg_path = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "client-configs.json".to_string());
    let cfg_str = fs::read_to_string(&cfg_path)?;
    let cfg: ClientConfig = serde_json::from_str(&cfg_str)?;
    let expected_pcrs = parse_pcrs(&cfg)?;
    let print_attestation_json = cfg.print_attestation_json;

    let server = format!("{}:{}", cfg.server_ip, cfg.server_port);

    // 1. TLS 1.3 handshake with the enclave. The proxy only relays the bytes.
    let mut sock = TcpStream::connect(&server)?;
    let mut conn = ClientConnection::new(tls::client_config()?, tls::server_name()?)?;
    while conn.is_handshaking() {
        conn.complete_io(&mut sock)?;
    }
    println!(
        "TLS handshake: OK (version={:?}, key_exchange={:?}, cipher_suite={:?})",
        conn.protocol_version()
            .ok_or_else(|| anyhow!("TLS version not negotiated"))?,
        conn.negotiated_key_exchange_group()
            .ok_or_else(|| anyhow!("key exchange group not negotiated"))?
            .name(),
        conn.negotiated_cipher_suite()
            .ok_or_else(|| anyhow!("cipher suite not negotiated"))?
            .suite(),
    );

    // 2. expected user_data = TLS exporter of this session.
    // The peer is not authenticated yet: nothing secret may be sent before step 4 succeeds.
    let expected_user_data = tls::attestation_binding(&conn)?;
    let mut tls = Stream::new(&mut conn, &mut sock);

    // 3. Attest -> attestation doc
    let att_doc_b64 = match call(&mut tls, &types::Request::Attest { nonce_b64: None })? {
        types::Response::Attest {
            attestation_document_b64,
        } => attestation_document_b64,
        types::Response::Error { error } => return Err(anyhow!("attest failed: {error}")),
        other => return Err(anyhow!("unexpected attest response: {other:?}")),
    };
    if print_attestation_json {
        let json = attestation::attestation_payload_json(&att_doc_b64)?;
        println!("attestation payload (json):\n{json}");
    }

    // 4. Verify attestation doc (root.pem must exist)
    let root_pem = fs::read("root.pem")
		.or_else(|_| fs::read("client/root.pem"))
		.map_err(|_| anyhow!("missing AWS Nitro root certificate: root.pem (put it at repo root or client/root.pem)"))?;

    attestation::verify_attestation_document(
        &att_doc_b64,
        &root_pem,
        &expected_pcrs,
        &expected_user_data,
        None,
    )
    .map_err(|e| anyhow!("attestation verification failed: {e}"))?;
    println!("attestation verification: OK");

    // 5. Send add request (100 + 200) over the attested TLS session
    let x: u32 = 100;
    let y: u32 = 200;
    println!("x={x}, y={y}");

    let sum = match call(&mut tls, &types::Request::Add { x, y })? {
        types::Response::Add { sum } => sum,
        types::Response::Error { error } => return Err(anyhow!("add failed: {error}")),
        other => return Err(anyhow!("unexpected add response: {other:?}")),
    };
    println!("sum={sum}");

    // 6. Close the TLS session
    conn.send_close_notify();
    conn.complete_io(&mut sock)?;
    println!("session closed");

    Ok(())
}
