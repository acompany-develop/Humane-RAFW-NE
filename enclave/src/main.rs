// SPDX-License-Identifier: MIT

//! This module provides a TLS server on top of the vsock connection with the parent VM.

use anyhow::Result;
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use clap::Parser;
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use std::io::{Read, Write};
use std::sync::Arc;
use std::thread;
use vsock::{VMADDR_CID_ANY, VsockAddr, VsockListener, VsockStream};

mod nsm;
mod tls;
mod types;

const LENGTH_PREFIX_SIZE: usize = 4;

#[derive(Debug, Parser)]
#[command(name = "rafwne-enclave")]
struct Args {
    /// Vsock port to listen on.
    #[arg(long, default_value_t = 5000)]
    vsock_port: u32,

    /// Maximum size of a request message in bytes.
    #[arg(long, default_value_t = 8192)]
    max_request_size: usize,
}

fn main() -> Result<()> {
    let args = Args::parse();
    let tls_config = tls::server_config()?;
    let addr = VsockAddr::new(VMADDR_CID_ANY, args.vsock_port);
    let listener = VsockListener::bind(&addr)?;
    let max_request_size = args.max_request_size;

    loop {
        let (stream, _) = listener.accept()?;
        let tls_config = Arc::clone(&tls_config);
        // A TLS session lives as long as its vsock connection, so serve each one
        // on its own thread to keep a slow peer from blocking the others.
        thread::spawn(move || {
            if let Err(e) = handle_vsock_stream(stream, tls_config, max_request_size) {
                eprintln!("connection error: {e:#}");
            }
        });
    }
}

pub(crate) fn handle_vsock_stream(
    mut stream: VsockStream,
    tls_config: Arc<ServerConfig>,
    max_request_size: usize,
) -> Result<()> {
    // The parent VM only relays bytes: TLS terminates here, inside the enclave.
    let mut conn = ServerConnection::new(tls_config)?;
    while conn.is_handshaking() {
        conn.complete_io(&mut stream)?;
    }

    // Fixed for the lifetime of the session; goes into every attestation document.
    let binding = tls::attestation_binding(&conn)?;

    let mut tls = StreamOwned::new(conn, stream);
    loop {
        // Read 4-byte big-endian length prefix
        let mut len_buf = [0u8; LENGTH_PREFIX_SIZE];
        match tls.read_exact(&mut len_buf) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                break;
            }
            Err(e) => return Err(e.into()),
        }
        let req_len = u32::from_be_bytes(len_buf) as usize;

        // The stream cannot be resynchronized without reading the oversized
        // body, so report the error and drop the connection.
        if req_len > max_request_size {
            let response = types::Response::Error {
                error: format!("request too large: {} > {}", req_len, max_request_size),
            };
            write_response(&mut tls, &response)?;
            break;
        }

        // Read the exact amount of request data
        let mut buffer = vec![0u8; req_len];
        tls.read_exact(&mut buffer)?;

        let request_str = String::from_utf8_lossy(&buffer);
        let response = match types::Request::from_json(&request_str) {
            Ok(request) => {
                handle_request(request, &binding).unwrap_or_else(|e| types::Response::Error {
                    error: e.to_string(),
                })
            }
            Err(e) => types::Response::Error {
                error: format!("invalid request: {e}"),
            },
        };
        write_response(&mut tls, &response)?;
    }

    tls.conn.send_close_notify();
    let _ = tls.flush();
    Ok(())
}

fn handle_request(
    request: types::Request,
    binding: &[u8; tls::EXPORTER_LEN],
) -> Result<types::Response> {
    match request {
        types::Request::Attest { nonce_b64 } => {
            let nonce = match nonce_b64 {
                Some(nc) => B64.decode(nc)?,
                None => {
                    let rnd = nsm::get_random()?;
                    if rnd.len() >= 64 {
                        rnd[..64].to_vec()
                    } else {
                        rnd
                    }
                }
            };

            // user_data = TLS exporter of this session. It is never taken from the
            // request: an attestation over peer-chosen user_data would let a
            // man-in-the-middle obtain a document matching its own session with
            // the client.
            let doc = nsm::get_attestation_document(binding.to_vec(), nonce)?;
            Ok(types::Response::Attest {
                attestation_document_b64: B64.encode(&doc),
            })
        }
        types::Request::Add { x, y } => {
            let sum = x
                .checked_add(y)
                .ok_or_else(|| anyhow::anyhow!("u32 overflow"))?;
            Ok(types::Response::Add { sum })
        }
    }
}

/// Write response with 4-byte big-endian length prefix.
fn write_response(stream: &mut impl Write, response: &types::Response) -> Result<()> {
    let data = response.to_json()?;
    let mut frame = Vec::with_capacity(LENGTH_PREFIX_SIZE + data.len());
    frame.extend_from_slice(&(data.len() as u32).to_be_bytes());
    frame.extend_from_slice(data.as_bytes());
    stream.write_all(&frame)?;
    stream.flush()?;
    Ok(())
}
