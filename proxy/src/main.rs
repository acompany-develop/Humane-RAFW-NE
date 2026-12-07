// SPDX-License-Identifier: MIT

//! TCP -> vsock proxy (untrusted). Relays raw bytes between the client's TCP connection and the enclave vsock server.
//! The TLS session is end-to-end between the client and the enclave, so the proxy only sees TLS records.

use anyhow::Result;
use clap::Parser;
use std::io;
use std::net::{Shutdown, TcpListener, TcpStream};
use std::thread;
use vsock::{VsockAddr, VsockStream};

#[derive(Debug, Parser)]
#[command(name = "rafwne-proxy")]
struct Args {
    /// Bind IP address for the TCP server.
    #[arg(long, default_value = "127.0.0.1")]
    ip: String,

    /// Bind port for the TCP server.
    #[arg(long, default_value_t = 8080)]
    port: u16,

    /// Legacy/compat positional argument (often 0 / VMADDR_CID_ANY). Not used.
    #[arg(value_name = "HOST_CID", default_value_t = 0)]
    _host_cid: u32,

    /// Enclave CID to connect to (vsock).
    #[arg(long, default_value_t = 16)]
    cid: u32,

    /// Enclave vsock port to connect to.
    #[arg(long, default_value_t = 5000)]
    vsock_port: u32,
}

fn main() -> Result<()> {
    let args = Args::parse();
    let bind = format!("{}:{}", args.ip, args.port);

    let listener = TcpListener::bind(&bind)?;
    eprintln!(
        "proxy listening on tcp://{bind} -> vsock cid={} port={}",
        args.cid, args.vsock_port
    );

    for client in listener.incoming() {
        let client = match client {
            Ok(client) => client,
            Err(e) => {
                eprintln!("proxy error: accept failed: {e}");
                continue;
            }
        };
        let (cid, vsock_port) = (args.cid, args.vsock_port);
        thread::spawn(move || {
            if let Err(e) = relay(client, cid, vsock_port) {
                eprintln!("proxy error: {e}");
            }
        });
    }

    Ok(())
}

/// Relay bytes in both directions until both sides have closed.
fn relay(client: TcpStream, cid: u32, port: u32) -> Result<()> {
    let addr = VsockAddr::new(cid, port);
    let enclave = VsockStream::connect(&addr)?;

    let (mut client_rx, mut client_tx) = (client.try_clone()?, client);
    let (mut enclave_rx, mut enclave_tx) = (enclave.try_clone()?, enclave);

    // client -> enclave
    let upstream = thread::spawn(move || {
        let _ = io::copy(&mut client_rx, &mut enclave_tx);
        let _ = enclave_tx.shutdown(Shutdown::Write);
    });

    // enclave -> client
    let _ = io::copy(&mut enclave_rx, &mut client_tx);
    let _ = client_tx.shutdown(Shutdown::Write);

    let _ = upstream.join();
    Ok(())
}
