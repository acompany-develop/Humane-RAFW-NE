// SPDX-License-Identifier: MIT

//! This module provides public types.

use anyhow::Result;
use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum Request {
    /// Request an attestation document bound to this TLS session.
    ///
    /// `user_data` is always the TLS exporter value of the session and cannot be
    /// chosen by the peer. If `nonce_b64` is omitted, the enclave uses NSM random.
    Attest { nonce_b64: Option<String> },

    /// Add request. Confidentiality and integrity are provided by TLS.
    Add { x: u32, y: u32 },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum Response {
    Attest { attestation_document_b64: String },
    Add { sum: u32 },
    Error { error: String },
}

impl Request {
    pub fn from_json(s: &str) -> Result<Self> {
        Ok(serde_json::from_str(s)?)
    }
}

impl Response {
    pub fn to_json(&self) -> Result<String> {
        Ok(serde_json::to_string(self)?)
    }
}
