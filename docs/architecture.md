# Architecture

This document describes the architecture, wire protocol, cryptographic
operations, and attestation verification flow of **Humane-RAFW-NE** in detail.

## High-Level Overview

Humane-RAFW-NE implements a minimal but complete
**TLS handshake → remote attestation → API call via secure channel** flow on
top of AWS Nitro Enclaves. The system consists of three application components
(client / proxy / enclave). The client and the enclave share an end-to-end
TLS 1.3 session with post-quantum hybrid key exchange; the proxy relays it
without being able to read it:

```mermaid
graph TD
  Client["Client<br>(rafwne-client)"]

  subgraph NS["EC2 Host powered by Nitro System"]
    subgraph PEC2["Parent EC2 Instance (VM)"]
      Proxy["Proxy<br>(rafwne-proxy)"]
      subgraph NE["Nitro Enclave"]
        EAP["Enclave App<br>(rafwne-enclave)"]
      end
      MG["Manager"]
    end
    NHV["Nitro Hypervisor"]
  end

  Client <-- "TCP<br>(TLS records)" --> Proxy
  Proxy <-- "vsock<br>(TLS records)" --> EAP
  MG -. "Nitro CLI" .-> NHV
  MG -.-> Proxy
  EAP -. "NSM API" .-> NHV
```

### Trust Boundaries

| Component | Trust | Notes |
| --------- | ----- | ----- |
| **EC2 Host** | Trusted | Powered by **AWS Nitro System**. It consists of **Nitro Cards** (SoC/ASICs separated from the main board), **Nitro Security Chip** (Security chip integrated into the main board), and **Nitro Hypervisor** (minimalistic firmware-like hypervisor). |
| **Parent EC2 Instance** / Proxy | Untrusted | Standard EC2 instance; the proxy can observe encrypted traffic but cannot decrypt or tamper with it |
| **Nitro Enclave** | Trusted / Attestable | Isolated VM with no persistent storage, no network, and no interactive access — even the Parent VM operator cannot inspect its memory |
| **Client** | — | Trusts the AWS Nitro Enclaves root CA; verifies enclave identity through remote attestation |

### Transport Layers

| Layer | Transport | Trust |
| ----- | --------- | ----- |
| Client ↔ Enclave | TLS 1.3 (X25519MLKEM768) carrying length-prefixed JSON | End-to-end secure channel — confidentiality/integrity are provided by TLS; the enclave is authenticated by an attestation document bound to the TLS session |
| Client ↔ Proxy | TCP | Untrusted network — carries only TLS records |
| Proxy ↔ Enclave | AF_VSOCK | Hypervisor-level channel (no network stack); provided by the Nitro System — carries only TLS records |

- **Client ↔ Proxy** — Plain TCP. The proxy does not interpret the byte
  stream.
- **Proxy ↔ Enclave** — AF_VSOCK (virtio socket). The proxy opens one vsock
  connection per client TCP connection and relays bytes in both directions
  until both sides have closed.
- **Client ↔ Enclave** — TLS 1.3, terminated inside the enclave. Within the
  TLS session, each message is framed with a
  **4-byte big-endian length prefix** followed by the JSON payload:

```mermaid
---
title: "Message Frame (TLS application data)"
---
packet
  0-3: "Length (uint32 BE)"
  4-63: "JSON payload (N bytes)"
```

A session is a TLS session: it lasts as long as its underlying TCP/vsock
connection.

## Some Features of AWS Nitro System

### Hardware-Offloaded Virtualisation

In a traditional virtualisation stack, the hypervisor or VMM is responsible for
a wide range of tasks — I/O virtualisation, network and storage management,
hardware monitoring, and more — resulting in a large, privileged codebase that
every tenant must implicitly trust. The Nitro System takes a fundamentally
different approach: these responsibilities are offloaded to purpose-built
hardware components (Nitro Cards and the Nitro Security Chip), leaving only a
minimal, firmware-like hypervisor in software. This separation both improves
performance — I/O paths run on dedicated ASICs rather than contending for host
CPU cycles — and dramatically shrinks the trusted software footprint, reducing
the attack surface that a security-conscious user must evaluate.

### Nitro Enclaves Security

Nitro Enclaves inherit the same security protections as standard EC2 instances
provided by the Nitro System — in particular, the Nitro Hypervisor enforces
the same hardware-level isolation boundaries. When creating an enclave, the
parent instance allocates a fixed number of vCPUs and a fixed amount of memory
to it. These resources are carved out (hot-unplugged) from the parent instance,
and the Nitro Hypervisor uses them to create a separate, isolated VM — the
enclave. Because the resources are subtracted from the parent, the parent VM
and the enclave do not share memory.

Nitro Enclaves impose further restrictions beyond standard EC2 isolation: an
enclave has no persistent storage, no external network access, and no
interactive access such as SSH. The only communication channel between the
parent instance and the enclave is a local vsock connection. These constraints
significantly reduce the enclave's attack surface.

Nitro Enclaves also support cryptographic attestation. The Nitro Hypervisor
produces a signed attestation document that includes measurements of the
enclave image. This enables relying parties to verify both the identity
(integrity) and the isolation (confidentiality) of the enclave before
entrusting it with sensitive data.

### Formally Verified Security

Certain components of the Nitro System have been formally verified — their
security properties are mathematically proved using Isabelle/HOL and bounded
model checking. The Nitro System itself is not attestable; however, these
formal proofs provide the strongest available guarantees of security, under the
assumption that the relying party trusts AWS.

Many software components of the Nitro System — including Nitro CLI and the Nitro
Secure Module API Library — are written in Rust. Rust's ownership model and
strong type system statically eliminate broad classes of bugs at compile time,
most notably memory-safety violations. This project is written entirely in Rust
as well, both to interface directly with the Nitro Enclaves software stack and
to carry these same safety guarantees into our own code.

<details>

<summary>Theoretical Notes</summary>

Type checking can be viewed as a lightweight form of formal verification. A
static type system formally specifies certain safety properties — such as the
absence of particular classes of runtime errors — and successful type checking
constitutes a machine-checked proof that the program satisfies them. Even
mainstream languages benefit from this guarantee.

In more expressive settings based on dependent type theory, types can encode
rich specifications of program behaviour; writing a well-typed program then
amounts to constructing a mathematical proof that the implementation meets its
specification. This correspondence between proofs and programs is made precise
by the Curry–Howard isomorphism, which establishes a structural isomorphism
between propositions and types, between proofs and programs, and so forth.

</details>

## Component Details

### 1. Enclave (`rafwne-enclave`)

The enclave binary runs inside the Nitro Enclave VM. It listens on an AF_VSOCK
port (default `5000`), terminates TLS on each accepted connection, and
processes length-prefixed JSON messages in a synchronous request-response
loop. Each connection is served on its own thread.

#### Key responsibilities

- **TLS termination** — at startup, the enclave generates a key pair and a
  self-signed certificate, and builds a TLS configuration that accepts only
  TLS 1.3 with the X25519MLKEM768 hybrid key exchange. The certificate carries
  no trust by itself; it only serves to complete the TLS handshake.
- **Session management** — a session is a TLS session, which lives as long as
  its vsock connection. The session keys are held by the TLS stack.
- **Attestation** — on `Attest`, the enclave requests an attestation document
  from the Nitro Secure Module (NSM). The `user_data` field is set to the TLS
  exporter value of the session, binding the attestation to the specific
  session.
- **Addition API** — the `Add` request adds two `u32` values and returns the
  result. Both travel as TLS application data.
- **Entropy** — attestation nonces are sourced from the NSM hardware RNG via
  `nsm_process_request(GetRandom)`. TLS key material is generated by the
  random generator of AWS-LC, which is seeded by the enclave kernel.

### 2. Proxy (`rafwne-proxy`)

The proxy is a lightweight, **untrusted** TCP-to-vsock relay that runs on the
parent EC2 instance. It accepts TCP connections and relays the raw byte stream
to and from the enclave over vsock. Since TLS is terminated inside the
enclave, the proxy only ever handles TLS records.

#### Key characteristics

- Stateless — opens one vsock connection per client TCP connection.
- Uses only the TCP listener of the standard library.
- Relays the byte stream as-is, without interpreting it.
- Closes the client connection on vsock errors.

### 3. Client (`rafwne-client`)

The client orchestrates the full protocol flow:

1. TLS handshake
2. attestation
3. verification
4. addition API call
5. session close

#### Key responsibilities

- **TLS handshake** — connects to the proxy over TCP and performs a TLS 1.3
  handshake with the enclave, offering only X25519MLKEM768. The server
  certificate is accepted without validation (only the handshake signature
  is checked), so at this point the peer is **not authenticated yet**.
- **Exporter** — derives the TLS exporter value of the session, identically
  to the enclave.
- **Attestation verification** (`attestation.rs`):
  1. Decodes the COSE_Sign1 envelope.
  2. Parses the CBOR attestation payload.
  3. Verifies the X.509 certificate chain from the AWS Nitro root CA down to
     the leaf.
  4. Verifies the COSE signature using the leaf certificate's public key.
  5. Checks PCR values (PCR0, PCR1, PCR2) against expected values from `client-configs.json`.
  6. Checks that `user_data` equals the TLS exporter value of the session.
- **Addition API call** — only after the attestation verification succeeds,
  sends the `Add` request over the TLS session and reads the result.

## Wire Protocol

### Message Types

All messages are JSON objects with a `"type"` field (kebab-case) that determines
the variant. Both `Request` and `Response` use Serde's internally-tagged
representation (`#[serde(tag = "type")]`). They are exchanged as TLS
application data, so the proxy never sees them.

#### Requests (Client → Enclave)

| Type | Fields | Description |
| ---- | ------ | ----------- |
| `attest` | `nonce_b64?` | Request an attestation document bound to this TLS session |
| `add` | `x: u32`, `y: u32` | Addition |

#### Responses (Enclave → Client)

| Type | Fields | Description |
| ---- | ------ | ----------- |
| `attest` | `attestation_document_b64` | Attestation document (COSE_Sign1, base64) |
| `add` | `sum: u32` | Result |
| `error` | `error` | Error message string |

The client ends the session with a TLS `close_notify` alert.

## Protocol Flow

The complete session lifecycle consists of five phases:
**TLS Handshake → Attestation → Attestation Verification → API Call → Close**.

### End-to-End Sequence Diagram

```mermaid
sequenceDiagram
    participant C as Client
    participant P as Proxy (Parent VM)
    participant E as Enclave
    participant N as NSM (Nitro Secure Module)

    Note over E: At startup: generate a key pair and<br/>a self-signed certificate

    Note over C,E: Phase 1 — TLS 1.3 Handshake (relayed by the proxy)

    C->>P: TCP connect
    P->>E: vsock connect
    C->>E: ClientHello (key_share = X25519MLKEM768)
    E-->>C: ServerHello (key_share = X25519MLKEM768)
    E-->>C: EncryptedExtensions, Certificate, CertificateVerify, Finished
    Note over C: Accept the certificate without validation<br/>(the peer is not authenticated yet)
    C->>E: Finished
    Note over C: Compute expected_user_data =<br/>TLS-Exporter(label, "", 32)
    Note over E: Compute user_data =<br/>TLS-Exporter(label, "", 32)

    Note over C,E: Phase 2 — Attestation (TLS application data)

    C->>E: {"type":"attest"}
    E->>N: GetRandom (64 bytes for nonce)
    N-->>E: random bytes
    E->>N: Attestation(user_data, nonce)
    N-->>E: COSE_Sign1 attestation document
    E-->>C: {"type":"attest", "attestation_document_b64":"..."}

    Note over C,E: Phase 3 — Attestation Verification (client-side)

    Note over C: 1. Decode COSE_Sign1 envelope<br/>2. Parse CBOR attestation payload<br/>3. Verify X.509 chain: root CA → cabundle → leaf<br/>4. Verify COSE signature with leaf public key<br/>5. Check PCR0, PCR1, PCR2 against expected values<br/>6. Check user_data == expected_user_data

    Note over C,E: Phase 4 — API Call (Add, TLS application data)

    C->>E: {"type":"add", "x":100, "y":200}
    Note over E: Compute sum = x + y
    E-->>C: {"type":"add", "sum":300}

    Note over C,E: Phase 5 — Session Close

    C->>E: close_notify
    E-->>C: close_notify
    Note over E: Drop the TLS session (wipe keys)
```

## Cryptographic Details

### TLS

| Parameter | Value |
| --------- | ----- |
| Protocol version | TLS 1.3 only |
| Key exchange group | X25519MLKEM768 only (hybrid of X25519 and ML-KEM-768) |
| Cipher suites | `TLS_AES_256_GCM_SHA384`, `TLS_AES_128_GCM_SHA256`, `TLS_CHACHA20_POLY1305_SHA256` |
| Server certificate | Self-signed, generated at enclave startup; not validated by the client |
| Client authentication | None |
| Session resumption / 0-RTT | Disabled |
| Implementation | `rustls` with the `aws-lc-rs` cryptography provider |

Both endpoints offer X25519MLKEM768 as their only key exchange group, so a
handshake fails rather than falling back to a classical-only key exchange.
The shared secret combines the results of X25519 and ML-KEM-768 and stays
secret as long as either of the two remains unbroken.

### TLS Exporter

Both endpoints derive the same 32-byte value from the TLS session through the
exporter interface (RFC 8446, Section 7.5):

```text
exporter = TLS-Exporter(label, context, length)
```

| Parameter | Value |
| --------- | ----- |
| Label | `EXPERIMENTAL-Humane-RAFW-NE-attestation` |
| Context | Empty |
| Length | 32 bytes |

The exporter value is derived from the exporter master secret, which depends
on the key exchange result and on the hash of the whole handshake transcript.
It is therefore:

1. **Unique to the TLS session** — two distinct handshakes yield different
   values.
2. **Known only to the two endpoints** of that session.
3. **Independent of the traffic keys** — disclosing it (e.g., by publishing an
   attestation document) does not help to decrypt the session.

### Attestation Binding (user_data)

The attestation document's `user_data` field is set to:

```text
user_data = exporter
```

The client independently derives the same value from its own end of the TLS
session and verifies it matches the one in the attestation document. A match
proves that the TLS session the client is using terminates inside the attested
enclave.

If an attacker (e.g., the proxy) terminates the client's TLS session itself
and opens a second TLS session to the enclave, the two sessions have different
exporter values. The enclave only attests to the exporter value of the second
session, which the client rejects.

## Attestation Verification

The client performs the following checks on the attestation document returned
by the `attest` response:

### Attestation Document Structure

The attestation document is a **COSE_Sign1** structure (CBOR Object Signing and
Encryption). Its payload is a CBOR map containing:

| Field | Type | Description |
| ----- | ---- | ----------- |
| `pcrs` | `Map<u32, bytes>` | Platform Configuration Registers (SHA-384) |
| `user_data` | `bytes` | Application-defined data (session binding) |
| `nonce` | `bytes` | Random nonce from NSM |
| `certificate` | `bytes` | Leaf X.509 certificate (DER) |
| `cabundle` | `[bytes]` | Intermediate CA certificates (DER) |

### Verification Steps

```mermaid
flowchart TD
    A[Receive attestation_document_b64] --> B[Base64 decode → CBOR bytes]
    B --> C[Parse COSE_Sign1 envelope]
    C --> D[Extract CBOR payload]
    D --> E[Parse AttestationPayload]

    E --> F{Step 1: Certificate Chain}
    F --> F1[Load AWS Nitro root CA from root.pem]
    F1 --> F2[For each cert in cabundle:<br/>verify ECDSA-SHA384 signature<br/>against issuer]
    F2 --> F3[Verify leaf cert signature<br/>against last intermediate]

    E --> G{Step 2: COSE Signature}
    G --> G1[Extract leaf cert public key]
    G1 --> G2[Verify COSE_Sign1 signature<br/>using leaf public key]

    E --> H{Step 3: Report Contents}
    H --> H1[Check PCR0 == expected PCR0]
    H1 --> H2[Check PCR1 == expected PCR1]
    H2 --> H3[Check PCR2 == expected PCR2]
    H3 --> H4["Check user_data ==<br/>TLS exporter value"]

    F3 --> I{All checks pass?}
    G2 --> I
    H4 --> I
    I -->|Yes| J["Attestation Verified"]
    I -->|No| K["Reject (abort session)"]
```

### Certificate Chain Verification

The certificate chain is verified from root to leaf:

```text
AWS Nitro Root CA (root.pem)
  └── signs → Intermediate CA 1 (cabundle[0])
        └── signs → Intermediate CA 2 (cabundle[1])
              └── signs → ...
                    └── signs → Leaf Certificate (certificate)
```

Each signature is verified using **ECDSA with SHA-384** (P-384 curve), which is
the signature algorithm used by AWS Nitro Enclaves.

### PCR Values

| PCR | Content |
| --- | ------- |
| PCR0 | Hash of the enclave image (EIF) |
| PCR1 | Hash of the Linux kernel and bootstrap |
| PCR2 | Hash of the application code |

PCR values are SHA-384 hashes (48 bytes). The expected values are obtained from
the output of `nitro-cli build-enclave` and stored in `client-configs.json` as
hex strings.

## On-Demand Attestation (`attest` Request)

The client can request a fresh attestation document at any time during the
session using the `attest` request type:

```json
{
  "type": "attest",
  "nonce_b64": null
}
```

Behavior depends on whether the optional field is provided:

| `nonce_b64` | Behavior |
| ----------- | -------- |
| provided | Used as the `nonce` of the attestation document |
| omitted | The enclave generates a random nonce |

`user_data` is always the TLS exporter value of the session that carries the
request.

## Security Properties

### What the Protocol Guarantees

1. **Enclave identity** — PCR verification ensures the client is communicating
   with the exact expected enclave image.
2. **Session binding** — The `user_data` field in the attestation document
   cryptographically binds the attestation to the specific TLS session
   (through the TLS exporter value). The session therefore terminates inside
   the attested enclave, not at the proxy or any other intermediary.
3. **Confidentiality & integrity** — Requests and responses are protected by
   the TLS 1.3 record layer. A network attacker (or the untrusted proxy) can
   neither read them nor modify them without detection.
4. **Post-quantum cryptography** — The key exchange uses the post-quantum hybrid
   X25519MLKEM768. Traffic recorded today stays confidential even if the attacker
   later obtains a cryptographically relevant quantum computer.
   See also [Limitations](#limitations).
5. **Session isolation** — Each session is a separate TLS session with its own
   keys. Only the two endpoints of a session can issue requests or read
   responses within it.
6. **Forward secrecy** — Ephemeral key shares are generated per TLS session,
   and session resumption is disabled; compromising one session does not
   affect others.
7. **Hardware-rooted trust** — The attestation document is signed by the Nitro
   Hypervisor via the Nitro Secure Module, whose certificate chain roots to the
   AWS Nitro Enclaves root CA.
   The Nitro hypervisor is secure-booted with the aid of the hardware
   components of the Nitro System.

### Limitations

- **Authentication is not post-quantum** — The attestation document and its
  certificate chain are currently signed with ECDSA P-384, as defined by AWS
  Nitro Enclaves. Only the confidentiality of the TLS session is protected
  against quantum attackers; an attacker could, in principle, forge these
  signatures while a session is being established could impersonate an enclave.
- **Availability** — The proxy relays every byte and can drop or close
  connections at will. As with TEEs, the threat model of Nitro Enclaves excludes
  such availability attacks.

### Trust Assumptions

- The **AWS Nitro hypervisor and NSM** are trusted to correctly isolate the
  enclave and produce authentic attestation documents.
- The **proxy is untrusted** — it relays TLS records but cannot decrypt or
  tamper with them (integrity is ensured by the TLS record protection and
  attestation verification).
- The **client** trusts the AWS Nitro root CA certificate (`root.pem`) obtained
  from AWS, and sends nothing confidential before the attestation verification
  succeeds.

## Major Changes (v0.2.0)

Earlier versions of Humane-RAFW-NE built the secure channel at the application
layer: the client and the enclave ran an ECDH key exchange through JSON messages,
derived their own keys, and encrypted individual values. The current protocol
delegates the channel to TLS 1.3 and binds the attestation to the TLS session
instead. This section summarizes the differences.

### From ECDH to TLS Exporter Binding

| Aspect | ECDH-based protocol | Current protocol |
| ------ | ------------------- | ---------------- |
| Key exchange | Ephemeral ECDH on NIST P-256, carried by the `init` and `key-exchange` messages | TLS 1.3 handshake with X25519MLKEM768 |
| Keys | SK, MK, and VK derived by the application as `HMAC-SHA256(shared_secret, label)` | Derived and held by the TLS stack |
| Payload protection | AES-128-GCM applied by the application to each value (SK for requests, MK for responses) | TLS record layer, covering whole messages |
| Attestation binding | `user_data = SHA-256(client_pub \|\| enclave_pub \|\| VK)` | `user_data = exporter` |
| Session | Identified by a `session_id` issued by the enclave | The TLS session itself |
| Session close | Challenge-response with `HMAC-SHA256(SK, challenge)` | TLS `close_notify` alert |
| Client ↔ Proxy | One HTTP `POST` per message | One TCP connection per session, relayed as-is |
| Enclave entropy | Session IDs, nonces, and ECDH private keys taken from NSM random bytes | Attestation nonces taken from NSM random bytes; TLS key material generated by the random generator of AWS-LC |

The application no longer derives keys or performs encryption of its own.
VK, whose only purpose was to tie the attestation document to the key
exchange, is superseded by the TLS exporter value: both are secrets that only
the two endpoints of the key exchange can compute, and the exporter value
additionally covers the whole handshake transcript.

#### Messages

| Message | Change |
| ------- | ------ |
| `init` | Removed. A session starts with the TLS handshake. |
| `key-exchange` | Removed. The attestation document is obtained with `attest`. |
| `attest` | `session_id` and `user_data_b64` removed; `nonce_b64` unchanged. |
| `add` | `session_id` removed. `x`, `y`, and `sum` are plain `u32` values instead of `EncryptedBlob`. |
| `close-challenge`, `close`, `close-ok` | Removed. The client closes the TLS session. |
| `EncryptedBlob` | Removed. |

`attest` no longer accepts `user_data_b64`: `user_data` is reserved for the
session binding. If the enclave attested to `user_data` chosen by the
requester, an attacker in the middle could ask it for a document carrying the
exporter value of the attacker's own TLS session with the client, which would
defeat the binding.

#### Transport

- The client connects to the proxy with plain TCP and speaks TLS to the
  enclave, instead of sending one HTTP `POST /` request per message.
- The 4-byte length-prefixed framing, formerly used only between the proxy and
  the enclave, now frames the messages inside the TLS session.

#### Command-Line Arguments

| Component | Change |
| --------- | ------ |
| Proxy | `--vsock-buffer-size` removed. `--ip` and `--port` now bind a TCP listener instead of an HTTP server. |
| Enclave | `--vsock-buffer-size` replaced by `--max-request-size`. |

`client-configs.json` keeps its format; `server-ip` and `server-port` now
designate the TCP endpoint of the proxy.

## References

- AWS.
  [AWS Whitepaper - The Security Design of the AWS Nitro System](https://docs.aws.amazon.com/pdfs/whitepapers/latest/security-design-of-aws-nitro-system/security-design-of-aws-nitro-system.pdf),
  (PDF).
- AWS.
  [User Guide - AWS Nitro Enclaves](https://docs.aws.amazon.com/pdfs/enclaves/latest/user/enclaves-user.pdf)
  (PDF).
- AWS.
  [User Guide - Amazon Elastic Compute Cloud](https://docs.aws.amazon.com/pdfs/AWSEC2/latest/UserGuide/ec2-ug.pdf)
  (PDF), pp. 3070-3103.
- AWS.
  [Nitro Enclaves Command Line Interface (Nitro CLI)](https://github.com/aws/aws-nitro-enclaves-cli),
  GitHub repository.
- AWS.
  [Nitro Secure Module library](https://github.com/aws/aws-nitro-enclaves-nsm-api),
  GitHub repository.
- AWS Labs.
  [AutoCorrode](https://github.com/awslabs/AutoCorrode),
  GitHub repository.
- J.D. Bean, KarimAllah Raslan, and Nathan Chong (AWS).
  Introducing Nitro Isolation Engine: Transparency through Mathematics,
  *AWS re:Invent 2025*.
  [[video]](https://www.youtube.com/watch?v=hqqKi3E-oG8)
- B. Cook, K. Khazem, D. Kroening, S. Tasiran, M. Tautschnig and M.R. Tuttle.
  Model Checking Boot Code from AWS Data Centers.
  In *Proceedings of Computer Aided Verification. CAV 2018.*
  Lecture Notes in Computer Science, Vol. 10982. Springer Cham, 2018.
  DOI: [10.1007/978-3-319-96142-2_28](https://doi.org/10.1007/978-3-319-96142-2_28)
- K. Kwiatkowski, P. Kampanakis, B. Westerbaan, and D. Stebila.
  [Post-quantum hybrid ECDHE-MLKEM Key Agreement for TLSv1.3](https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/),
  IETF Internet-Draft.
- Dominic Mulligan (AWS).
  Nitro Isolation Engine: formally verifying a production hypervisor,
  *Logic and Semantics Seminar (Computer Laboratory)*.
  [[abstract]](https://talks.cam.ac.uk/talk/index/243943)
- Tobias Nipkow, Markus Wenzel, Lawrence C. Paulson.
  *Isabelle/HOL — A Proof Assistant for Higher-Order Logic*,
  Springer-Verlag Berlin Heidelberg, 2002.
  DOI: [10.1007/3-540-45949-9](https://doi.org/10.1007/3-540-45949-9)
- NIST.
  [Module-Lattice-Based Key-Encapsulation Mechanism Standard](https://doi.org/10.6028/NIST.FIPS.203),
  FIPS 203, 2024.
- E. Rescorla.
  [Keying Material Exporters for Transport Layer Security (TLS)](https://www.rfc-editor.org/rfc/rfc5705),
  RFC 5705, 2010.
- E. Rescorla.
  [The Transport Layer Security (TLS) Protocol Version 1.3](https://www.rfc-editor.org/rfc/rfc8446),
  RFC 8446, 2018.
- Tim Sheard, Aaron Stump, and Stephanie Weirich.
  Language-based verification will change the world.
  In *Proceedings of FoSER '10.*
  Association for Computing Machinery, New York, NY, USA, 343–348, 2010.
  DOI: [10.1145/1882362.1882432](https://doi.org/10.1145/1882362.1882432)
- S. Whited.
  [Channel Bindings for TLS 1.3](https://www.rfc-editor.org/rfc/rfc9266),
  RFC 9266, 2022.
