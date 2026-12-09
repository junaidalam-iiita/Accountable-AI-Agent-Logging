//! WDAL: witnessed DAG audit log.
//!
//! Reference implementation accompanying the TDSC manuscript. All
//! signatures are augmented BLS signatures (min-sig variant on BLS12-381:
//! signatures in G1, public keys in G2) under hash-chain epoch keys whose
//! public keys are committed in a Merkle tree at registration.

pub mod merkle;
pub mod keys;
pub mod proto;
pub mod log;
pub mod audit;
pub mod blame;
pub mod baselines;
pub mod stats;
pub mod sim;

use sha2::{Digest, Sha256};

pub type H32 = [u8; 32];

/// Domain-separation tag for hash-to-curve (RFC 9380 suite for G1).
pub const DST: &[u8] = b"AAL-V01-CS01-with-BLS12381G1_XMD:SHA-256_SSWU_RO_";

/// Injective hash of a sequence of byte strings (each length-prefixed).
pub fn h(parts: &[&[u8]]) -> H32 {
    let mut s = Sha256::new();
    for p in parts {
        s.update((p.len() as u64).to_le_bytes());
        s.update(p);
    }
    s.finalize().into()
}

/// Object tags used for domain separation of signed messages.
pub mod tag {
    pub const ACT: &[u8; 3] = b"ACT";
    pub const RCP: &[u8; 3] = b"RCP";
    /// Witness acceptance of a statement in phase 1, on H(m).
    pub const ACC: &[u8; 3] = b"ACC";
    pub const PRM: &[u8; 3] = b"PRM";
    pub const CKP: &[u8; 3] = b"CKP";
    pub const LCP: &[u8; 3] = b"LCP"; // log server's own signature on a checkpoint
    pub const DLG: &[u8; 3] = b"DLG";
    pub const REV: &[u8; 3] = b"REV";
    /// Key record: sub-agent spawn or rotation to a fresh chain.
    pub const KEY: &[u8; 3] = b"KEY";
    /// Witness refusal of a statement (before execution).
    pub const REJ: &[u8; 3] = b"REJ";
    /// Committee member's statement that the log server did not deliver a
    /// checkpoint for an epoch by its deadline (blame case 7).
    pub const MSD: &[u8; 3] = b"MSD";
    /// Committee relay (Blame case 9): a member's statement that it forwarded
    /// a submission to the log server and received neither a promise nor a
    /// signed rejection within the delay bound.
    pub const TMO: &[u8; 3] = b"TMO";
    /// Log server's signed rejection of a submission that fails a hard
    /// check; it lets a relaying committee member tell an answer from silence.
    pub const NAK: &[u8; 3] = b"NAK";
}

/// Augmented message: tag || rt || epoch || body. The tag and rt have
/// fixed length, so the encoding is injective.
pub fn aug_msg(tag: &[u8; 3], rt: &H32, epoch: u32, body: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(3 + 32 + 4 + body.len());
    m.extend_from_slice(tag);
    m.extend_from_slice(rt);
    m.extend_from_slice(&epoch.to_le_bytes());
    m.extend_from_slice(body);
    m
}
