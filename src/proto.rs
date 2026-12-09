//! Records, receipts, delegations, promises and checkpoints, with a
//! deterministic injective serialization.

use crate::{h, tag, H32};
use blst::min_sig::Signature;

fn put32(v: &mut Vec<u8>, x: &H32) {
    v.extend_from_slice(x);
}

/// A cited parent: the parent's statement and the receipt through which
/// the agent received its result. Citing the receipt binds the merge to
/// the result the agent consumed; `rcpt` is zero when the agent cites a
/// statement whose receipt it does not hold.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Parent {
    pub stmt: H32,
    pub rcpt: H32,
}

/// Action statement, signed by the agent. `prev` names the agent's last
/// *completed* statement (one whose result it has received), so that it is
/// always at an earlier log position; statements issued in parallel share
/// the same `prev`. `h_req` is a hiding commitment H(REQ, req, rho) with
/// randomness rho known to the agent and the witness.
#[derive(Clone, Debug, PartialEq, Default)]
pub struct Stmt {
    pub agent: u32,
    pub witness: u32,
    pub epoch: u32,
    pub ctr: u64,
    pub prev: H32,
    pub parents: Vec<Parent>,
    pub h_req: H32,
    pub h_dlg: H32,
    pub tool: u16,
    /// Hash of the tool descriptor (MCP name, description and input schema)
    /// that the agent was shown. Signed by the agent and accepted by the
    /// witness, so a descriptor changed after delegation is recorded.
    pub h_desc: H32,
    /// Witness-computed data-flow edges: earlier statements whose results,
    /// held by this witness, occur in the opened request. Attached and
    /// signed by the witness (not by the agent), outside `ser`.
    pub wedges: Vec<H32>,
    /// Further witnesses whose acceptances the record carries (threshold
    /// witnessing, k = 1 + co.len()). Attached outside `ser`.
    pub co: Vec<u32>,
}

impl Stmt {
    pub fn ser(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(96 + 64 * self.parents.len() + 32);
        v.extend_from_slice(&self.agent.to_le_bytes());
        v.extend_from_slice(&self.witness.to_le_bytes());
        v.extend_from_slice(&self.epoch.to_le_bytes());
        v.extend_from_slice(&self.ctr.to_le_bytes());
        put32(&mut v, &self.prev);
        v.extend_from_slice(&(self.parents.len() as u32).to_le_bytes());
        for p in &self.parents {
            put32(&mut v, &p.stmt);
            put32(&mut v, &p.rcpt);
        }
        put32(&mut v, &self.h_req);
        put32(&mut v, &self.h_dlg);
        v.extend_from_slice(&self.tool.to_le_bytes());
        put32(&mut v, &self.h_desc);
        v
    }
    pub fn hash(&self) -> H32 {
        h(&[tag::ACT, &self.ser()])
    }
    /// The witness-attached part of a statement record.
    pub fn ext_ser(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(3 + 32 * self.wedges.len() + 4 * self.co.len());
        v.extend_from_slice(&(self.wedges.len() as u16).to_le_bytes());
        for e in &self.wedges {
            put32(&mut v, e);
        }
        v.push(self.co.len() as u8);
        for c in &self.co {
            v.extend_from_slice(&c.to_le_bytes());
        }
        v
    }
    /// What the primary witness signs under tag ACC: H(m), followed by its
    /// data-flow edges if it attaches any. Co-witnesses sign H(m) alone.
    pub fn acc_msg(&self) -> Vec<u8> {
        let mut v = self.hash().to_vec();
        for e in &self.wedges {
            v.extend_from_slice(e);
        }
        v
    }
    /// Inverse of `ser` (used by the networked experiment).
    pub fn de(b: &[u8]) -> Option<Self> {
        let mut r = Rd(b, 0);
        let s = Self::de_part(&mut r)?;
        r.end().then_some(s)
    }
    fn de_part(r: &mut Rd) -> Option<Self> {
        let s = Stmt {
            agent: r.u32()?,
            witness: r.u32()?,
            epoch: r.u32()?,
            ctr: r.u64()?,
            prev: r.h()?,
            parents: {
                let n = r.u32()? as usize;
                let mut v = Vec::with_capacity(n.min(1024));
                for _ in 0..n {
                    v.push(Parent { stmt: r.h()?, rcpt: r.h()? });
                }
                v
            },
            h_req: r.h()?,
            h_dlg: r.h()?,
            tool: r.u16()?,
            h_desc: r.h()?,
            wedges: vec![],
            co: vec![],
        };
        Some(s)
    }
    /// A statement record body: the agent's part, then the witness's part.
    pub fn de_record(b: &[u8]) -> Option<Self> {
        let mut r = Rd(b, 0);
        let mut s = Self::de_part(&mut r)?;
        let n = r.u16()? as usize;
        for _ in 0..n {
            s.wedges.push(r.h()?);
        }
        let k = *r.take(1)?.first()? as usize;
        for _ in 0..k {
            s.co.push(r.u32()?);
        }
        r.end().then_some(s)
    }
}

/// Little-endian reader for the fixed encodings.
struct Rd<'a>(&'a [u8], usize);
impl Rd<'_> {
    fn take(&mut self, n: usize) -> Option<&[u8]> {
        let s = self.0.get(self.1..self.1 + n)?;
        self.1 += n;
        Some(s)
    }
    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_le_bytes(self.take(2)?.try_into().ok()?))
    }
    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }
    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }
    fn h(&mut self) -> Option<H32> {
        self.take(32)?.try_into().ok()
    }
    fn end(&self) -> bool {
        self.1 == self.0.len()
    }
}

/// Receipt, signed by the witness and logged as its own record after the
/// action has been executed. `h_res` is a hiding commitment to the result.
#[derive(Clone, Debug, PartialEq)]
pub struct Rcpt {
    pub witness: u32,
    pub h_stmt: H32,
    pub h_res: H32,
    pub epoch: u32,
}

impl Rcpt {
    pub fn ser(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(72);
        v.extend_from_slice(&self.witness.to_le_bytes());
        put32(&mut v, &self.h_stmt);
        put32(&mut v, &self.h_res);
        v.extend_from_slice(&self.epoch.to_le_bytes());
        v
    }
    pub fn de(b: &[u8]) -> Option<Self> {
        let mut r = Rd(b, 0);
        let x = Rcpt { witness: r.u32()?, h_stmt: r.h()?, h_res: r.h()?, epoch: r.u32()? };
        r.end().then_some(x)
    }
    pub fn hash(&self) -> H32 {
        h(&[tag::RCP, &self.ser()])
    }
}

/// Delegation from issuer to subject over a scope (bitmask of tools).
/// Argument-level caveat on a delegation (macaroon-style): for calls of
/// `tool`, the request argument `arg` must take one of the `allow` values
/// (canonical JSON), and, if `max` is set, be a number not above it.
/// Caveats accumulate along a chain, so a child can only add restrictions.
/// The witness checks them on the opened request; the auditor sees only
/// the request commitment and checks them when a request is opened.
#[derive(Clone, Debug, PartialEq)]
pub struct Caveat {
    pub tool: u16,
    pub arg: String,
    pub allow: Vec<String>,
    pub max: Option<f64>,
}

impl Caveat {
    pub fn ser(&self, v: &mut Vec<u8>) {
        v.extend_from_slice(&self.tool.to_le_bytes());
        put_bytes(v, self.arg.as_bytes());
        v.extend_from_slice(&(self.allow.len() as u32).to_le_bytes());
        for a in &self.allow {
            put_bytes(v, a.as_bytes());
        }
        match self.max {
            Some(m) => {
                v.push(1);
                v.extend_from_slice(&m.to_le_bytes());
            }
            None => v.push(0),
        }
    }
    /// A one-shot caveat: the delegation admits a single action on `tool`
    /// (used for human approvals).
    pub fn once(tool: u16) -> Caveat {
        Caveat { tool, arg: ONCE.into(), allow: vec![], max: Some(1.0) }
    }
    pub fn is_once(&self) -> bool {
        self.arg == ONCE
    }
    /// Check a request of the form {"f": tool, "a": {arg: value, ...}}.
    pub fn admits(&self, args: &serde_json::Value) -> bool {
        if self.is_once() {
            return true; // enforced by the witness and checked by the audit
        }
        let Some(val) = args.get(&self.arg) else { return self.allow.is_empty() && self.max.is_none() };
        if !self.allow.is_empty() && !self.allow.iter().any(|a| serde_json::from_str::<serde_json::Value>(a).ok().as_ref() == Some(val)) {
            return false;
        }
        if let Some(m) = self.max {
            match val.as_f64() {
                Some(x) if x <= m => {}
                _ => return false,
            }
        }
        true
    }
}

/// Argument name reserved for one-shot caveats; it cannot clash with a
/// tool argument because tool arguments are identifiers.
pub const ONCE: &str = "#once";

fn put_bytes(v: &mut Vec<u8>, b: &[u8]) {
    v.extend_from_slice(&(b.len() as u32).to_le_bytes());
    v.extend_from_slice(b);
}

#[derive(Clone, Debug, PartialEq)]
pub struct Deleg {
    pub issuer: u32,
    pub subject: u32,
    pub scope: Vec<u64>, // bitmask over tool identifiers
    pub caveats: Vec<Caveat>,
    pub t_start: u32,
    pub t_end: u32,
    pub parent: H32, // hash of the parent delegation, zero for a root delegation
    pub epoch: u32,  // epoch of issuance
}

impl Deleg {
    pub fn ser(&self) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&self.issuer.to_le_bytes());
        v.extend_from_slice(&self.subject.to_le_bytes());
        v.extend_from_slice(&(self.scope.len() as u32).to_le_bytes());
        for w in &self.scope {
            v.extend_from_slice(&w.to_le_bytes());
        }
        v.extend_from_slice(&(self.caveats.len() as u32).to_le_bytes());
        for c in &self.caveats {
            c.ser(&mut v);
        }
        v.extend_from_slice(&self.t_start.to_le_bytes());
        v.extend_from_slice(&self.t_end.to_le_bytes());
        put32(&mut v, &self.parent);
        v.extend_from_slice(&self.epoch.to_le_bytes());
        v
    }
    pub fn hash(&self) -> H32 {
        h(&[tag::DLG, &self.ser()])
    }
    pub fn allows(&self, tool: u16) -> bool {
        let (w, b) = ((tool / 64) as usize, tool % 64);
        w < self.scope.len() && (self.scope[w] >> b) & 1 == 1
    }
    /// Attenuation: self's scope is a subset of parent's scope.
    pub fn within(&self, parent: &Deleg) -> bool {
        self.scope.iter().enumerate().all(|(i, w)| {
            let pw = parent.scope.get(i).copied().unwrap_or(0);
            w & !pw == 0
        }) && self.t_start >= parent.t_start
            && self.t_end <= parent.t_end
    }
}

pub fn scope_from(tools: &[u16]) -> Vec<u64> {
    let maxw = tools.iter().map(|t| (*t / 64) as usize).max().unwrap_or(0);
    let mut s = vec![0u64; maxw + 1];
    for t in tools {
        s[(*t / 64) as usize] |= 1 << (*t % 64);
    }
    s
}

/// Revocation of a delegation, signed by its issuer.
#[derive(Clone, Debug, PartialEq)]
pub struct Revoke {
    pub issuer: u32,
    pub h_dlg: H32,
    pub epoch: u32,
}

impl Revoke {
    pub fn ser(&self) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&self.issuer.to_le_bytes());
        put32(&mut v, &self.h_dlg);
        v.extend_from_slice(&self.epoch.to_le_bytes());
        v
    }
}

/// A record as stored in the log (signatures are held separately). An
/// action produces two records: its statement, logged before execution
/// with the agent's signature and the witness's acceptance, and its
/// receipt, logged after execution.
/// Key record: admits a key chain for `party` covering epochs
/// [t_start, t_start + t_max) with commitment `rt`. Signed by `issuer`.
/// Two uses: a parent agent spawning a sub-agent (issuer != party, party
/// not yet registered, t_start = current epoch), and rotation by a party
/// to a fresh chain (issuer == party, signed with the old chain, t_start =
/// next epoch).
/// Reasons a witness refuses a statement.
pub mod reason {
    /// The tool is outside the delegated scope, or the chain is invalid.
    pub const SCOPE: u8 = 1;
    /// An argument-level caveat is violated.
    pub const CAVEAT: u8 = 2;
    /// The witness is not bound to the tool.
    pub const BINDING: u8 = 3;
    /// The delegation was revoked by a revocation pushed to the witness
    /// directly by its issuer (it need not be logged yet).
    pub const REVOKED: u8 = 4;
    /// A one-shot delegation (for example a human approval) was already used.
    pub const USED: u8 = 5;
}

/// Refusal record: the agent's signed statement together with the
/// witness's signed refusal (tag REJ on H(m) and the reason). It is logged
/// instead of the statement, so an attempted action outside the agent's
/// authority is attributed to the agent and visible to the auditor. A
/// refused statement can never be logged as accepted or receive a receipt.
#[derive(Clone, Debug, PartialEq)]
pub struct Rej {
    pub stmt: Stmt,
    pub reason: u8,
}

impl Rej {
    pub fn body(h_stmt: &H32, reason: u8) -> Vec<u8> {
        let mut v = h_stmt.to_vec();
        v.push(reason);
        v
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct KeyRec {
    pub party: u32,
    pub issuer: u32,
    pub rt: H32,
    pub t_start: u32,
    pub t_max: u32,
    pub epoch: u32,
}

impl KeyRec {
    pub fn ser(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(52);
        v.extend_from_slice(&self.party.to_le_bytes());
        v.extend_from_slice(&self.issuer.to_le_bytes());
        put32(&mut v, &self.rt);
        v.extend_from_slice(&self.t_start.to_le_bytes());
        v.extend_from_slice(&self.t_max.to_le_bytes());
        v.extend_from_slice(&self.epoch.to_le_bytes());
        v
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Record {
    Stmt(Stmt),
    Rcpt(Rcpt),
    Deleg(Deleg),
    Revoke(Revoke),
    Key(KeyRec),
    Rej(Rej),
}

impl Record {
    pub fn ser(&self) -> Vec<u8> {
        match self {
            Record::Stmt(stmt) => {
                let mut v = vec![0u8];
                v.extend_from_slice(&stmt.ser());
                v.extend_from_slice(&stmt.ext_ser());
                v
            }
            Record::Rcpt(r) => {
                let mut v = vec![3u8];
                v.extend_from_slice(&r.ser());
                v
            }
            Record::Deleg(d) => {
                let mut v = vec![1u8];
                v.extend_from_slice(&d.ser());
                v
            }
            Record::Revoke(r) => {
                let mut v = vec![2u8];
                v.extend_from_slice(&r.ser());
                v
            }
            Record::Key(k) => {
                let mut v = vec![4u8];
                v.extend_from_slice(&k.ser());
                v
            }
            Record::Rej(r) => {
                let mut v = vec![5u8, r.reason];
                v.extend_from_slice(&r.stmt.ser());
                v
            }
        }
    }
    pub fn leaf(&self) -> H32 {
        crate::merkle::leaf_hash(&self.ser())
    }
    /// Inverse of `ser` for statement and receipt records.
    pub fn de(b: &[u8]) -> Option<Self> {
        match b.first()? {
            0 => Some(Record::Stmt(Stmt::de_record(&b[1..])?)),
            3 => Some(Record::Rcpt(Rcpt::de(&b[1..])?)),
            5 => Some(Record::Rej(Rej { reason: *b.get(1)?, stmt: Stmt::de(&b[2..])? })),
            _ => None,
        }
    }
    pub fn epoch(&self) -> u32 {
        match self {
            Record::Stmt(stmt) => stmt.epoch,
            Record::Rcpt(r) => r.epoch,
            Record::Deleg(d) => d.epoch,
            Record::Revoke(r) => r.epoch,
            Record::Key(k) => k.epoch,
            Record::Rej(r) => r.stmt.epoch,
        }
    }
    /// The (signer, tag, body) triples whose signatures the record carries.
    pub fn signed_parts(&self) -> Vec<(u32, &'static [u8; 3], Vec<u8>)> {
        match self {
            // The agent signs the statement; the witness that submits it in
            // phase 1 signs its acceptance of H(m). Both signatures enter
            // the epoch aggregate, so a statement that no witness accepted
            // fails the log server's (and the auditor's) signature check.
            // Co-witnesses (threshold witnessing) each add an acceptance of
            // H(m); the primary witness's acceptance also covers its
            // data-flow edges.
            Record::Stmt(stmt) => {
                let mut v = vec![(stmt.agent, tag::ACT, stmt.ser()), (stmt.witness, tag::ACC, stmt.acc_msg())];
                for c in &stmt.co {
                    v.push((*c, tag::ACC, stmt.hash().to_vec()));
                }
                v
            }
            Record::Rcpt(r) => vec![(r.witness, tag::RCP, r.ser())],
            Record::Deleg(d) => vec![(d.issuer, tag::DLG, d.ser())],
            Record::Revoke(r) => vec![(r.issuer, tag::REV, r.ser())],
            Record::Key(k) => vec![(k.issuer, tag::KEY, k.ser())],
            Record::Rej(r) => vec![(r.stmt.agent, tag::ACT, r.stmt.ser()), (r.stmt.witness, tag::REJ, Rej::body(&r.stmt.hash(), r.reason))],
        }
    }
}

/// Sequenced append promise.
#[derive(Clone, Debug)]
pub struct Promise {
    pub epoch: u32,
    pub pos: u64,
    pub leaf: H32,
    pub sig: Signature,
}

impl Promise {
    pub fn body(epoch: u32, pos: u64, leaf: &H32) -> Vec<u8> {
        let mut v = Vec::with_capacity(44);
        v.extend_from_slice(&epoch.to_le_bytes());
        v.extend_from_slice(&pos.to_le_bytes());
        v.extend_from_slice(leaf);
        v
    }
}

/// Checkpoint sealing an epoch.
#[derive(Clone, Debug, PartialEq)]
pub struct Checkpoint {
    pub epoch: u32,
    pub size: u64,
    pub root: H32,
    pub h_agg: H32,
    pub h_prev: H32,
}

impl Checkpoint {
    pub fn ser(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(108);
        v.extend_from_slice(&self.epoch.to_le_bytes());
        v.extend_from_slice(&self.size.to_le_bytes());
        put32(&mut v, &self.root);
        put32(&mut v, &self.h_agg);
        put32(&mut v, &self.h_prev);
        v
    }
    pub fn hash(&self) -> H32 {
        h(&[tag::CKP, &self.ser()])
    }
}

/// A checkpoint as published: log-server signature plus committee cosignature.
#[derive(Clone, Debug)]
pub struct SignedCheckpoint {
    pub cp: Checkpoint,
    pub log_sig: Signature,
    pub cosig: Signature,
    pub bitmap: Vec<bool>,
}
