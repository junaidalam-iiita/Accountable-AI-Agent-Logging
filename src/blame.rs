//! Blame: publicly verifiable evidence of misbehaviour.

use crate::audit::{log_sig_ok, verify_cosig, verify_epoch, verify_one, AuditError, AuditState, Directory};
use crate::merkle::Frontier;
use crate::proto::Record;

use crate::merkle::verify_inclusion;
use crate::keys::PartyPub;
use crate::proto::{Checkpoint, Deleg, KeyRec, Promise, Rcpt, SignedCheckpoint, Stmt};
use crate::{aug_msg, tag, H32};
use blst::min_sig::Signature;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Culprit {
    LogServer,
    Agent(u32),
    Member(u32),
    Witness(u32),
}

pub enum Evidence {
    /// Case 1: promise for position pos, but the cosigned checkpoint shows
    /// a different leaf there (with inclusion proof) or is too short.
    Omission { promise: Promise, scp: SignedCheckpoint, leaf_at_pos: Option<(H32, Vec<H32>)> },
    /// Case 2: two log-server-signed checkpoints for the same epoch.
    LogEquivocation { a: (Checkpoint, Signature), b: (Checkpoint, Signature) },
    /// Case 3: two agent-signed statements with the same counter.
    AgentEquivocation { s1: Stmt, sig1: Signature, s2: Stmt, sig2: Signature },
    /// Case 4: two cosigned checkpoints for the same epoch.
    CommitteeConflict { a: SignedCheckpoint, b: SignedCheckpoint },
    /// Case 5: a log prefix whose records and aggregates match checkpoints
    /// signed by the log server, but which fails a hard audit check.
    InvalidView { prefix: Vec<(Vec<Record>, Option<Signature>, SignedCheckpoint)> },
    /// Case 6: two receipts by the same witness for one statement, with
    /// different contents (for example, one handed to the agent and another
    /// logged). An honest witness signs one receipt per statement.
    DoubleReceipt { r1: Rcpt, sig1: Signature, r2: Rcpt, sig2: Signature },
    /// Case 7: a promise for epoch t and missed-seal statements for t from
    /// at least k committee members, each signed in a later epoch. An honest
    /// member signs one only if it holds no checkpoint of t with k valid
    /// cosignatures by the deadline (even if it cosigned one itself), and
    /// then never cosigns one for t.
    MissedSeal { promise: Promise, stmts: Vec<(u32, u32, Signature)> },
    /// Case 8: a statement with the witness's acceptance, the opening of its
    /// request commitment, and a prefix of its delegation chain (each link
    /// signed by its issuer) whose caveats for the statement's tool do not
    /// admit the opened arguments. An honest witness checks every caveat of
    /// the chain before it accepts, so it never signs such an acceptance.
    CaveatViolation { stmt: Stmt, acc: Signature, req: Vec<u8>, rho: H32, chain: Vec<(Deleg, Signature)> },
    /// Case 9: timeout statements by at least k distinct committee members
    /// on one forwarded statement hash and epoch. An honest member signs one
    /// only after it forwarded the submission and received neither a promise
    /// nor a signed rejection within the delay bound, so with fewer than k
    /// corrupt members and the bound of assumption (iv-b) an honest log
    /// server is never output.
    Censorship { h: H32, epoch: u32, tmos: Vec<(u32, u32, Signature)> },
}

/// A key record (KEY) carried in evidence, with the inclusion proof that
/// places its leaf at position `pos` of a cosigned checkpoint. Blame uses a
/// key chain outside the directory only if such a record admits it.
#[derive(Clone)]
pub struct KeyProof {
    pub rec: KeyRec,
    pub sig: Signature,
    pub scp: SignedCheckpoint,
    pub pos: u64,
    pub path: Vec<H32>,
}

/// Bound on the length of a chain of key records (spawn of a spawn ...).
const KEY_DEPTH: u8 = 8;

fn sig_under(p: &PartyPub, t: u32, tg: &[u8; 3], body: &[u8], s: &Signature) -> bool {
    if !p.covers(t) {
        return false;
    }
    let (pk, path) = p.epk_with_path(t);
    crate::keys::check_epk_at(&p.rt, p.t_start, p.t_max, t, &pk, &path) && verify_one(&pk, &aug_msg(tg, &p.rt, t, body), s)
}

/// Whether a key record in the evidence admits its chain: it has the shape
/// of a rotation (by the party itself, starting in the next epoch) or of a
/// spawn (a party not in the directory, starting in the record's epoch), no
/// other spawn in the evidence claims the same party, its leaf is included
/// in a checkpoint cosigned by the committee, and its issuer signed it with
/// the chain in effect at the record's epoch.
fn key_proof_ok(dir: &Directory, keys: &[KeyProof], kp: &KeyProof, depth: u8) -> bool {
    let k = &kp.rec;
    let shape = if k.party == k.issuer {
        k.t_start == k.epoch + 1
    } else {
        !dir.parties.contains_key(&k.party)
            && k.t_start == k.epoch
            && !keys.iter().any(|o| o.rec.party == k.party && o.rec.issuer != o.rec.party && o.rec.rt != k.rt)
    };
    if !shape || !k.t_max.is_power_of_two() {
        return false;
    }
    let leaf = Record::Key(k.clone()).leaf();
    if !cp_ok(dir, &kp.scp) || !verify_inclusion(kp.pos, kp.scp.cp.size, &leaf, &kp.path, &kp.scp.cp.root) {
        return false;
    }
    match chain_for(dir, keys, k.issuer, k.epoch, depth) {
        Some(ip) => sig_under(ip, k.epoch, tag::KEY, &k.ser(), &kp.sig),
        None => false,
    }
}

/// The chain that signs for `id` in epoch `t` according to Blame: a chain
/// admitted by a key record in the evidence (the latest start wins, and a
/// rotation supersedes the directory chain from its start), else the
/// directory chain. A chain that is merely published is not used.
fn chain_for<'a>(dir: &'a Directory, keys: &[KeyProof], id: u32, t: u32, depth: u8) -> Option<&'a PartyPub> {
    let mut best: Option<&PartyPub> = None;
    let mut superseded = false;
    if depth > 0 {
        for kp in keys.iter().filter(|k| k.rec.party == id) {
            let Some(p) = dir.dyn_pubs.get(&kp.rec.rt) else { continue };
            if p.id != id || p.rt != kp.rec.rt || p.t_start != kp.rec.t_start || p.t_max != kp.rec.t_max {
                continue;
            }
            if !key_proof_ok(dir, keys, kp, depth - 1) {
                continue;
            }
            if t >= p.t_start {
                superseded = true;
            }
            if p.covers(t) && best.is_none_or(|b| p.t_start > b.t_start) {
                best = Some(p);
            }
        }
    }
    if best.is_some() {
        return best;
    }
    if superseded {
        return None;
    }
    dir.parties.get(&id).filter(|p| p.covers(t))
}

fn party_sig_ok(dir: &Directory, keys: &[KeyProof], id: u32, t: u32, tg: &[u8; 3], body: &[u8], s: &Signature) -> bool {
    match chain_for(dir, keys, id, t, KEY_DEPTH) {
        Some(p) => sig_under(p, t, tg, body, s),
        None => false,
    }
}

fn cp_ok(dir: &Directory, scp: &SignedCheckpoint) -> bool {
    party_sig_ok(dir, &[], dir.log_server, scp.cp.epoch, tag::LCP, &scp.cp.ser(), &scp.log_sig)
        && verify_cosig(dir, scp).is_ok()
}

/// Body of a missed-seal statement for epoch t.
/// Body of a relay timeout statement: the hash of the forwarded statement and
/// the epoch in which it was forwarded.
pub fn timeout_body(h: &H32, t: u32) -> Vec<u8> {
    let mut v = b"TIMEOUT".to_vec();
    v.extend_from_slice(h);
    v.extend_from_slice(&t.to_le_bytes());
    v
}

pub fn missed_seal_body(t: u32) -> Vec<u8> {
    let mut v = b"MISSED".to_vec();
    v.extend_from_slice(&t.to_le_bytes());
    v
}

/// Blame on evidence whose signers all use directory chains.
pub fn blame(dir: &Directory, ev: &Evidence) -> Vec<Culprit> {
    blame_with_keys(dir, ev, &[])
}

/// Blame on evidence that may involve key chains outside the directory; each
/// such chain must be admitted by a key record in `keys`.
pub fn blame_with_keys(dir: &Directory, ev: &Evidence, keys: &[KeyProof]) -> Vec<Culprit> {
    match ev {
        Evidence::Omission { promise, scp, leaf_at_pos } => {
            let body = Promise::body(promise.epoch, promise.pos, &promise.leaf);
            if !party_sig_ok(dir, keys, dir.log_server, promise.epoch, tag::PRM, &body, &promise.sig) {
                return vec![];
            }
            if !cp_ok(dir, scp) || scp.cp.epoch < promise.epoch {
                return vec![];
            }
            if promise.pos >= scp.cp.size {
                return vec![Culprit::LogServer];
            }
            match leaf_at_pos {
                Some((leaf, proof))
                    if leaf != &promise.leaf
                        && verify_inclusion(promise.pos, scp.cp.size, leaf, proof, &scp.cp.root) =>
                {
                    vec![Culprit::LogServer]
                }
                _ => vec![],
            }
        }
        Evidence::LogEquivocation { a, b } => {
            if a.0.epoch == b.0.epoch
                && a.0 != b.0
                && party_sig_ok(dir, keys, dir.log_server, a.0.epoch, tag::LCP, &a.0.ser(), &a.1)
                && party_sig_ok(dir, keys, dir.log_server, b.0.epoch, tag::LCP, &b.0.ser(), &b.1)
            {
                vec![Culprit::LogServer]
            } else {
                vec![]
            }
        }
        Evidence::AgentEquivocation { s1, sig1, s2, sig2 } => {
            if s1.agent == s2.agent
                && s1.ctr == s2.ctr
                && s1 != s2
                && party_sig_ok(dir, keys, s1.agent, s1.epoch, tag::ACT, &s1.ser(), sig1)
                && party_sig_ok(dir, keys, s2.agent, s2.epoch, tag::ACT, &s2.ser(), sig2)
            {
                vec![Culprit::Agent(s1.agent)]
            } else {
                vec![]
            }
        }
        Evidence::InvalidView { prefix } => {
            let mut st = AuditState::default();
            for (recs, agg, scp) in prefix {
                // The evidence must bind the log server: the records and the
                // aggregate must be exactly what its signed checkpoint commits to.
                let mut f: Frontier = st.frontier.clone();
                for r in recs {
                    f.push(r.leaf());
                }
                let h_agg = agg.as_ref().map(|s| crate::h(&[b"AGG", &s.compress()])).unwrap_or([0u8; 32]);
                if f.root() != scp.cp.root || f.size != scp.cp.size || h_agg != scp.cp.h_agg || !log_sig_ok(dir, scp) {
                    return vec![];
                }
                match verify_epoch(&mut st, dir, recs, agg.as_ref(), scp, true) {
                    Ok(_) => continue,
                    // A missing or invalid cosignature is not the log server's fault.
                    Err(AuditError::Cosig(_)) => return vec![],
                    Err(_) => return vec![Culprit::LogServer],
                }
            }
            vec![]
        }
        Evidence::DoubleReceipt { r1, sig1, r2, sig2 } => {
            if r1.witness == r2.witness
                && r1.h_stmt == r2.h_stmt
                && r1 != r2
                && party_sig_ok(dir, keys, r1.witness, r1.epoch, tag::RCP, &r1.ser(), sig1)
                && party_sig_ok(dir, keys, r2.witness, r2.epoch, tag::RCP, &r2.ser(), sig2)
            {
                vec![Culprit::Witness(r1.witness)]
            } else {
                vec![]
            }
        }
        Evidence::MissedSeal { promise, stmts } => {
            let body = Promise::body(promise.epoch, promise.pos, &promise.leaf);
            if !party_sig_ok(dir, keys, dir.log_server, promise.epoch, tag::PRM, &body, &promise.sig) {
                return vec![];
            }
            let mut members = std::collections::HashSet::new();
            for (m, t_sig, s) in stmts {
                if dir.committee.contains(m)
                    && *t_sig > promise.epoch
                    && party_sig_ok(dir, keys, *m, *t_sig, tag::MSD, &missed_seal_body(promise.epoch), s)
                {
                    members.insert(*m);
                }
            }
            if members.len() >= dir.threshold {
                vec![Culprit::LogServer]
            } else {
                vec![]
            }
        }
        Evidence::Censorship { h, epoch, tmos } => {
            let mut members = std::collections::HashSet::new();
            for (m, t_sig, s) in tmos {
                if dir.committee.contains(m) && *t_sig >= *epoch && party_sig_ok(dir, keys, *m, *t_sig, tag::TMO, &timeout_body(h, *epoch), s) {
                    members.insert(*m);
                }
            }
            if members.len() >= dir.threshold {
                vec![Culprit::LogServer]
            } else {
                vec![]
            }
        }
        Evidence::CaveatViolation { stmt, acc, req, rho, chain } => {
            if !party_sig_ok(dir, keys, stmt.witness, stmt.epoch, tag::ACC, &stmt.acc_msg(), acc) {
                return vec![];
            }
            if crate::sim::commit(b"REQ", req, rho) != stmt.h_req {
                return vec![];
            }
            let args = serde_json::from_slice::<serde_json::Value>(req).ok().and_then(|v| v.get("a").cloned()).unwrap_or(serde_json::Value::Null);
            let mut expect = stmt.h_dlg;
            let mut violated = false;
            for (d, sig) in chain {
                if d.hash() != expect || !party_sig_ok(dir, keys, d.issuer, d.epoch, tag::DLG, &d.ser(), sig) {
                    return vec![];
                }
                violated |= d.caveats.iter().filter(|c| c.tool == stmt.tool && !c.is_once()).any(|c| !c.admits(&args));
                expect = d.parent;
            }
            if violated {
                vec![Culprit::Witness(stmt.witness)]
            } else {
                vec![]
            }
        }
        Evidence::CommitteeConflict { a, b } => {
            if a.cp.epoch != b.cp.epoch || a.cp == b.cp {
                return vec![];
            }
            if verify_cosig(dir, a).is_err() || verify_cosig(dir, b).is_err() {
                return vec![];
            }
            dir.committee
                .iter()
                .enumerate()
                .filter(|(i, _)| a.bitmap[*i] && b.bitmap[*i])
                .map(|(_, id)| Culprit::Member(*id))
                .collect()
        }
    }
}
