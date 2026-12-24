//! Auditor: per-epoch verification of records, aggregate signatures,
//! epoch keys, record-DAG structure, delegation binding and checkpoints.

use crate::keys::{check_epk, check_epk_at, PartyPub};
use crate::merkle::Frontier;
use crate::proto::{Deleg, Record, SignedCheckpoint};
use crate::{aug_msg, h, tag, H32, DST};
use blst::min_sig::{PublicKey, Signature};
use blst::*;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::Instant;

/// Subgroup and identity check of a public key (G2), cached per key so
/// that each epoch key is validated once. Signatures are checked for G1
/// subgroup membership on every use (`sig_affine`, `verify(true, ..)`).
/// Both checks are needed for aggregation and batch verification to be
/// sound (small-subgroup elements could otherwise cancel).
pub fn key_valid(pk: &PublicKey) -> bool {
    use std::sync::{Mutex, OnceLock};
    static CACHE: OnceLock<Mutex<HashSet<[u8; 96]>>> = OnceLock::new();
    let c = CACHE.get_or_init(|| Mutex::new(HashSet::new()));
    let b = pk.compress();
    if c.lock().unwrap().contains(&b) {
        return true;
    }
    let ok = pk.validate().is_ok();
    if ok {
        c.lock().unwrap().insert(b);
    }
    ok
}

fn pk_affine(pk: &PublicKey) -> blst_p2_affine {
    let mut a = blst_p2_affine::default();
    let b = pk.compress();
    unsafe {
        assert_eq!(blst_p2_uncompress(&mut a, b.as_ptr()), BLST_ERROR::BLST_SUCCESS);
    }
    a
}

fn sig_affine(s: &Signature) -> Option<blst_p1_affine> {
    let mut a = blst_p1_affine::default();
    let b = s.compress();
    unsafe {
        if blst_p1_uncompress(&mut a, b.as_ptr()) != BLST_ERROR::BLST_SUCCESS {
            return None;
        }
        if !blst_p1_affine_in_g1(&a) {
            return None;
        }
    }
    Some(a)
}

/// Grouped aggregate verification:
/// e(agg, g2) == prod_j e(sum_{m in M_j} H(m), pk_j).
/// Cost: one hash-to-curve per message, one Miller loop per signer, one
/// final exponentiation.
pub fn grouped_verify(groups: &[(PublicKey, Vec<Vec<u8>>)], agg: &Signature) -> bool {
    let Some(sa) = sig_affine(agg) else { return false };
    let empty: [u8; 0] = [];
    unsafe {
        let mut acc = blst_fp12::default();
        let mut first = true;
        for (pk, msgs) in groups {
            if msgs.is_empty() {
                continue;
            }
            let mut sum = blst_p1::default();
            for (i, m) in msgs.iter().enumerate() {
                let mut p = blst_p1::default();
                blst_hash_to_g1(&mut p, m.as_ptr(), m.len(), DST.as_ptr(), DST.len(), empty.as_ptr(), 0);
                if i == 0 {
                    sum = p;
                } else {
                    let s2 = sum;
                    blst_p1_add_or_double(&mut sum, &s2, &p);
                }
            }
            let mut sum_a = blst_p1_affine::default();
            blst_p1_to_affine(&mut sum_a, &sum);
            if !key_valid(pk) {
                return false;
            }
            let pka = pk_affine(pk);
            let mut ml = blst_fp12::default();
            blst_miller_loop(&mut ml, &pka, &sum_a);
            if first {
                acc = ml;
                first = false;
            } else {
                let a2 = acc;
                blst_fp12_mul(&mut acc, &a2, &ml);
            }
        }
        if first {
            return false;
        }
        let mut lhs = blst_fp12::default();
        blst_miller_loop(&mut lhs, blst_p2_affine_generator(), &sa);
        blst_fp12_finalverify(&lhs, &acc)
    }
}

/// Ungrouped aggregate verification (one Miller loop per message).
pub fn ungrouped_verify(groups: &[(PublicKey, Vec<Vec<u8>>)], agg: &Signature) -> bool {
    let mut msgs: Vec<&[u8]> = vec![];
    let mut pks: Vec<&PublicKey> = vec![];
    for (pk, ms) in groups {
        for m in ms {
            msgs.push(m);
            pks.push(pk);
        }
    }
    agg.aggregate_verify(true, &msgs, DST, &pks, false) == BLST_ERROR::BLST_SUCCESS
}

pub fn verify_one(pk: &PublicKey, msg: &[u8], sig: &Signature) -> bool {
    key_valid(pk) && sig.verify(true, msg, DST, &[], pk, false) == BLST_ERROR::BLST_SUCCESS
}

/// Public directory: registered parties, principals, committee.
pub struct Directory {
    pub parties: HashMap<u32, PartyPub>,
    pub principals: HashSet<u32>,
    pub witnesses: HashSet<u32>,
    pub log_server: u32,
    pub committee: Vec<u32>,
    pub threshold: usize,
    /// Witnesses authorized to execute each tool (for example, only the
    /// payment provider for a payment tool). An action whose witness is
    /// not bound to its tool is recorded and reported.
    pub tool_witnesses: HashMap<u16, HashSet<u32>>,
    /// Receipt deadline in epochs: a statement of epoch e still without a
    /// receipt at the end of epoch e + rcpt_deadline is reported. It is
    /// derived from a deadline in time, D_rcpt, as ceil(D_rcpt / E), so
    /// that long-running tools are not penalized by short epochs.
    pub rcpt_deadline: u32,
    /// Key chains admitted by KEY records (sub-agents and rotated chains),
    /// as published by their parties for lazy distribution: commitment ->
    /// public chain. The auditor accepts such a chain only for a party and
    /// epochs that a KEY record logged earlier admits.
    pub dyn_pubs: HashMap<H32, PartyPub>,
    /// Descriptor hash approved for each tool (MCP name, description and
    /// input schema at registration). A statement naming another
    /// descriptor is reported (tool changed after approval).
    pub tool_desc: HashMap<u16, H32>,
    /// Number of witness acceptances required per tool (default 1).
    pub tool_quorum: HashMap<u16, usize>,
}

impl Directory {
    pub fn bound(&self, tool: u16, witness: u32) -> bool {
        self.tool_witnesses.get(&tool).is_some_and(|s| s.contains(&witness))
    }
    /// Whether a commitment is already in use (directory or published chains).
    pub fn rt_in_use(&self, rt: &H32) -> bool {
        self.dyn_pubs.contains_key(rt) || self.parties.values().any(|p| &p.rt == rt)
    }
    /// The published chain covering epoch t for `id` (latest start wins),
    /// without checking that a KEY record admits it. Not used by Audit or
    /// Blame, which admit a published chain only through a key record
    /// (`key_for` here, `blame::KeyProof` in Blame).
    pub fn pub_at(&self, id: u32, t: u32) -> Option<&PartyPub> {
        let dynamic = self.dyn_pubs.values().filter(|p| p.id == id && p.covers(t)).max_by_key(|p| p.t_start);
        dynamic.or_else(|| self.parties.get(&id).filter(|p| p.covers(t)))
    }
}

/// The chain that signs for `id` in epoch t, according to the directory and
/// the KEY records applied to `st`: (commitment, published chain). A chain
/// admitted by a KEY record supersedes earlier chains from its start.
pub fn key_for<'a>(dir: &'a Directory, st: &AuditState, id: u32, t: u32) -> Option<(H32, &'a PartyPub)> {
    if let Some(chains) = st.chains.get(&id) {
        if let Some((ts, rt, tm)) = chains.iter().filter(|(ts, _, tm)| t >= *ts && t - ts < *tm).max_by_key(|c| c.0) {
            let p = dir.dyn_pubs.get(rt)?;
            return (p.t_start == *ts && p.t_max == *tm && p.id == id).then_some((*rt, p));
        }
        // a rotation supersedes the directory chain from its start
        if chains.iter().any(|(ts, _, _)| t >= *ts) {
            return None;
        }
    }
    let p = dir.parties.get(&id)?;
    p.covers(t).then_some((p.rt, p))
}

/// Per-signer epoch key as published for one epoch (key plus Merkle path).
pub struct EpochKeys {
    pub keys: HashMap<u32, (PublicKey, Vec<H32>)>,
}

impl Directory {
    /// Whether a commitment is registered in the directory itself.
    pub fn rt_in_use_static(&self, rt: &H32) -> bool {
        self.parties.values().any(|p| &p.rt == rt)
    }
    pub fn epoch_keys(&self, t: u32, ids: &[u32]) -> EpochKeys {
        EpochKeys { keys: ids.iter().map(|i| (*i, self.parties[i].epk_with_path(t))).collect() }
    }
}

/// Incremental state of an auditor (and of the log server's validator).
#[derive(Default, Clone)]
pub struct AuditState {
    pub frontier: Frontier,
    /// Every logged statement: hash -> (position, agent, witness, epoch).
    pub stmt_pos: HashMap<H32, (u64, u32, u32, u32)>,
    /// Counters logged per agent (uniqueness, not order, is checked).
    pub counters: HashMap<u32, HashSet<u64>>,
    /// Statements still awaiting their receipt: hash -> (position, epoch).
    pub pending: HashMap<H32, (u64, u32)>,
    /// Statements that already have a receipt.
    pub receipted: HashSet<H32>,
    /// Delegations by hash: (delegation, position, effective).
    pub delegs: HashMap<H32, (Deleg, u64, bool)>,
    pub revoked: HashMap<H32, u64>,
    /// Leaves of the current epoch, to reject duplicates.
    pub epoch_leaves: HashSet<H32>,
    pub prev_cp: Option<SignedCheckpoint>,
    /// Chains admitted by KEY records: party -> (t_start, rt, t_max).
    pub chains: HashMap<u32, Vec<(u32, H32, u32)>>,
    /// Commitments admitted by KEY records (kept unique with the directory).
    pub used_rts: HashSet<H32>,
    /// Receipt hash of each receipted statement.
    pub rcpt_of: HashMap<H32, H32>,
    /// Receipts cited by later statements before the receipt was logged:
    /// parent statement -> (citing position, cited receipt hash).
    pub expect_rcpt: HashMap<H32, Vec<(u64, H32)>>,
    /// Refused statements: hash -> position of the refusal record.
    pub refused: HashMap<H32, u64>,
    /// Statements cited as a parent by some logged statement.
    pub cited: HashSet<H32>,
    /// Position of each statement's receipt.
    pub rcpt_pos: HashMap<H32, u64>,
    /// Counter and previous-statement link of each logged statement.
    pub stmt_meta: HashMap<H32, (u64, H32)>,
    /// Accepted statements per delegation (for one-shot caveats).
    pub dlg_uses: HashMap<H32, u32>,
}

/// Verdict on one record. Hard failures make the epoch invalid and are
/// the log server's fault; soft findings are facts about an agent's or
/// issuer's behaviour that the log records and the auditor reports.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub enum Finding {
    /// The agent already has a logged statement with this counter. With
    /// both statements this is also evidence for blame case 3.
    CounterReuse,
    /// `prev` is not a statement of the same agent at an earlier position.
    PrevMismatch,
    /// A cited parent is not a statement at an earlier position.
    DanglingParent,
    /// A cited parent's receipt, as cited by the agent, differs from the
    /// receipt its witness logged: the agent did not consume the result the
    /// witness receipted (reported at the citing statement's position,
    /// whichever of the two arrives first).
    ResultMismatch,
    /// The witness is not bound to the tool in the directory.
    WitnessNotBound,
    /// The action is not covered by an effective, unrevoked delegation chain.
    Unauthorized(String),
    /// A statement whose receipt was not logged by the receipt deadline.
    /// The statement carries the witness's acceptance, so the finding names
    /// the witness, which can answer it with the receipt's promise.
    Unreceipted,
    /// A receipt logged after its statement was reported as unreceipted.
    /// It is accepted and logged; the earlier finding stays, annotated by
    /// this one as late.
    LateReceipt,
    /// A delegation that does not attenuate its parent, or a revocation by
    /// a party other than the issuer: recorded but without effect.
    IneffectiveDelegation(String),
    /// A witness refused the statement before execution (reason code, see
    /// `proto::reason`). The refusal record carries the agent's signature,
    /// so the attempted action is attributed to the agent.
    Refused(u8),
    /// A receipted result that no statement cites as a parent, although
    /// the agent went on to a later step (a statement with a higher counter
    /// and a different previous-statement link). Computed on a closed view
    /// (`unconsumed_results`): provenance edges are asserted by the agent,
    /// and this makes their silent omission visible.
    UnconsumedResult,
    /// The statement names a tool descriptor other than the one approved
    /// for the tool in the directory: the tool's name, description or
    /// schema changed after approval (an MCP "rug pull"). Agent and witness
    /// both signed the descriptor hash.
    DescriptorChanged,
    /// Fewer witness acceptances than the directory requires for the tool.
    BelowQuorum,
    /// A second accepted statement under a delegation with a one-shot
    /// caveat, such as a human approval of one action.
    ApprovalReused,
}

#[derive(Default, Debug, Clone, serde::Serialize)]
pub struct EpochReport {
    pub epoch: u32,
    pub records: usize,
    pub signatures: usize,
    pub signers: usize,
    /// (position, finding) for every flagged record.
    pub findings: Vec<(u64, Finding)>,
    pub t_keys_us: f64,
    pub t_sig_us: f64,
    pub t_struct_us: f64,
    pub t_checkpoint_us: f64,
}

/// Hard audit failures. All of them except `Cosig` concern data the log
/// server committed to in a checkpoint it signed (see `blame`).
#[derive(Debug, PartialEq)]
pub enum AuditError {
    Structure(String),
    Signature,
    EpochKey(u32),
    Checkpoint(String),
    /// The committee cosignature is missing, below threshold or invalid.
    Cosig(String),
}

/// Resolve an action's delegation chain at the current log position.
pub fn check_chain(st: &AuditState, dir: &Directory, h_dlg: &H32, agent: u32, tool: u16, epoch: u32) -> Result<(), String> {
    let mut cur = *h_dlg;
    let mut first = true;
    let mut expect_subject = agent;
    for _ in 0..32 {
        let (d, _, effective) = st.delegs.get(&cur).ok_or("unknown delegation")?;
        if !effective {
            return Err("ineffective delegation in chain".into());
        }
        if st.revoked.contains_key(&cur) {
            return Err("revoked at an earlier position".into());
        }
        if d.subject != expect_subject {
            return Err("subject mismatch".into());
        }
        if first && !d.allows(tool) {
            return Err(format!("tool {tool} outside scope"));
        }
        if epoch < d.t_start || epoch > d.t_end {
            return Err("outside validity interval".into());
        }
        first = false;
        if d.parent == [0u8; 32] {
            return if dir.principals.contains(&d.issuer) { Ok(()) } else { Err("root issuer is not a principal".into()) };
        }
        expect_subject = d.issuer;
        cur = d.parent;
    }
    Err("chain too long".into())
}

/// Hard checks on one record, without changing the state. The log server
/// runs these (and verifies the signatures) before issuing a promise.
pub fn check_record_hard(st: &AuditState, dir: &Directory, r: &Record, t: u32) -> Result<(), AuditError> {
    if r.epoch() != t {
        return Err(AuditError::Structure("record epoch".into()));
    }
    if st.epoch_leaves.contains(&r.leaf()) {
        return Err(AuditError::Structure("duplicate record".into()));
    }
    match r {
        Record::Stmt(stmt) => {
            if !dir.witnesses.contains(&stmt.witness) {
                return Err(AuditError::Structure("witness not registered as a witness".into()));
            }
            if st.refused.contains_key(&stmt.hash()) {
                return Err(AuditError::Structure("statement was refused earlier".into()));
            }
            // threshold witnessing: distinct registered co-witnesses
            let mut seen = HashSet::new();
            seen.insert(stmt.witness);
            if stmt.co.iter().any(|c| !dir.witnesses.contains(c) || !seen.insert(*c)) {
                return Err(AuditError::Structure("co-witness not registered or repeated".into()));
            }
            // a witness vouches only for data flow from results it produced
            if stmt.wedges.iter().any(|e| !matches!(st.stmt_pos.get(e), Some((_, _, w, _)) if *w == stmt.witness)) {
                return Err(AuditError::Structure("witness edge to a statement of another witness".into()));
            }
        }
        Record::Rej(rj) => {
            if !dir.witnesses.contains(&rj.stmt.witness) {
                return Err(AuditError::Structure("witness not registered as a witness".into()));
            }
            let hs = rj.stmt.hash();
            if st.stmt_pos.contains_key(&hs) || st.refused.contains_key(&hs) {
                return Err(AuditError::Structure("refusal of a logged statement".into()));
            }
        }
        Record::Rcpt(rc) => match st.stmt_pos.get(&rc.h_stmt) {
            None => return Err(AuditError::Structure("receipt for a statement not logged earlier".into())),
            Some((_, _, w, _)) if *w != rc.witness => {
                return Err(AuditError::Structure("receipt not by the statement's witness".into()))
            }
            _ if st.receipted.contains(&rc.h_stmt) => return Err(AuditError::Structure("second receipt".into())),
            _ => {}
        },
        _ => {}
    }
    if let Record::Key(k) = r {
        if dir.rt_in_use_static(&k.rt) || st.used_rts.contains(&k.rt) {
            return Err(AuditError::Structure("commitment already in use".into()));
        }
        if !k.t_max.is_power_of_two() {
            return Err(AuditError::Structure("chain length".into()));
        }
        if k.party == k.issuer {
            // rotation: the new chain starts in the next epoch
            if k.t_start != t + 1 {
                return Err(AuditError::Structure("rotation must start in the next epoch".into()));
            }
        } else if dir.parties.contains_key(&k.party) || st.chains.contains_key(&k.party) || k.t_start != t {
            // spawn: a new party whose chain starts in this epoch
            return Err(AuditError::Structure("spawn of a registered party".into()));
        }
    }
    for (signer, _, _) in r.signed_parts() {
        if key_for(dir, st, signer, t).is_none() {
            return Err(AuditError::EpochKey(signer));
        }
    }
    Ok(())
}

/// Soft checks: what the record says about its signer's behaviour. None
/// of them depends on the order in which concurrent submissions arrive:
/// counters are checked for uniqueness only, and `prev` and parents refer
/// to completed statements, which the two-phase protocol logs before the
/// agent can learn their results.
pub fn findings(st: &AuditState, dir: &Directory, r: &Record, t: u32) -> Option<Finding> {
    match r {
        Record::Stmt(stmt) => {
            if st.counters.get(&stmt.agent).is_some_and(|c| c.contains(&stmt.ctr)) {
                return Some(Finding::CounterReuse);
            }
            if stmt.prev != [0u8; 32] && !matches!(st.stmt_pos.get(&stmt.prev), Some((_, a, _, _)) if *a == stmt.agent) {
                return Some(Finding::PrevMismatch);
            }
            if stmt.parents.iter().any(|p| !st.stmt_pos.contains_key(&p.stmt)) {
                return Some(Finding::DanglingParent);
            }
            if !dir.bound(stmt.tool, stmt.witness) || stmt.co.iter().any(|c| !dir.bound(stmt.tool, *c)) {
                return Some(Finding::WitnessNotBound);
            }
            if let Err(e) = check_chain(st, dir, &stmt.h_dlg, stmt.agent, stmt.tool, t) {
                return Some(Finding::Unauthorized(e));
            }
            if dir.tool_desc.get(&stmt.tool).is_some_and(|d| *d != stmt.h_desc) {
                return Some(Finding::DescriptorChanged);
            }
            if 1 + stmt.co.len() < dir.tool_quorum.get(&stmt.tool).copied().unwrap_or(1) {
                return Some(Finding::BelowQuorum);
            }
            let once = st.delegs.get(&stmt.h_dlg).is_some_and(|(d, _, _)| d.caveats.iter().any(|c| c.tool == stmt.tool && c.is_once()));
            (once && st.dlg_uses.get(&stmt.h_dlg).copied().unwrap_or(0) >= 1).then_some(Finding::ApprovalReused)
        }
        // The hard check reads the statement table, so a receipt that
        // arrives after the deadline is still accepted; it is annotated.
        Record::Rcpt(rc) => (!st.pending.contains_key(&rc.h_stmt) && !st.receipted.contains(&rc.h_stmt)).then_some(Finding::LateReceipt),
        Record::Deleg(d) => {
            if d.parent == [0u8; 32] {
                if !dir.principals.contains(&d.issuer) {
                    return Some(Finding::IneffectiveDelegation("root issuer is not a principal".into()));
                }
                return None;
            }
            match st.delegs.get(&d.parent) {
                Some((p, _, eff)) if *eff && p.subject == d.issuer && d.within(p) && !st.revoked.contains_key(&d.parent) => None,
                _ => Some(Finding::IneffectiveDelegation("not an attenuation of an effective parent".into())),
            }
        }
        Record::Revoke(rv) => match st.delegs.get(&rv.h_dlg) {
            Some((d, _, _)) if d.issuer == rv.issuer => None,
            _ => Some(Finding::IneffectiveDelegation("revoker is not the issuer".into())),
        },
        // A KEY record only admits a key chain; what a sub-agent may do is
        // decided by its delegation chain.
        Record::Key(_) => None,
        Record::Rej(rj) => {
            if st.counters.get(&rj.stmt.agent).is_some_and(|c| c.contains(&rj.stmt.ctr)) {
                return Some(Finding::CounterReuse);
            }
            Some(Finding::Refused(rj.reason))
        }
    }
}

/// Apply a record (already checked) at position `pos`.
pub fn apply_record(st: &mut AuditState, r: &Record, pos: u64, finding: &Option<Finding>) {
    match r {
        Record::Stmt(stmt) => {
            let hs = stmt.hash();
            st.counters.entry(stmt.agent).or_default().insert(stmt.ctr);
            st.stmt_pos.insert(hs, (pos, stmt.agent, stmt.witness, stmt.epoch));
            st.pending.insert(hs, (pos, stmt.epoch));
            st.stmt_meta.insert(hs, (stmt.ctr, stmt.prev));
            *st.dlg_uses.entry(stmt.h_dlg).or_default() += 1;
            for p in &stmt.parents {
                st.cited.insert(p.stmt);
            }
        }
        Record::Rcpt(rc) => {
            st.pending.remove(&rc.h_stmt);
            st.receipted.insert(rc.h_stmt);
            st.rcpt_pos.insert(rc.h_stmt, pos);
        }
        Record::Rej(rj) => {
            st.counters.entry(rj.stmt.agent).or_default().insert(rj.stmt.ctr);
            st.refused.insert(rj.stmt.hash(), pos);
            // the agent consumed these results to decide the attempt
            for p in &rj.stmt.parents {
                st.cited.insert(p.stmt);
            }
        }
        Record::Key(k) => {
            st.chains.entry(k.party).or_default().push((k.t_start, k.rt, k.t_max));
            st.used_rts.insert(k.rt);
        }
        Record::Deleg(d) => {
            st.delegs.insert(d.hash(), (d.clone(), pos, finding.is_none()));
        }
        Record::Revoke(rv) => {
            if finding.is_none() {
                st.revoked.entry(rv.h_dlg).or_insert(pos);
            }
        }
    }
    st.epoch_leaves.insert(r.leaf());
    st.frontier.push(r.leaf());
}

/// Result binding of merges, after `apply_record`: compares each receipt a
/// statement cites with the receipt its witness logged, whichever is
/// logged first. Both orders give the same findings, so the check does not
/// depend on the arrival order of concurrent submissions.
pub fn result_findings(st: &mut AuditState, r: &Record, pos: u64) -> Vec<(u64, Finding)> {
    let mut out = vec![];
    match r {
        Record::Stmt(stmt) => {
            for p in &stmt.parents {
                if p.rcpt == [0u8; 32] {
                    continue;
                }
                match st.rcpt_of.get(&p.stmt) {
                    Some(rh) if *rh != p.rcpt => out.push((pos, Finding::ResultMismatch)),
                    Some(_) => {}
                    None => st.expect_rcpt.entry(p.stmt).or_default().push((pos, p.rcpt)),
                }
            }
        }
        Record::Rcpt(rc) => {
            let rh = rc.hash();
            st.rcpt_of.insert(rc.h_stmt, rh);
            for (cpos, e) in st.expect_rcpt.remove(&rc.h_stmt).unwrap_or_default() {
                if e != rh {
                    out.push((cpos, Finding::ResultMismatch));
                }
            }
        }
        _ => {}
    }
    out.dedup();
    out
}

/// Unconsumed results on a closed view: a receipted statement s of agent A
/// that no statement cites as a parent, although A logged a statement with
/// a higher counter and a different previous-statement link (a later step,
/// not a parallel sibling of s). The result depends only on the set of
/// logged records, not on their order. Reported at the receipt's position.
pub fn unconsumed_results(st: &AuditState) -> Vec<(u64, Finding)> {
    let mut by_agent: HashMap<u32, Vec<(u64, H32)>> = HashMap::new();
    for (hs, (_, a, _, _)) in &st.stmt_pos {
        let (c, pv) = st.stmt_meta[hs];
        by_agent.entry(*a).or_default().push((c, pv));
    }
    let mut out = vec![];
    for (hs, rpos) in &st.rcpt_pos {
        if st.cited.contains(hs) {
            continue;
        }
        let (_, a, _, _) = st.stmt_pos[hs];
        let (c, pv) = st.stmt_meta[hs];
        if by_agent[&a].iter().any(|(c2, pv2)| *c2 > c && *pv2 != pv) {
            out.push((*rpos, Finding::UnconsumedResult));
        }
    }
    out.sort_by_key(|x| x.0);
    out
}

/// Argument-level caveats along a delegation chain, checked by the witness
/// on the opened request {"f": .., "a": {..}}. Every caveat of every link
/// for this tool must admit the request's arguments.
pub fn caveats_ok(delegs: &HashMap<H32, Deleg>, h_dlg: &H32, tool: u16, req: &[u8]) -> bool {
    let args = serde_json::from_slice::<serde_json::Value>(req).ok().and_then(|v| v.get("a").cloned()).unwrap_or(serde_json::Value::Null);
    let mut cur = *h_dlg;
    for _ in 0..32 {
        let Some(d) = delegs.get(&cur) else { return true };
        if d.caveats.iter().filter(|c| c.tool == tool).any(|c| !c.admits(&args)) {
            return false;
        }
        if d.parent == [0u8; 32] {
            return true;
        }
        cur = d.parent;
    }
    true
}

/// End of epoch t: statements of epoch t - deadline or earlier still
/// without a receipt are reported (once), at their own positions.
pub fn sweep_unreceipted(st: &mut AuditState, t: u32, deadline: u32) -> Vec<(u64, Finding)> {
    let late: Vec<(H32, u64)> = st.pending.iter().filter(|(_, (_, e))| e + deadline.max(1) <= t).map(|(h, (p, _))| (*h, *p)).collect();
    let mut out: Vec<(u64, Finding)> = late
        .into_iter()
        .map(|(h, p)| {
            st.pending.remove(&h);
            (p, Finding::Unreceipted)
        })
        .collect();
    out.sort_by_key(|x| x.0);
    out
}

/// Statement-level structural check a witness can run on a delegation
/// chain from the delegations it knows (revocation is decided by log
/// order and checked by the auditor). Returns the chain depth.
pub fn witness_chain_ok(delegs: &HashMap<H32, Deleg>, principals: &HashSet<u32>, h_dlg: &H32, agent: u32, tool: u16, epoch: u32) -> Option<usize> {
    let mut cur = *h_dlg;
    let mut expect = agent;
    let mut child: Option<&Deleg> = None;
    for depth in 1..=32 {
        let d = delegs.get(&cur)?;
        if d.subject != expect || epoch < d.t_start || epoch > d.t_end {
            return None;
        }
        match child {
            None if !d.allows(tool) => return None,
            Some(c) if !c.within(d) => return None,
            _ => {}
        }
        if d.parent == [0u8; 32] {
            return principals.contains(&d.issuer).then_some(depth);
        }
        expect = d.issuer;
        child = Some(d);
        cur = d.parent;
    }
    None
}

/// Verify one sealed epoch. `records` are the epoch's records in log
/// order; `agg` is the epoch aggregate; `grouped` selects the verifier.
/// Returns the epoch report (with soft findings) or a hard failure.
pub fn verify_epoch(
    st: &mut AuditState,
    dir: &Directory,
    records: &[Record],
    agg: Option<&Signature>,
    scp: &SignedCheckpoint,
    grouped: bool,
) -> Result<EpochReport, AuditError> {
    let t = scp.cp.epoch;
    let mut rep = EpochReport { epoch: t, records: records.len(), ..Default::default() };
    st.epoch_leaves.clear();

    // 1. Records: hard checks, soft findings, grouping of signed messages.
    let t0 = Instant::now();
    let mut groups: BTreeMap<u32, Vec<Vec<u8>>> = BTreeMap::new();
    let mut pos = st.frontier.size;
    for r in records {
        check_record_hard(st, dir, r, t)?;
        let f = findings(st, dir, r, t);
        apply_record(st, r, pos, &f);
        if let Some(f) = f {
            rep.findings.push((pos, f));
        }
        rep.findings.extend(result_findings(st, r, pos));
        for (signer, tg, body) in r.signed_parts() {
            let (rt, _) = key_for(dir, st, signer, t).ok_or(AuditError::EpochKey(signer))?;
            groups.entry(signer).or_default().push(aug_msg(tg, &rt, t, &body));
            rep.signatures += 1;
        }
        pos += 1;
    }
    rep.findings.extend(sweep_unreceipted(st, t, dir.rcpt_deadline));
    rep.t_struct_us = t0.elapsed().as_secs_f64() * 1e6;

    // 2. Epoch keys: one Merkle path per signer.
    // keys published by the parties (epoch key and path); not auditor work
    let ek: HashMap<u32, (H32, u32, u32, PublicKey, Vec<H32>)> = groups
        .keys()
        .map(|id| {
            let (rt, p) = key_for(dir, st, *id, t).expect("checked above");
            let (pk, path) = p.epk_with_path(t);
            (*id, (rt, p.t_start, p.t_max, pk, path))
        })
        .collect();
    let t1 = Instant::now();
    let mut glist: Vec<(PublicKey, Vec<Vec<u8>>)> = Vec::with_capacity(ek.len());
    for (id, msgs) in groups {
        let (rt, ts, tm, pk, path) = &ek[&id];
        if !check_epk_at(rt, *ts, *tm, t, pk, path) {
            return Err(AuditError::EpochKey(id));
        }
        glist.push((*pk, msgs));
    }
    rep.signers = glist.len();
    rep.t_keys_us = t1.elapsed().as_secs_f64() * 1e6;

    // 3. Aggregate signature.
    let t2 = Instant::now();
    if !records.is_empty() {
        let agg = agg.ok_or(AuditError::Signature)?;
        let ok = if grouped { grouped_verify(&glist, agg) } else { ungrouped_verify(&glist, agg) };
        if !ok {
            return Err(AuditError::Signature);
        }
    }
    rep.t_sig_us = t2.elapsed().as_secs_f64() * 1e6;

    // 4. Checkpoint: root, size, chain, aggregate hash, log signature, cosignature.
    let t3 = Instant::now();
    verify_checkpoint(st, dir, scp, agg)?;
    rep.t_checkpoint_us = t3.elapsed().as_secs_f64() * 1e6;
    st.prev_cp = Some(scp.clone());
    Ok(rep)
}

pub fn verify_checkpoint(
    st: &AuditState,
    dir: &Directory,
    scp: &SignedCheckpoint,
    agg: Option<&Signature>,
) -> Result<(), AuditError> {
    let cp = &scp.cp;
    if cp.size != st.frontier.size || cp.root != st.frontier.root() {
        return Err(AuditError::Checkpoint("root or size mismatch".into()));
    }
    let h_prev = st.prev_cp.as_ref().map(|p| p.cp.hash()).unwrap_or([0u8; 32]);
    if cp.h_prev != h_prev {
        return Err(AuditError::Checkpoint("chain mismatch".into()));
    }
    let h_agg = agg.map(|s| h(&[b"AGG", &s.compress()])).unwrap_or([0u8; 32]);
    if cp.h_agg != h_agg {
        return Err(AuditError::Checkpoint("aggregate hash mismatch".into()));
    }
    if !log_sig_ok(dir, scp) {
        return Err(AuditError::Checkpoint("log server signature".into()));
    }
    verify_cosig(dir, scp)
}

pub fn log_sig_ok(dir: &Directory, scp: &SignedCheckpoint) -> bool {
    let t = scp.cp.epoch;
    let l = &dir.parties[&dir.log_server];
    if t >= l.t_max {
        return false;
    }
    let (lpk, lpath) = l.epk_with_path(t);
    check_epk(&l.rt, l.t_max, t, &lpk, &lpath) && verify_one(&lpk, &aug_msg(tag::LCP, &l.rt, t, &scp.cp.ser()), &scp.log_sig)
}

pub fn verify_cosig(dir: &Directory, scp: &SignedCheckpoint) -> Result<(), AuditError> {
    let t = scp.cp.epoch;
    if scp.bitmap.len() != dir.committee.len() {
        return Err(AuditError::Cosig("bitmap length".into()));
    }
    let signers: Vec<u32> = dir.committee.iter().zip(&scp.bitmap).filter(|(_, b)| **b).map(|(i, _)| *i).collect();
    if signers.len() < dir.threshold {
        return Err(AuditError::Cosig("below threshold".into()));
    }
    let mut g = vec![];
    for id in signers {
        let p = &dir.parties[&id];
        let (pk, path) = p.epk_with_path(t);
        if !check_epk(&p.rt, p.t_max, t, &pk, &path) {
            return Err(AuditError::EpochKey(id));
        }
        g.push((pk, vec![aug_msg(tag::CKP, &p.rt, t, &scp.cp.ser())]));
    }
    if !grouped_verify(&g, &scp.cosig) {
        return Err(AuditError::Cosig("invalid cosignature".into()));
    }
    Ok(())
}

/// The log server's check of a submission's signatures: one grouped
/// verification over the record's signed parts (two for an action).
pub fn verify_submission(dir: &Directory, st: &AuditState, r: &Record, sigs: &[Signature]) -> bool {
    let parts = r.signed_parts();
    if parts.len() != sigs.len() {
        return false;
    }
    let t = r.epoch();
    let mut g: Vec<(PublicKey, Vec<Vec<u8>>)> = vec![];
    for (signer, tg, body) in &parts {
        let Some((rt, p)) = key_for(dir, st, *signer, t) else { return false };
        g.push((p.epk(t), vec![aug_msg(tg, &rt, t, body)]));
    }
    let mut agg = blst::min_sig::AggregateSignature::from_signature(&sigs[0]);
    for s in &sigs[1..] {
        if agg.add_signature(s, true).is_err() {
            return false;
        }
    }
    sigs.iter().all(|s| s.validate(true).is_ok()) && grouped_verify(&g, &agg.to_signature())
}

/// Randomized batch verification of many signatures by one signer
/// (small-exponent test): checks e(sum r_i s_i, g2) = e(sum r_i H(m_i), pk)
/// with independent 128-bit r_i, so that, except with probability 2^-128,
/// every signature is individually valid. Used by witnesses to check all
/// promises of an epoch at once.
pub fn batch_verify_one_signer(pk: &PublicKey, msgs: &[Vec<u8>], sigs: &[Signature]) -> bool {
    use rand::RngCore;
    if msgs.len() != sigs.len() || msgs.is_empty() || !key_valid(pk) {
        return false;
    }
    let mut rng = rand::thread_rng();
    let empty: [u8; 0] = [];
    unsafe {
        let mut acc_s = blst_p1::default();
        let mut acc_h = blst_p1::default();
        for (i, (m, s)) in msgs.iter().zip(sigs).enumerate() {
            let Some(sa) = sig_affine(s) else { return false };
            let mut sp = blst_p1::default();
            blst_p1_from_affine(&mut sp, &sa);
            let mut hp = blst_p1::default();
            blst_hash_to_g1(&mut hp, m.as_ptr(), m.len(), DST.as_ptr(), DST.len(), empty.as_ptr(), 0);
            let mut r = [0u8; 32];
            rng.fill_bytes(&mut r[..16]);
            r[0] |= 1; // nonzero
            let (mut rs, mut rh) = (blst_p1::default(), blst_p1::default());
            blst_p1_mult(&mut rs, &sp, r.as_ptr(), 128);
            blst_p1_mult(&mut rh, &hp, r.as_ptr(), 128);
            if i == 0 {
                acc_s = rs;
                acc_h = rh;
            } else {
                let (a, b) = (acc_s, acc_h);
                blst_p1_add_or_double(&mut acc_s, &a, &rs);
                blst_p1_add_or_double(&mut acc_h, &b, &rh);
            }
        }
        let (mut sa, mut ha) = (blst_p1_affine::default(), blst_p1_affine::default());
        blst_p1_to_affine(&mut sa, &acc_s);
        blst_p1_to_affine(&mut ha, &acc_h);
        let pka = pk_affine(pk);
        let (mut lhs, mut rhs) = (blst_fp12::default(), blst_fp12::default());
        blst_miller_loop(&mut lhs, blst_p2_affine_generator(), &sa);
        blst_miller_loop(&mut rhs, &pka, &ha);
        blst_fp12_finalverify(&lhs, &rhs)
    }
}
