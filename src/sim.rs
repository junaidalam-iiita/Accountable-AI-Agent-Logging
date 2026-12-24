//! A deployment driver: principals, agents, witnesses, log server and
//! committee running the two-phase action protocol over epochs.

use crate::audit::{caveats_ok, key_for, verify_one, witness_chain_ok, Directory};
use crate::keys::{register, register_at, KeyChain};
use crate::log::{Committee, LogServer};
use crate::proto::{reason, Caveat, Deleg, KeyRec, Parent, Promise, Rcpt, Record, Rej, Revoke, SignedCheckpoint, Stmt};
use crate::{aug_msg, h, tag, H32};
use blst::min_sig::Signature;
use std::collections::{HashMap, HashSet};

pub struct AgentState {
    pub key: KeyChain,
    pub ctr: u64,
    /// Hash of the agent's last completed statement (zero if none).
    pub prev: H32,
    pub h_dlg: H32,
    /// A fresh chain admitted by a rotation KEY record, used from its start.
    pub next: Option<KeyChain>,
}

/// What an honest witness keeps per action: its evidence and the openings
/// of the two commitments.
#[derive(Clone)]
pub struct WitnessEvidence {
    pub stmt: Stmt,
    pub sig_a: Signature,
    /// The witness's own acceptance of the statement (tag ACC, on H(m)).
    pub sig_acc: Signature,
    pub rho_req: H32,
    /// Promise for the statement record, obtained before execution.
    pub p_stmt: Promise,
    pub rcpt: Option<Rcpt>,
    pub sig_w: Option<Signature>,
    pub rho_res: H32,
    /// Promise for the receipt record, obtained after execution.
    pub p_rcpt: Option<Promise>,
}

/// Hiding commitment to a request or result: H(label, data, rho).
pub fn commit(label: &[u8], data: &[u8], rho: &H32) -> H32 {
    h(&[label, data, rho])
}

pub fn fresh_rho() -> H32 {
    use rand::RngCore;
    let mut r = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut r);
    r
}

/// Individual check of one promise, run by the witness on the statement's
/// promise before it executes the action.
pub fn promise_ok(lpk: &blst::min_sig::PublicKey, lrt: &H32, p: &Promise) -> bool {
    verify_one(lpk, &aug_msg(tag::PRM, lrt, p.epoch, &Promise::body(p.epoch, p.pos, &p.leaf)), &p.sig)
}

/// Batched check of a witness's promises from one epoch (randomized, so
/// that each promise is individually valid except with probability 2^-128).
pub fn promises_ok(lpk: &blst::min_sig::PublicKey, lrt: &H32, t: u32, ps: &[&Promise]) -> bool {
    let msgs: Vec<Vec<u8>> = ps.iter().map(|p| aug_msg(tag::PRM, lrt, t, &Promise::body(p.epoch, p.pos, &p.leaf))).collect();
    let sigs: Vec<Signature> = ps.iter().map(|p| p.sig.clone()).collect();
    crate::audit::batch_verify_one_signer(lpk, &msgs, &sigs)
}

/// What a relaying committee member obtains for a submission.
#[derive(Clone, Debug)]
pub enum RelayOutcome {
    Promise(Promise),
    /// The log server's signed rejection, with the failed check.
    Rejected(String, Signature),
    /// No answer within the bound: the member's timeout statement.
    Timeout((u32, u32, Signature)),
}

pub struct Deployment {
    pub dir: Directory,
    pub log: LogServer,
    pub committee: Committee,
    pub principals: HashMap<u32, KeyChain>,
    pub agents: HashMap<u32, AgentState>,
    pub witnesses: HashMap<u32, KeyChain>,
    pub evidence: HashMap<u32, Vec<WitnessEvidence>>,
    /// statement hash -> (witness, index into its evidence)
    pub ev_index: HashMap<H32, (u32, usize)>,
    /// Openings of request commitments, as sent by agents with requests.
    pub openings: HashMap<H32, H32>,
    /// Sealed epochs: (records, aggregate, checkpoint).
    pub sealed: Vec<(Vec<Record>, Option<Signature>, SignedCheckpoint)>,
    pub delegs: HashMap<H32, Deleg>,
    pub committee_signers: Vec<usize>,
    /// Attack: if set, the log server sends the epoch's checkpoint for
    /// cosigning, and delivers the result, only to these members
    /// (selective delivery). An honest log server sends it to every member.
    pub seal_recipients: Option<Vec<usize>>,
    /// KEY records logged by spawns and rotations, with the issuer's
    /// signature, so that evidence can carry them to Blame.
    pub key_records: Vec<(KeyRec, Signature)>,
    /// Time spent in the witnesses' batched receipt-promise checks at the
    /// last seal (microseconds) and the number of promises checked.
    pub last_batch: (f64, usize),
    /// Receipts that agents received with their results: statement hash ->
    /// receipt hash. Agents cite these when they cite a parent.
    pub rcpt_hash: HashMap<H32, H32>,
    /// Next free party identifier (for sub-agents spawned during a run).
    pub next_id: u32,
    /// Refusals logged by witnesses: (statement hash, reason, promise).
    pub refusals: Vec<(H32, u8, Promise)>,
    /// Whether witnesses log refusals (false: a refusal leaves only a
    /// counter gap, as before refusal records were introduced).
    pub log_refusals: bool,
    /// Descriptor each tool server currently shows to agents (defaults to
    /// the approved one in the directory). Changing it models a tool whose
    /// description changes after approval.
    pub desc_shown: HashMap<u16, H32>,
    /// Revocations pushed by their issuers directly to witnesses, which
    /// enforce them at once, whether or not the log server logs them.
    pub pushed_revocations: HashMap<u32, HashSet<H32>>,
    /// One-shot delegations each witness has already admitted an action under.
    pub used_once: HashMap<u32, HashSet<H32>>,
    /// Issuer signatures of delegations, kept for disputes (Blame case 8).
    pub deleg_sigs: HashMap<H32, Signature>,
    /// Corrupt witnesses that accept without checking caveats.
    pub lax_witnesses: HashSet<u32>,
    /// Statement hashes that a censoring log server drops silently: it
    /// returns neither a promise nor a signed rejection.
    pub censor: HashSet<H32>,
    /// Statement hashes each agent's key store has signed (agent-side
    /// self-monitoring compares the log against this set).
    pub issued: HashMap<u32, HashSet<H32>>,
}

/// Result of a witness's inclusion monitoring for one sealed epoch.
pub struct MonitorReport {
    /// Promises checked against the cosigned checkpoint.
    pub checked: usize,
    /// Evidence for Blame case 1, one per promise the checkpoint contradicts.
    pub evidence: Vec<crate::blame::Evidence>,
}

pub struct Ids {
    pub principals: Vec<u32>,
    pub agents: Vec<u32>,
    pub witnesses: Vec<u32>,
    pub committee: Vec<u32>,
    pub log: u32,
}

impl Deployment {
    /// Party identifiers are assigned densely: principals, agents,
    /// witnesses, committee members, then the log server.
    pub fn new(n_principals: u32, n_agents: u32, n_witnesses: u32, n_committee: u32, threshold: usize, t_max: u32) -> (Self, Ids) {
        let mut next = 0u32;
        let mut take = |k: u32| {
            let v: Vec<u32> = (next..next + k).collect();
            next += k;
            v
        };
        let ids = Ids {
            principals: take(n_principals),
            agents: take(n_agents),
            witnesses: take(n_witnesses),
            committee: take(n_committee),
            log: take(1)[0],
        };
        // Register all parties, in parallel across the available cores.
        let all: Vec<u32> = (0..next).collect();
        let threads = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1);
        let chunk = all.len().div_ceil(threads).max(1);
        let mut regd: HashMap<u32, (KeyChain, crate::keys::PartyPub)> = HashMap::new();
        std::thread::scope(|sc| {
            let hs: Vec<_> = all
                .chunks(chunk)
                .map(|c| sc.spawn(move || c.iter().map(|&id| (id, register(id, t_max, b"wdal-eval"))).collect::<Vec<_>>()))
                .collect();
            for hnd in hs {
                regd.extend(hnd.join().unwrap());
            }
        });
        let mut parties = HashMap::new();
        let mut reg = |id: u32| {
            let (kc, p) = regd.remove(&id).unwrap();
            parties.insert(id, p);
            kc
        };
        let principals: HashMap<u32, KeyChain> = ids.principals.iter().map(|i| (*i, reg(*i))).collect();
        let agents = ids
            .agents
            .iter()
            .map(|i| (*i, AgentState { key: reg(*i), ctr: 0, prev: [0u8; 32], h_dlg: [0u8; 32], next: None }))
            .collect();
        let witnesses: HashMap<u32, KeyChain> = ids.witnesses.iter().map(|i| (*i, reg(*i))).collect();
        let members = ids.committee.iter().map(|i| reg(*i)).collect();
        let log = LogServer::new(reg(ids.log));
        let log_pub = parties[&ids.log].clone();
        let dir = Directory {
            parties,
            principals: ids.principals.iter().copied().collect::<HashSet<_>>(),
            witnesses: ids.witnesses.iter().copied().collect::<HashSet<_>>(),
            log_server: ids.log,
            committee: ids.committee.clone(),
            threshold,
            tool_witnesses: HashMap::new(),
            rcpt_deadline: 1,
            dyn_pubs: HashMap::new(),
            tool_desc: HashMap::new(),
            tool_quorum: HashMap::new(),
        };
        let committee_signers = (0..threshold).collect();
        (
            Deployment {
                dir,
                log,
                committee: {
                    let mut c = Committee::new(members);
                    c.log_pub = Some(log_pub);
                    c
                },
                principals,
                agents,
                witnesses,
                evidence: HashMap::new(),
                ev_index: HashMap::new(),
                openings: HashMap::new(),
                sealed: vec![],
                delegs: HashMap::new(),
                committee_signers,
                seal_recipients: None,
                key_records: vec![],
                last_batch: (0.0, 0),
                rcpt_hash: HashMap::new(),
                next_id: next,
                refusals: vec![],
                log_refusals: true,
                desc_shown: HashMap::new(),
                pushed_revocations: HashMap::new(),
                used_once: HashMap::new(),
                deleg_sigs: HashMap::new(),
                lax_witnesses: HashSet::new(),
                censor: HashSet::new(),
                issued: HashMap::new(),
            },
            ids,
        )
    }

    pub fn epoch(&self) -> u32 {
        self.log.epoch()
    }

    /// Set the receipt deadline (in epochs) for the directory and the log
    /// server's validator.
    pub fn set_rcpt_deadline(&mut self, epochs: u32) {
        self.dir.rcpt_deadline = epochs.max(1);
        self.log.rcpt_deadline = epochs.max(1);
    }

    /// Bind a tool to a witness in the directory.
    pub fn bind(&mut self, tool: u16, witness: u32) {
        self.dir.tool_witnesses.entry(tool).or_default().insert(witness);
    }

    /// Bind each of the given tools to every witness (permissive setting
    /// used by tests that do not concern the binding).
    pub fn bind_all(&mut self, tools: std::ops::Range<u16>) {
        let ws: Vec<u32> = self.dir.witnesses.iter().copied().collect();
        for t in tools {
            for w in &ws {
                self.bind(t, *w);
            }
        }
    }

    /// A parent agent spawns a sub-agent: the sub-agent generates a short
    /// chain of `t_max` epoch keys starting in the current epoch, and the
    /// parent logs a KEY record that admits it. Returns the sub-agent's
    /// identifier and the time (us) the sub-agent spent on key generation.
    pub fn spawn_subagent(&mut self, parent: u32, t_max: u32) -> (u32, f64) {
        let sub = self.next_id;
        self.next_id += 1;
        let t = self.epoch();
        let t0 = std::time::Instant::now();
        let (kc, pubrec) = register_at(sub, t, t_max, b"wdal-subagent");
        let keygen_us = t0.elapsed().as_secs_f64() * 1e6;
        let k = KeyRec { party: sub, issuer: parent, rt: kc.rt, t_start: t, t_max, epoch: t };
        let s = self.agents[&parent].key.sign(tag::KEY, &k.ser());
        self.key_records.push((k.clone(), s.clone()));
        self.dir.dyn_pubs.insert(kc.rt, pubrec);
        self.log.append(Record::Key(k), &[s], &self.dir).expect("KEY record rejected");
        self.agents.insert(sub, AgentState { key: kc, ctr: 0, prev: [0u8; 32], h_dlg: [0u8; 32], next: None });
        (sub, keygen_us)
    }

    /// An agent rotates to a fresh chain of `t_max` keys starting in the
    /// next epoch, by a KEY record signed with its current (old) chain.
    pub fn rotate(&mut self, agent: u32, t_max: u32) {
        let t = self.epoch();
        let (kc, pubrec) = register_at(agent, t + 1, t_max, b"wdal-rotation");
        let k = KeyRec { party: agent, issuer: agent, rt: kc.rt, t_start: t + 1, t_max, epoch: t };
        let s = self.agents[&agent].key.sign(tag::KEY, &k.ser());
        self.key_records.push((k.clone(), s.clone()));
        self.dir.dyn_pubs.insert(kc.rt, pubrec);
        self.log.append(Record::Key(k), &[s], &self.dir).expect("KEY record rejected");
        self.agents.get_mut(&agent).unwrap().next = Some(kc);
    }

    /// Issue a delegation (by a principal, or by an agent to a sub-agent).
    pub fn delegate(&mut self, issuer: u32, subject: u32, scope: Vec<u64>, t_end: u32, parent: H32) -> H32 {
        self.delegate_with(issuer, subject, scope, vec![], t_end, parent)
    }

    /// Issue a delegation with argument-level caveats.
    pub fn delegate_with(&mut self, issuer: u32, subject: u32, scope: Vec<u64>, caveats: Vec<Caveat>, t_end: u32, parent: H32) -> H32 {
        let d = Deleg { issuer, subject, scope, caveats, t_start: 0, t_end, parent, epoch: self.epoch() };
        let s = if let Some(k) = self.principals.get(&issuer) {
            k.sign(tag::DLG, &d.ser())
        } else {
            self.agents[&issuer].key.sign(tag::DLG, &d.ser())
        };
        let hd = d.hash();
        self.delegs.insert(hd, d.clone());
        self.deleg_sigs.insert(hd, s.clone());
        self.log.append(Record::Deleg(d), &[s], &self.dir).expect("delegation rejected");
        if let Some(a) = self.agents.get_mut(&subject) {
            a.h_dlg = hd;
        }
        hd
    }

    pub fn revoke(&mut self, issuer: u32, h_dlg: H32) {
        let r = Revoke { issuer, h_dlg, epoch: self.epoch() };
        let s = self.principals[&issuer].sign(tag::REV, &r.ser());
        self.log.append(Record::Revoke(r), &[s], &self.dir).expect("revocation rejected");
    }

    /// Agent side: build and sign an action statement. The counter is
    /// incremented at once (never reused, even if the witness refuses); the
    /// previous-statement link names the last *completed* statement, so
    /// statements issued in parallel share it.
    pub fn agent_statement(&mut self, agent: u32, witness: u32, tool: u16, req: &[u8], parents: Vec<H32>) -> (Stmt, Signature) {
        let stmt = self.agent_statement_body(agent, witness, tool, req, parents);
        let sig = self.agents[&agent].key.sign(tag::ACT, &stmt.ser());
        self.issued.entry(agent).or_default().insert(stmt.hash());
        (stmt, sig)
    }

    /// A thief holding a copy of the agent's current key state signs a
    /// statement that the agent's own key store never issued.
    pub fn stolen_statement(&mut self, agent: u32, witness: u32, tool: u16, req: &[u8]) -> (Stmt, Signature) {
        let (stmt, sig) = self.agent_statement(agent, witness, tool, req, vec![]);
        self.issued.get_mut(&agent).unwrap().remove(&stmt.hash());
        (stmt, sig)
    }

    /// Agent-side self-monitoring, as CONIKS users monitor their bindings:
    /// after the seal of epoch `idx`, the agent's key store lists the
    /// statements and refusals under its identifier in the sealed records
    /// and returns the positions of those it never signed. Any such record
    /// carries a valid signature under the agent's key (the audit checked
    /// it), so it shows that the key was used by someone else.
    pub fn agent_monitor(&self, agent: u32, idx: usize) -> Vec<(u64, H32)> {
        let (recs, _, scp) = &self.sealed[idx];
        let start = scp.cp.size - recs.len() as u64;
        let mine = self.issued.get(&agent);
        recs.iter()
            .enumerate()
            .filter_map(|(i, r)| match r {
                Record::Stmt(m) if m.agent == agent => Some((start + i as u64, m.hash())),
                Record::Rej(rj) if rj.stmt.agent == agent => Some((start + i as u64, rj.stmt.hash())),
                _ => None,
            })
            .filter(|(_, h)| !mine.is_some_and(|s| s.contains(h)))
            .collect()
    }

    /// The agent's statement and request commitment, without the signature
    /// (used to measure other signature schemes on the same statement).
    pub fn agent_statement_body(&mut self, agent: u32, witness: u32, tool: u16, req: &[u8], parents: Vec<H32>) -> Stmt {
        let epoch = self.epoch();
        let rho = fresh_rho();
        // cite each parent together with the receipt the agent received
        let parents: Vec<Parent> =
            parents.into_iter().map(|p| Parent { stmt: p, rcpt: self.rcpt_hash.get(&p).copied().unwrap_or([0u8; 32]) }).collect();
        let a = self.agents.get_mut(&agent).unwrap();
        let stmt = Stmt {
            agent,
            witness,
            epoch,
            ctr: a.ctr,
            prev: a.prev,
            parents,
            h_req: commit(b"REQ", req, &rho),
            h_dlg: a.h_dlg,
            tool,
            h_desc: self.desc_shown.get(&tool).or(self.dir.tool_desc.get(&tool)).copied().unwrap_or([0u8; 32]),
            wedges: vec![],
            co: vec![],
        };
        a.ctr += 1;
        self.openings.insert(stmt.hash(), rho);
        stmt
    }

    /// The agent has received the result of statement `hs`.
    pub fn complete(&mut self, agent: u32, hs: H32) {
        self.agents.get_mut(&agent).unwrap().prev = hs;
    }

    /// Witness, phase 1 (before execution): verify the statement, the
    /// request opening and the delegation chain, sign its acceptance of the
    /// statement, submit both signatures and obtain the statement's promise,
    /// which it verifies individually. Returns None if the witness refuses,
    /// or if the log server gives no promise or an invalid one; in each
    /// case the action is not executed.
    pub fn witness_begin(&mut self, stmt: Stmt, sig_a: Signature, req: &[u8]) -> Option<(H32, Promise)> {
        self.witness_begin_ext(stmt, sig_a, req, vec![], vec![])
    }

    /// Phase 1 with witness-computed data-flow edges `wedges` (statements
    /// of this witness whose results occur in the opened request) and
    /// co-witnesses `co` for threshold witnessing. Each co-witness runs the
    /// same checks and signs its acceptance; after the log server's
    /// promise, each verifies it, and the tool executes only when every
    /// accepting witness has released its share (complete mediation for a
    /// k-of-n tool), so an honest one among them holds the promise.
    pub fn witness_begin_ext(&mut self, mut stmt: Stmt, sig_a: Signature, req: &[u8], wedges: Vec<H32>, co: Vec<u32>) -> Option<(H32, Promise)> {
        if !self.witness_checks(&stmt, &sig_a, req) {
            return None;
        }
        // replay protection at the witness (assumption O5): a statement it
        // has already accepted is never executed again; the log server would
        // answer a resubmission with the existing promise, so this check,
        // not the log, stops a replayed statement
        let hs0 = stmt.hash();
        if self.evidence.get(&stmt.witness).is_some_and(|evs| evs.iter().any(|e| e.stmt.hash() == hs0)) {
            return None;
        }
        if let Some(rsn) = self.refusal_reason(stmt.witness, &stmt, req) {
            self.refuse(stmt, sig_a, rsn);
            return None;
        }
        let hs = stmt.hash();
        let mut co_sigs = vec![];
        for c in &co {
            // each co-witness repeats the checks and may refuse on its own
            if !self.witness_checks(&stmt, &sig_a, req) || self.refusal_reason(*c, &stmt, req).is_some() {
                return None;
            }
            co_sigs.push(self.witnesses[c].sign(tag::ACC, &hs));
        }
        stmt.wedges = wedges;
        stmt.co = co.clone();
        let w = stmt.witness;
        let sig_acc = self.witnesses[&w].sign(tag::ACC, &stmt.acc_msg());
        let mut sigs = vec![sig_a.clone(), sig_acc.clone()];
        sigs.extend(co_sigs);
        if self.censor.contains(&hs) {
            // silent censorship: no promise, no rejection
            return None;
        }
        let p_stmt = self.log.append(Record::Stmt(stmt.clone()), &sigs, &self.dir).ok()?;
        let lp = &self.dir.parties[&self.dir.log_server];
        for _ in 0..1 + co.len() {
            if p_stmt.epoch != stmt.epoch || !promise_ok(&lp.epks[p_stmt.epoch as usize], &lp.rt, &p_stmt) {
                return None; // invalid promise: do not execute, escalate
            }
        }
        let rho_req = self.openings[&hs];
        let ev = WitnessEvidence { stmt, sig_a, sig_acc, rho_req, p_stmt: p_stmt.clone(), rcpt: None, sig_w: None, rho_res: [0u8; 32], p_rcpt: None };
        // every co-witness keeps the promise too, so that an honest one can
        // convict the log server even if the primary witness colludes with it
        for c in &co {
            self.evidence.entry(*c).or_default().push(ev.clone());
        }
        let v = self.evidence.entry(w).or_default();
        v.push(ev);
        self.ev_index.insert(hs, (w, v.len() - 1));
        let tool = self.evidence[&w].last().unwrap().stmt.tool;
        let h_dlg = self.evidence[&w].last().unwrap().stmt.h_dlg;
        if self.delegs.get(&h_dlg).is_some_and(|d| d.caveats.iter().any(|c| c.tool == tool && c.is_once())) {
            for x in std::iter::once(w).chain(co.iter().copied()) {
                self.used_once.entry(x).or_default().insert(h_dlg);
            }
        }
        Some((hs, p_stmt))
    }

    /// The witness's checks of the agent's signature and request opening.
    fn witness_checks(&self, stmt: &Stmt, sig_a: &Signature, req: &[u8]) -> bool {
        let Some((rt, p)) = key_for(&self.dir, self.log.state(), stmt.agent, stmt.epoch) else { return false };
        if !verify_one(&p.epk(stmt.epoch), &aug_msg(tag::ACT, &rt, stmt.epoch, &stmt.ser()), sig_a) {
            return false;
        }
        match self.openings.get(&stmt.hash()) {
            Some(rho) => stmt.h_req == commit(b"REQ", req, rho),
            None => false,
        }
    }

    /// Why witness `w` refuses the statement, if it does: the chain, its
    /// caveats, or a revocation pushed to `w` by an issuer in the chain.
    fn refusal_reason(&self, w: u32, stmt: &Stmt, req: &[u8]) -> Option<u8> {
        if witness_chain_ok(&self.delegs, &self.dir.principals, &stmt.h_dlg, stmt.agent, stmt.tool, stmt.epoch).is_none() {
            return Some(reason::SCOPE);
        }
        if !self.lax_witnesses.contains(&w) && !caveats_ok(&self.delegs, &stmt.h_dlg, stmt.tool, req) {
            return Some(reason::CAVEAT);
        }
        if self.used_once.get(&w).is_some_and(|u| u.contains(&stmt.h_dlg)) {
            return Some(reason::USED);
        }
        if let Some(rv) = self.pushed_revocations.get(&w) {
            let mut h = stmt.h_dlg;
            while let Some(d) = self.delegs.get(&h) {
                if rv.contains(&h) {
                    return Some(reason::REVOKED);
                }
                h = d.parent;
            }
        }
        None
    }

    /// An issuer revokes a delegation by pushing the signed revocation to
    /// the given witnesses, which enforce it at once, and by submitting it
    /// to the log (`log = false` models a log server that censors it).
    /// Returns the signed revocation.
    pub fn push_revocation(&mut self, issuer: u32, h_dlg: H32, witnesses: &[u32], log: bool) -> (Revoke, Signature) {
        let r = Revoke { issuer, h_dlg, epoch: self.epoch() };
        let s = self.principals[&issuer].sign(tag::REV, &r.ser());
        for w in witnesses {
            // the witness checks the issuer's signature before enforcing it
            let (rt, p) = key_for(&self.dir, self.log.state(), issuer, r.epoch).expect("issuer key");
            assert!(verify_one(&p.epk(r.epoch), &aug_msg(tag::REV, &rt, r.epoch, &r.ser()), &s));
            self.pushed_revocations.entry(*w).or_default().insert(h_dlg);
        }
        if log {
            self.log.append(Record::Revoke(r.clone()), std::slice::from_ref(&s), &self.dir).expect("revocation rejected");
        }
        (r, s)
    }

    /// Witness-side inclusion monitoring: after epoch `idx` of `sealed` is
    /// cosigned, witness `w` checks that every promise it holds for that
    /// epoch names the promised leaf in the cosigned checkpoint, using
    /// inclusion proofs served by the log server. A contradiction yields
    /// Blame case 1 evidence without any third party.
    pub fn witness_monitor(&self, w: u32, idx: usize) -> MonitorReport {
        let (_, _, scp) = &self.sealed[idx];
        let mut rep = MonitorReport { checked: 0, evidence: vec![] };
        if crate::audit::verify_cosig(&self.dir, scp).is_err() {
            return rep;
        }
        let size = scp.cp.size as usize;
        let leaves = &self.log.leaves[..size.min(self.log.leaves.len())];
        for ev in self.evidence.get(&w).map(|v| v.as_slice()).unwrap_or(&[]) {
            for p in std::iter::once(&ev.p_stmt).chain(ev.p_rcpt.iter()) {
                if p.epoch != scp.cp.epoch {
                    continue;
                }
                rep.checked += 1;
                let pos = p.pos as usize;
                let ok = pos < size && {
                    let path = crate::merkle::inclusion_proof(pos, leaves);
                    crate::merkle::verify_inclusion(p.pos, scp.cp.size, &p.leaf, &path, &scp.cp.root)
                };
                if !ok {
                    let leaf_at_pos = (pos < leaves.len()).then(|| (leaves[pos], crate::merkle::inclusion_proof(pos, leaves)));
                    rep.evidence.push(crate::blame::Evidence::Omission { promise: p.clone(), scp: scp.clone(), leaf_at_pos });
                }
            }
        }
        rep
    }

    /// Witness refusal: the witness signs REJ on H(m) and the reason and
    /// logs the refusal record with the agent's signature, then does not
    /// execute. The promise lets the witness prove the refusal was logged.
    pub fn refuse(&mut self, stmt: Stmt, sig_a: Signature, rsn: u8) -> Option<Promise> {
        if !self.log_refusals {
            return None;
        }
        let hs = stmt.hash();
        let sig_r = self.witnesses[&stmt.witness].sign(tag::REJ, &Rej::body(&hs, rsn));
        let p = self.log.append(Record::Rej(Rej { stmt, reason: rsn }), &[sig_a, sig_r], &self.dir).ok()?;
        self.refusals.push((hs, rsn, p.clone()));
        Some(p)
    }

    /// Witness, phase 2 (after execution): commit to the result, sign and
    /// submit the receipt, and obtain its promise.
    pub fn witness_finish(&mut self, hs: H32, res: &[u8]) -> Option<Promise> {
        let (w, i) = *self.ev_index.get(&hs)?;
        // Idempotence: the receipt is stored durably before it is released,
        // keyed by the statement hash. A witness that restarts after signing
        // and is asked to finish the same statement again returns the stored
        // receipt and its promise instead of signing a second receipt (which
        // would be evidence for blame case 6 against it).
        if let Some(rc) = self.evidence[&w][i].rcpt.clone() {
            if let Some(p) = self.evidence[&w][i].p_rcpt.clone() {
                return Some(p);
            }
            let sig_w = self.evidence[&w][i].sig_w.clone()?;
            let p = self.log.append(Record::Rcpt(rc), std::slice::from_ref(&sig_w), &self.dir).ok()?;
            self.evidence.get_mut(&w).unwrap()[i].p_rcpt = Some(p.clone());
            return Some(p);
        }
        let rho_res = fresh_rho();
        let rcpt = Rcpt { witness: w, h_stmt: hs, h_res: commit(b"RES", res, &rho_res), epoch: self.epoch() };
        let sig_w = self.witnesses[&w].sign(tag::RCP, &rcpt.ser());
        // the witness returns the result and the signed receipt to the agent
        self.rcpt_hash.insert(hs, rcpt.hash());
        // the witness keeps its signed receipt even if no promise arrives:
        // it shows that the action was executed and receipted
        {
            let ev = &mut self.evidence.get_mut(&w).unwrap()[i];
            ev.rcpt = Some(rcpt.clone());
            ev.sig_w = Some(sig_w.clone());
            ev.rho_res = rho_res;
        }
        let p = self.log.append(Record::Rcpt(rcpt), std::slice::from_ref(&sig_w), &self.dir).ok()?;
        self.evidence.get_mut(&w).unwrap()[i].p_rcpt = Some(p.clone());
        Some(p)
    }

    /// Both phases for one action. Returns the statement hash and the
    /// statement's promise.
    pub fn witness_process(&mut self, stmt: Stmt, sig_a: Signature, req: &[u8], res: &[u8]) -> Option<(H32, Promise)> {
        let (hs, p) = self.witness_begin(stmt, sig_a, req)?;
        self.witness_finish(hs, res)?;
        Some((hs, p))
    }

    /// One sequential action. If the witness refuses, the agent does not
    /// reuse the counter: an honest agent never signs two statements with
    /// one counter, so a refused statement only leaves a gap.
    pub fn act(&mut self, agent: u32, witness: u32, tool: u16, req: &[u8], res: &[u8], parents: Vec<H32>) -> Option<(H32, Promise)> {
        let (stmt, sig) = self.agent_statement(agent, witness, tool, req, parents);
        let r = self.witness_process(stmt, sig, req, res)?;
        self.complete(agent, r.0);
        Some(r)
    }

    /// One agent step with parallel tool calls, as in a real deployment:
    /// the agent signs one statement per call (consecutive counters, same
    /// `prev`), the witnesses submit the statements in a random order
    /// (phase 1), and the receipts arrive in another random order (phase 2).
    /// Returns the statement hashes in call order, the computation time per
    /// action in microseconds, and the number of statements that arrived
    /// after a statement of the same agent with a higher counter (each of
    /// which a counter-order check would have flagged).
    pub fn run_step<R: rand::Rng>(
        &mut self,
        agent: u32,
        calls: &[(u32, u16, Vec<u8>, Vec<u8>)],
        parents: Vec<H32>,
        rng: &mut R,
    ) -> Option<(Vec<H32>, Vec<f64>, usize)> {
        use rand::seq::SliceRandom;
        use std::time::Instant;
        let mut signed = vec![];
        let mut us = vec![0.0f64; calls.len()];
        for (i, (w, tool, req, _)) in calls.iter().enumerate() {
            let t = Instant::now();
            signed.push(self.agent_statement(agent, *w, *tool, req, parents.clone()));
            us[i] += t.elapsed().as_secs_f64() * 1e6;
        }
        let mut order: Vec<usize> = (0..calls.len()).collect();
        order.shuffle(rng);
        let mut hs = vec![[0u8; 32]; calls.len()];
        let mut inversions = 0;
        let mut max_ctr: Option<u64> = None;
        for &i in &order {
            let (stmt, sig) = signed[i].clone();
            if max_ctr.is_some_and(|m| stmt.ctr < m) {
                inversions += 1;
            }
            max_ctr = Some(max_ctr.map_or(stmt.ctr, |m| m.max(stmt.ctr)));
            let t = Instant::now();
            hs[i] = self.witness_begin(stmt, sig, &calls[i].2)?.0;
            us[i] += t.elapsed().as_secs_f64() * 1e6;
        }
        order.shuffle(rng);
        for &i in &order {
            let t = Instant::now();
            self.witness_finish(hs[i], &calls[i].3)?;
            us[i] += t.elapsed().as_secs_f64() * 1e6;
        }
        self.complete(agent, *hs.last().unwrap());
        Some((hs, us, inversions))
    }

    /// Evidence for Blame case 8 against the witness of statement `hs`: the
    /// statement, the witness's acceptance, the opened request and the
    /// statement's delegation chain with the issuers' signatures. Anyone who
    /// holds the opening (the principal in a dispute) can assemble it.
    pub fn caveat_evidence(&self, hs: &H32, req: &[u8]) -> Option<crate::blame::Evidence> {
        let (w, i) = self.ev_index.get(hs)?;
        let ev = &self.evidence[w][*i];
        let mut chain = vec![];
        let mut cur = ev.stmt.h_dlg;
        while let Some(d) = self.delegs.get(&cur) {
            chain.push((d.clone(), self.deleg_sigs.get(&cur)?.clone()));
            if d.parent == [0u8; 32] {
                break;
            }
            cur = d.parent;
        }
        Some(crate::blame::Evidence::CaveatViolation { stmt: ev.stmt.clone(), acc: ev.sig_acc.clone(), req: req.to_vec(), rho: ev.rho_req, chain })
    }

    /// Honest committee member `idx` applies the missed-seal rule to epoch
    /// `t`: it signs only past the deadline and only if it holds no
    /// checkpoint of `t` with k valid cosignatures. Returns (member id,
    /// signing epoch, signature), or `None` if the rule does not let it sign.
    pub fn missed_seal(&mut self, idx: usize, t: u32) -> Option<(u32, u32, Signature)> {
        let id = self.dir.committee[idx];
        self.committee.missed_seal(idx, t).map(|(e, s)| (id, e, s))
    }

    /// A corrupt member signs a missed-seal statement regardless of the rule
    /// (used to test that Blame rejects statements signed too early).
    pub fn missed_seal_corrupt(&self, idx: usize, t: u32) -> (u32, u32, Signature) {
        let k = &self.committee.members[idx];
        (self.dir.committee[idx], k.epoch, k.sign(tag::MSD, &crate::blame::missed_seal_body(t)))
    }

    /// Committee relay, member `idx`: forward the statement with hash `h` to
    /// the log server. If the log server answers (here: it does not censor
    /// `h`), the member returns `None` and passes the answer on; otherwise,
    /// after the delay bound, it signs a timeout statement for Blame case 9.
    pub fn relay_timeout(&self, idx: usize, h: &H32) -> Option<(u32, u32, Signature)> {
        if !self.censor.contains(h) {
            return None;
        }
        let k = &self.committee.members[idx];
        let t = self.log.epoch();
        Some((self.dir.committee[idx], k.epoch, k.sign(tag::TMO, &crate::blame::timeout_body(h, t))))
    }

    /// The committee relay for one member: it forwards the submission to the
    /// log server and returns the promise or signed rejection it received,
    /// or, if the log server stays silent (censorship or the `refuse`
    /// attack), the member's timeout statement.
    pub fn relay(&mut self, idx: usize, rec: Record, sigs: &[Signature]) -> RelayOutcome {
        let h = match &rec {
            Record::Stmt(m) => m.hash(),
            other => other.leaf(),
        };
        if self.censor.contains(&h) || self.log.refuse {
            let k = &self.committee.members[idx];
            let t = self.log.epoch();
            return RelayOutcome::Timeout((self.dir.committee[idx], k.epoch, k.sign(tag::TMO, &crate::blame::timeout_body(&h, t))));
        }
        match self.log.answer(rec, sigs, &self.dir) {
            Ok(p) => RelayOutcome::Promise(p),
            Err((reason, sig)) => RelayOutcome::Rejected(reason, sig),
        }
    }

    /// A corrupt member's timeout statement, signed whether or not the log
    /// server answered (used to test fairness).
    pub fn forged_timeout(&self, idx: usize, h: &H32) -> (u32, u32, Signature) {
        let k = &self.committee.members[idx];
        let t = self.log.epoch();
        (self.dir.committee[idx], k.epoch, k.sign(tag::TMO, &crate::blame::timeout_body(h, t)))
    }

    /// Advance the keys of the committee members only, as at the deadline of
    /// an epoch that the log server never sealed.
    pub fn advance_committee(&mut self) {
        for m in self.committee.members.iter_mut() {
            m.update();
        }
    }

    /// Seal the epoch and advance every party's key.
    pub fn seal(&mut self) -> SignedCheckpoint {
        // Each witness checks the receipts' promises it received this epoch
        // in one batch: one hash-to-curve and two 128-bit scalar
        // multiplications per promise, two Miller loops. (Statement promises
        // were checked individually before execution.)
        let t = self.log.epoch();
        let lp = &self.dir.parties[&self.dir.log_server];
        let lpk = lp.epks[t as usize];
        let t_batch = std::time::Instant::now();
        let mut n_batch = 0;
        for evs in self.evidence.values() {
            let mine: Vec<&Promise> = evs.iter().filter_map(|e| e.p_rcpt.as_ref()).filter(|p| p.epoch == t).collect();
            if mine.is_empty() {
                continue;
            }
            n_batch += mine.len();
            assert!(promises_ok(&lpk, &lp.rt, t, &mine), "invalid promise");
        }
        self.last_batch = (t_batch.elapsed().as_secs_f64() * 1e6, n_batch);
        let start = self.log.epoch_start;
        let all: Vec<usize> = (0..self.committee.members.len()).collect();
        let recipients = self.seal_recipients.clone().unwrap_or(all);
        let signers: Vec<usize> = self.committee_signers.iter().copied().filter(|i| recipients.contains(i)).collect();
        let (scp, agg) = self.log.seal(&mut self.committee, &signers);
        // the log server sends the cosigned checkpoint to the members
        self.committee.deliver(&scp, &recipients, &self.dir);
        let recs = self.log.records[start..].to_vec();
        self.sealed.push((recs, agg, scp.clone()));
        for k in self.principals.values_mut() {
            k.update();
        }
        for a in self.agents.values_mut() {
            match a.next.take() {
                // rotation: switch to the fresh chain at its start; the old
                // chain's key is dropped (erased)
                Some(n) if n.t_start == a.key.epoch + 1 => a.key = n,
                n => {
                    a.next = n;
                    // a short sub-agent chain simply expires at its end
                    if a.key.epoch + 1 < a.key.t_start + a.key.t_max {
                        a.key.update();
                    }
                }
            }
        }
        for w in self.witnesses.values_mut() {
            w.update();
        }
        scp
    }
}
