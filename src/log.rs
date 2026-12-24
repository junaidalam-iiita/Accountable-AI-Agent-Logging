//! Log server and checkpoint committee.

use crate::audit::{apply_record, check_record_hard, findings, result_findings, sweep_unreceipted, verify_cosig, verify_one, verify_submission, AuditError, AuditState, Directory};
use crate::keys::PartyPub;
use std::collections::HashSet;
use crate::keys::KeyChain;
use crate::merkle::{consistency_proof, verify_consistency, Frontier};
use crate::proto::{Checkpoint, Promise, Record, SignedCheckpoint};
use crate::{h, tag, H32};
use blst::min_sig::{AggregateSignature, Signature};

pub struct LogServer {
    pub key: KeyChain,
    pub records: Vec<Record>,
    pub leaves: Vec<H32>,
    frontier: Frontier,
    agg: Option<AggregateSignature>,
    pub epoch_start: usize,
    pub checkpoints: Vec<SignedCheckpoint>,
    /// The log server's own copy of the auditor state, used to validate
    /// submissions before it promises a position.
    vstate: AuditState,
    /// Attack simulation: a malicious log server that refuses to issue
    /// promises (it returns no signed object, so nothing can be shown).
    pub refuse: bool,
    /// Attack simulation: a malicious log server that returns promises
    /// with invalid signatures.
    pub bad_promise: bool,
    /// Receipt deadline in epochs (as in the directory).
    pub rcpt_deadline: u32,
    /// Attack simulation: a malicious log server that keeps every record's
    /// individual signatures, so that it can rebuild a valid aggregate after
    /// dropping, reordering or duplicating records (the strongest omission
    /// adversary; an honest one erases them).
    pub adv_sigs: Option<Vec<Vec<Signature>>>,
    /// Promises already issued, by leaf: a resubmission of a logged record
    /// (for example through the committee relay after a lost promise) is
    /// answered with the existing promise, so submission is idempotent.
    issued: std::collections::HashMap<crate::H32, Promise>,
}

/// Body of the log server's signed rejection of a submission with leaf `leaf`.
pub fn nak_body(leaf: &crate::H32, reason: &str) -> Vec<u8> {
    let mut b = b"NAK".to_vec();
    b.extend_from_slice(leaf);
    b.extend_from_slice(reason.as_bytes());
    b
}

impl LogServer {
    pub fn new(key: KeyChain) -> Self {
        LogServer {
            key,
            records: vec![],
            leaves: vec![],
            frontier: Frontier::default(),
            agg: None,
            epoch_start: 0,
            checkpoints: vec![],
            vstate: AuditState::default(),
            refuse: false,
            bad_promise: false,
            rcpt_deadline: 1,
            adv_sigs: None,
            issued: std::collections::HashMap::new(),
        }
    }

    /// Answer a submission as an honest log server must under the committee
    /// relay: a promise (the existing one for a record already logged) or a
    /// signed rejection naming the failed check, never silence.
    pub fn answer(&mut self, rec: Record, sigs: &[Signature], dir: &Directory) -> Result<Promise, (String, Signature)> {
        let leaf = rec.leaf();
        match self.append(rec, sigs, dir) {
            Ok(p) => Ok(p),
            Err(e) => {
                let reason = format!("{:?}", e);
                let sig = self.key.sign(crate::tag::NAK, &nak_body(&leaf, &reason));
                Err((reason, sig))
            }
        }
    }

    pub fn epoch(&self) -> u32 {
        self.key.epoch
    }

    /// The log server's validator state (read by the simulation's
    /// witnesses to look up keys admitted by KEY records, as a witness would
    /// from the promised KEY record).
    pub fn state(&self) -> &AuditState {
        &self.vstate
    }

    /// Validate a submission (hard checks and signatures) and append it.
    /// Returns a sequenced append promise, or the reason for rejection.
    /// Soft findings (for example an unauthorized action) do not prevent
    /// appending: the action happened and is recorded.
    pub fn append(&mut self, rec: Record, sigs: &[Signature], dir: &Directory) -> Result<Promise, AuditError> {
        let t = self.key.epoch;
        if self.refuse {
            return Err(AuditError::Structure("no promise issued".into()));
        }
        if let Some(p) = self.issued.get(&rec.leaf()) {
            return Ok(p.clone());
        }
        check_record_hard(&self.vstate, dir, &rec, t)?;
        if !verify_submission(dir, &self.vstate, &rec, sigs) {
            return Err(AuditError::Signature);
        }
        let pos = self.leaves.len() as u64;
        let f = findings(&self.vstate, dir, &rec, t);
        apply_record(&mut self.vstate, &rec, pos, &f);
        result_findings(&mut self.vstate, &rec, pos);
        let leaf = rec.leaf();
        let p = self.push(rec, sigs);
        self.issued.insert(leaf, p.clone());
        Ok(p)
    }

    /// Attack simulation: a malicious log server appends without checks.
    pub fn append_unchecked(&mut self, rec: Record, sigs: &[Signature]) -> Promise {
        self.push(rec, sigs)
    }

    fn push(&mut self, rec: Record, sigs: &[Signature]) -> Promise {
        let leaf = rec.leaf();
        let pos = self.leaves.len() as u64;
        self.leaves.push(leaf);
        self.frontier.push(leaf);
        self.records.push(rec);
        if let Some(a) = self.adv_sigs.as_mut() {
            a.push(sigs.to_vec());
        }
        for s in sigs {
            match &mut self.agg {
                None => self.agg = Some(AggregateSignature::from_signature(s)),
                Some(a) => a.add_signature(s, false).expect("aggregate"),
            }
        }
        let mut body = Promise::body(self.key.epoch, pos, &leaf);
        if self.bad_promise {
            body.push(0); // signs a different message: invalid for (epoch, pos, leaf)
        }
        Promise { epoch: self.key.epoch, pos, leaf, sig: self.key.sign(tag::PRM, &body) }
    }

    /// Attack simulation: a malicious log server replaces the record at
    /// `pos` (and may drop signatures from the aggregate by rebuilding it).
    pub fn malicious_replace(&mut self, pos: usize, rec: Record) {
        self.leaves[pos] = rec.leaf();
        self.records[pos] = rec;
        self.rebuild_frontier();
    }
    /// Attack simulation: drop the most recent record.
    pub fn malicious_drop_last(&mut self) {
        self.leaves.pop();
        self.records.pop();
        self.rebuild_frontier();
    }
    /// Attack simulation (needs `adv_sigs`): remove the record at `pos` of
    /// the current epoch and rebuild a valid aggregate for the rest.
    pub fn malicious_remove(&mut self, pos: usize) {
        self.leaves.remove(pos);
        self.records.remove(pos);
        self.adv_sigs.as_mut().expect("adv_sigs").remove(pos);
        self.rebuild_frontier();
        self.rebuild_agg();
    }
    /// Attack simulation: swap two records of the current epoch.
    pub fn malicious_swap(&mut self, i: usize, j: usize) {
        self.leaves.swap(i, j);
        self.records.swap(i, j);
        self.adv_sigs.as_mut().expect("adv_sigs").swap(i, j);
        self.rebuild_frontier();
    }
    /// Attack simulation: overwrite record `j` with a copy of record `i`.
    pub fn malicious_duplicate(&mut self, i: usize, j: usize) {
        self.leaves[j] = self.leaves[i];
        self.records[j] = self.records[i].clone();
        let a = self.adv_sigs.as_mut().expect("adv_sigs");
        a[j] = a[i].clone();
        self.rebuild_frontier();
        self.rebuild_agg();
    }
    /// The log server's signature on an arbitrary checkpoint for the current
    /// epoch (for an equivocation attack).
    pub fn malicious_sign_checkpoint(&self, cp: &Checkpoint) -> Signature {
        self.key.sign(tag::LCP, &cp.ser())
    }
    /// The checkpoint the log server would seal now (without sealing).
    pub fn pending_checkpoint(&self) -> Checkpoint {
        let h_agg = match self.current_agg() {
            Some(s) => h(&[b"AGG", &s.compress()]),
            None => [0u8; 32],
        };
        Checkpoint {
            epoch: self.key.epoch,
            size: self.leaves.len() as u64,
            root: self.frontier.root(),
            h_agg,
            h_prev: self.checkpoints.last().map(|p| p.cp.hash()).unwrap_or([0u8; 32]),
        }
    }
    fn rebuild_agg(&mut self) {
        let mut agg: Option<AggregateSignature> = None;
        for sigs in &self.adv_sigs.as_ref().expect("adv_sigs")[self.epoch_start..] {
            for s in sigs {
                match &mut agg {
                    None => agg = Some(AggregateSignature::from_signature(s)),
                    Some(a) => a.add_signature(s, false).expect("aggregate"),
                }
            }
        }
        self.agg = agg;
    }
    fn rebuild_frontier(&mut self) {
        let mut f = Frontier::default();
        for l in &self.leaves {
            f.push(*l);
        }
        self.frontier = f;
    }

    /// Current epoch's aggregate signature (None if the epoch is empty).
    pub fn current_agg(&self) -> Option<Signature> {
        self.agg.as_ref().map(|a| a.to_signature())
    }

    /// Seal the epoch: build the checkpoint, obtain committee cosignatures
    /// (each member checks consistency with the previous checkpoint), then
    /// erase the aggregate state and evolve the log server's key.
    pub fn seal(&mut self, committee: &mut Committee, signers: &[usize]) -> (SignedCheckpoint, Option<Signature>) {
        let agg = self.current_agg();
        let h_agg = match &agg {
            Some(s) => h(&[b"AGG", &s.compress()]),
            None => [0u8; 32],
        };
        let prev = self.checkpoints.last();
        let cp = Checkpoint {
            epoch: self.key.epoch,
            size: self.leaves.len() as u64,
            root: self.frontier.root(),
            h_agg,
            h_prev: prev.map(|p| p.cp.hash()).unwrap_or([0u8; 32]),
        };
        let proof = match prev {
            Some(p) => consistency_proof(p.cp.size as usize, &self.leaves),
            None => vec![],
        };
        let prev_cp = prev.map(|p| p.cp.clone());
        let log_sig = self.key.sign(tag::LCP, &cp.ser());
        let (cosig, bitmap) = committee.cosign(&cp, &log_sig, prev_cp.as_ref(), &proof, signers);
        let scp = SignedCheckpoint { cp, log_sig, cosig, bitmap };
        self.checkpoints.push(scp.clone());
        self.agg = None;
        self.vstate.epoch_leaves.clear();
        sweep_unreceipted(&mut self.vstate, self.key.epoch, self.rcpt_deadline);
        self.epoch_start = self.leaves.len();
        self.key.update();
        (scp, agg)
    }
}

pub struct Committee {
    pub members: Vec<KeyChain>,
    /// Latest checkpoint each member cosigned, with the log server's
    /// signature on it and the member's own signature. Members serve this
    /// to auditors (checkpoint distribution).
    pub last: Vec<Option<(Checkpoint, Signature, Signature)>>,
    /// The log server's public key chain, against which each member checks
    /// the log server's signature before it cosigns (set by the deployment).
    pub log_pub: Option<PartyPub>,
    /// Per member: epochs for which it holds a checkpoint with at least k
    /// valid cosignatures (delivered by the log server after sealing).
    pub sealed_seen: Vec<HashSet<u32>>,
    /// Per member: epochs on which it signed a missed-seal statement. A
    /// member never cosigns such an epoch afterwards.
    pub msd_signed: Vec<HashSet<u32>>,
}

impl Committee {
    pub fn new(members: Vec<KeyChain>) -> Self {
        let n = members.len();
        Committee { members, last: vec![None; n], log_pub: None, sealed_seen: vec![HashSet::new(); n], msd_signed: vec![HashSet::new(); n] }
    }

    /// Whether member `i` follows its own rules in cosigning `cp`: it has not
    /// cosigned this or a later epoch, has not signed a missed-seal statement
    /// on it, the checkpoint extends the last checkpoint the member itself
    /// cosigned, and the log server's signature verifies.
    fn may_cosign(&self, i: usize, cp: &Checkpoint, log_sig: &Signature, prev: Option<&Checkpoint>) -> bool {
        if self.msd_signed[i].contains(&cp.epoch) {
            return false;
        }
        if let Some((own, _, _)) = &self.last[i] {
            if own.epoch >= cp.epoch {
                return false; // once per epoch
            }
            if let Some(p) = prev {
                if p.epoch == own.epoch && p != own {
                    return false; // the chain does not extend what this member cosigned
                }
            }
        }
        match &self.log_pub {
            Some(lp) => lp.covers(cp.epoch) && verify_one(&lp.epk(cp.epoch), &crate::aug_msg(tag::LCP, &lp.rt, cp.epoch, &cp.ser()), log_sig),
            None => true,
        }
    }

    /// The log server delivers a sealed checkpoint to members `to`. A member
    /// records the epoch as sealed only if the cosignature reaches the
    /// threshold and verifies.
    pub fn deliver(&mut self, scp: &SignedCheckpoint, to: &[usize], dir: &Directory) {
        if verify_cosig(dir, scp).is_ok() {
            for &i in to {
                self.sealed_seen[i].insert(scp.cp.epoch);
            }
        }
    }

    /// Missed-seal rule of member `i` for epoch `t`: once its key has moved
    /// past epoch t (the deadline in this simulation), a member that holds
    /// no checkpoint of t with k valid cosignatures signs a missed-seal
    /// statement, even if it cosigned a checkpoint of t itself, and from then
    /// on never cosigns t. Returns the signing epoch and signature.
    pub fn missed_seal(&mut self, i: usize, t: u32) -> Option<(u32, Signature)> {
        let k = &self.members[i];
        if k.epoch <= t || self.sealed_seen[i].contains(&t) {
            return None;
        }
        self.msd_signed[i].insert(t);
        Some((k.epoch, k.sign(tag::MSD, &crate::blame::missed_seal_body(t))))
    }
}

impl Committee {
    /// Members in `signers` cosign if their own rules allow it (see
    /// `may_cosign`); the others abstain.
    pub fn cosign(
        &mut self,
        cp: &Checkpoint,
        log_sig: &Signature,
        prev: Option<&Checkpoint>,
        proof: &[H32],
        signers: &[usize],
    ) -> (Signature, Vec<bool>) {
        if let Some(p) = prev {
            assert_eq!(cp.h_prev, p.hash(), "checkpoint chain broken");
            assert!(
                verify_consistency(p.size, cp.size, &p.root, &cp.root, proof),
                "inconsistent checkpoint"
            );
        }
        let mut bitmap = vec![false; self.members.len()];
        let mut agg: Option<AggregateSignature> = None;
        for &i in signers {
            if !self.may_cosign(i, cp, log_sig, prev) {
                continue;
            }
            let s = self.members[i].sign(tag::CKP, &cp.ser());
            self.last[i] = Some((cp.clone(), log_sig.clone(), s.clone()));
            bitmap[i] = true;
            match &mut agg {
                None => agg = Some(AggregateSignature::from_signature(&s)),
                Some(a) => a.add_signature(&s, false).unwrap(),
            }
        }
        for m in self.members.iter_mut() {
            m.update();
        }
        (agg.expect("no signers").to_signature(), bitmap)
    }
}
