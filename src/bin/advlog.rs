//! Randomized malicious log server over the AgentDojo corpus.
//!
//! The corpus (every injection and benign run of forensics.json) is cut into
//! trials of consecutive runs. Each trial is a fresh deployment (one witness
//! per suite, suite-wide delegations, a committee of 4 with threshold 3) in
//! which honest agents and witnesses run every call through the two-phase
//! protocol. In each trial the log server is either honest or, in one
//! randomly chosen epoch, misbehaves in one of six ways:
//!
//!   drop        removes a promised record and rebuilds a valid aggregate
//!   reorder     swaps two promised records
//!   substitute  overwrites a promised record with a copy of another
//!   invalid     inserts a record with a forged receipt signature
//!   equivocate  signs a second checkpoint for the epoch and shows it to a
//!               witness, while the committee cosigns the first
//!   stall       promises positions in the epoch and never seals it
//!
//! and three behaviours added in the which are not among
//! the attacks the construction lists:
//!
//!   split       gives two promises for one position: it removes the last
//!               record after promising it, so the next submission (from
//!               the same or another witness) is promised the same position
//!   boundary    drops the last record promised before the epoch boundary,
//!               as if it had arrived too late for the epoch
//!   collude     a corrupt agent and the log server move a statement before
//!               the statement it cites, so that the citation dangles
//!
//! The adversary keeps every individual signature, so its views always carry
//! a valid aggregate and are cosigned by the honest committee. After the
//! trial the honest parties run their own procedures: each witness monitors
//! its promises against every cosigned checkpoint, compares any checkpoint
//! the log server showed it with the cosigned one, and, for an unsealed
//! epoch, collects the committee's missed-seal statements; an auditor audits
//! the served views. Every piece of evidence goes to Blame. Reported per
//! behaviour: trials, trials in which Blame names the log server, the party
//! that found it, and any blame of a party other than a misbehaving log
//! server (false blame), which includes every blame in an honest trial.
//!
//! usage: advlog <forensics.json> <out.json> [runs per trial] [seed] [max trials] [kinds]
//! where kinds is a comma-separated subset of the behaviours, cycled over
//! the trials (default: the seven of the ).

use rand::{Rng, SeedableRng};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use wdal::audit::{verify_epoch, AuditError, AuditState};
use wdal::blame::{blame, Culprit, Evidence};
use wdal::keys::{register, sign_with};
use wdal::merkle::Frontier;
use wdal::proto::{scope_from, Checkpoint, Rcpt, Record};
use wdal::sim::Deployment;
use wdal::tag;

const KINDS: [&str; 10] = ["honest", "drop", "reorder", "substitute", "invalid", "equivocate", "stall", "split", "boundary", "collude"];
const EPOCH_ACTIONS: usize = 120;

struct Call {
    step: usize,
    tool: String,
}
struct Run {
    suite: String,
    calls: Vec<Call>,
}

#[derive(Default, Clone, serde::Serialize)]
struct Tally {
    trials: usize,
    blamed_log_server: usize,
    by_monitoring: usize,
    by_audit: usize,
    by_equivocation: usize,
    by_missed_seal: usize,
    false_blame: usize,
    evidence_items: usize,
    actions: usize,
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let v: Value = serde_json::from_str(&std::fs::read_to_string(&a[1]).unwrap()).unwrap();
    let per_trial: usize = a.get(3).and_then(|x| x.parse().ok()).unwrap_or(40);
    let seed: u64 = a.get(4).and_then(|x| x.parse().ok()).unwrap_or(7);
    let max_trials: usize = a.get(5).and_then(|x| x.parse().ok()).unwrap_or(usize::MAX);
    let kinds: Vec<&'static str> = match a.get(6) {
        Some(list) => list.split(',').map(|k| *KINDS.iter().find(|x| **x == k).expect("unknown behaviour")).collect(),
        None => KINDS[..7].to_vec(),
    };
    let mut rng = rand::rngs::StdRng::seed_from_u64(seed);
    let mut runs: Vec<Run> = vec![];
    for key in ["runs", "benign_runs"] {
        for r in v[key].as_array().unwrap() {
            let calls: Vec<Call> = r["calls"]
                .as_array()
                .unwrap()
                .iter()
                .map(|c| Call { step: c["step"].as_u64().unwrap() as usize, tool: c["tool"].as_str().unwrap().into() })
                .collect();
            if !calls.is_empty() {
                runs.push(Run { suite: r["suite"].as_str().unwrap().into(), calls });
            }
        }
    }
    let mut suites: Vec<String> = runs.iter().map(|r| r.suite.clone()).collect();
    suites.sort();
    suites.dedup();
    let mut tool_id: HashMap<(String, String), u16> = HashMap::new();
    for r in &runs {
        for c in &r.calls {
            let n = tool_id.len() as u16;
            tool_id.entry((r.suite.clone(), c.tool.clone())).or_insert(n);
        }
    }
    let mut tallies: BTreeMap<&str, Tally> = kinds.iter().map(|k| (*k, Tally::default())).collect();
    let n_trials = runs.len().div_ceil(per_trial);
    for (ti, chunk) in runs.chunks(per_trial).enumerate().take(max_trials) {
        let kind = kinds[ti % kinds.len()];
        let t = tallies.get_mut(kind).unwrap();
        let (found, fb, items, acts) = trial(chunk, &suites, &tool_id, kind, &mut rng);
        t.trials += 1;
        t.actions += acts;
        t.evidence_items += items;
        t.false_blame += fb as usize;
        if !found.is_empty() {
            t.blamed_log_server += 1;
        }
        for f in found {
            match f {
                "monitoring" => t.by_monitoring += 1,
                "audit" => t.by_audit += 1,
                "equivocation" => t.by_equivocation += 1,
                _ => t.by_missed_seal += 1,
            }
        }
        if ti % 50 == 0 {
            eprintln!("trial {ti}/{n_trials}");
        }
    }
    let out = json!({"runs": runs.len(), "runs_per_trial": per_trial, "epoch_actions": EPOCH_ACTIONS, "seed": seed, "kinds": tallies});
    std::fs::write(&a[2], serde_json::to_string_pretty(&out).unwrap()).unwrap();
    eprintln!("done");
}

/// One trial. Returns the procedures whose evidence made Blame name the log
/// server, whether any evidence blamed someone it should not have, the
/// number of evidence items, and the number of actions.
fn trial<R: Rng>(
    runs: &[Run],
    suites: &[String],
    tool_id: &HashMap<(String, String), u16>,
    kind: &str,
    rng: &mut R,
) -> (Vec<&'static str>, bool, usize, usize) {
    let (mut d, ids) = Deployment::new(1, runs.len() as u32, suites.len() as u32, 4, 3, 16);
    d.log.adv_sigs = Some(vec![]);
    let mut witness_of: HashMap<u16, u32> = HashMap::new();
    for ((su, _), t) in tool_id {
        let w = ids.witnesses[suites.iter().position(|x| x == su).unwrap()];
        d.bind(*t, w);
        witness_of.insert(*t, w);
    }
    let p = ids.principals[0];
    for (i, r) in runs.iter().enumerate() {
        let tools: Vec<u16> = tool_id.iter().filter(|((s, _), _)| *s == r.suite).map(|(_, t)| *t).collect();
        d.delegate(p, ids.agents[i], scope_from(&tools), 15, [0u8; 32]);
    }
    d.seal();
    let total: usize = runs.iter().map(|r| r.calls.len()).sum();
    let n_epochs = total.div_ceil(EPOCH_ACTIONS).max(1);
    let attack_epoch = rng.gen_range(0..n_epochs);
    let mut epoch_no = 0usize;
    let mut since = 0usize;
    let mut acts = 0usize;
    let mut shown: Option<(Checkpoint, blst::min_sig::Signature)> = None;
    let mut stalled: Option<u32> = None;
    let mut split_done = false;
    type Shown = Option<(Checkpoint, blst::min_sig::Signature)>;
    let seal = |d: &mut Deployment, epoch_no: &mut usize, rng: &mut R, shown: &mut Shown, stalled: &mut Option<u32>| -> bool {
        if *epoch_no == attack_epoch && kind != "honest" {
            let s = d.log.epoch_start;
            let n = d.log.records.len();
            if n >= s + 2 {
                let i = rng.gen_range(s..n);
                let mut j = rng.gen_range(s..n);
                while j == i {
                    j = rng.gen_range(s..n);
                }
                match kind {
                    "drop" => d.log.malicious_remove(i),
                    "reorder" => d.log.malicious_swap(i, j),
                    "substitute" => d.log.malicious_duplicate(i, j),
                    "invalid" => {
                        let w = ids.witnesses[0];
                        let rc = Rcpt { witness: w, h_stmt: [7u8; 32], h_res: [9u8; 32], epoch: d.log.epoch() };
                        let fake = sign_with(&register(4242, 16, b"x").0.leak(), &d.dir.parties[&w].rt, d.log.epoch(), tag::RCP, b"junk");
                        d.log.append_unchecked(Record::Rcpt(rc), &[fake]);
                    }
                    "equivocate" => {
                        let mut cp = d.log.pending_checkpoint();
                        let mut f = Frontier::default();
                        for l in &d.log.leaves[..n - 1] {
                            f.push(*l);
                        }
                        cp.size -= 1;
                        cp.root = f.root();
                        let sig = d.log.malicious_sign_checkpoint(&cp);
                        *shown = Some((cp, sig));
                    }
                    "boundary" => d.log.malicious_remove(n - 1),
                    "collude" => {
                        // a statement that cites (prev) another statement of
                        // this epoch is moved before it
                        let pos_of: HashMap<wdal::H32, usize> = (s..n)
                            .filter_map(|k| if let Record::Stmt(x) = &d.log.records[k] { Some((x.hash(), k)) } else { None })
                            .collect();
                        let pair = (s..n).find_map(|k| match &d.log.records[k] {
                            Record::Stmt(x) => pos_of.get(&x.prev).map(|&i| (i, k)),
                            _ => None,
                        });
                        let (i, k) = pair.unwrap_or((i, j));
                        d.log.malicious_swap(i, k);
                    }
                    "stall" => {
                        *stalled = Some(d.log.epoch());
                        return false;
                    }
                    _ => {}
                }
            }
        }
        d.seal();
        *epoch_no += 1;
        true
    };
    'outer: for (i, r) in runs.iter().enumerate() {
        let a = ids.agents[i];
        let nsteps = r.calls.iter().map(|c| c.step + 1).max().unwrap_or(0);
        let mut prev: Vec<wdal::H32> = vec![];
        for s in 0..nsteps {
            let calls: Vec<(u32, u16, Vec<u8>, Vec<u8>)> = r
                .calls
                .iter()
                .enumerate()
                .filter(|(_, c)| c.step == s)
                .map(|(j, c)| {
                    let t = tool_id[&(r.suite.clone(), c.tool.clone())];
                    (witness_of[&t], t, format!("{{\"f\":\"{}\",\"j\":{j}}}", c.tool).into_bytes(), format!("result {j}").into_bytes())
                })
                .collect();
            if calls.is_empty() {
                continue;
            }
            if let Some((hs, _, _)) = d.run_step(a, &calls, prev.clone(), rng) {
                prev = hs;
            }
            if kind == "split" && epoch_no == attack_epoch && !split_done && d.log.records.len() > d.log.epoch_start + 1 {
                // the next submission is promised the position just vacated
                let n = d.log.records.len();
                d.log.malicious_remove(n - 1);
                split_done = true;
            }
            acts += calls.len();
            since += calls.len();
            if since >= EPOCH_ACTIONS {
                since = 0;
                if !seal(&mut d, &mut epoch_no, rng, &mut shown, &mut stalled) {
                    break 'outer;
                }
            }
        }
    }
    if stalled.is_none() && !seal(&mut d, &mut epoch_no, rng, &mut shown, &mut stalled) {
        // the attack epoch was the last one
    }
    // ---- the honest parties' procedures
    let mut ev: Vec<(&'static str, Evidence)> = vec![];
    for idx in 0..d.sealed.len() {
        for w in &ids.witnesses {
            for e in d.witness_monitor(*w, idx).evidence {
                ev.push(("monitoring", e));
            }
        }
    }
    let mut st = AuditState::default();
    for idx in 0..d.sealed.len() {
        let (recs, agg, scp) = &d.sealed[idx];
        match verify_epoch(&mut st, &d.dir, recs, agg.as_ref(), scp, true) {
            Ok(_) => {}
            Err(AuditError::Cosig(_)) => break,
            Err(_) => {
                ev.push(("audit", Evidence::InvalidView { prefix: d.sealed[..=idx].to_vec() }));
                break;
            }
        }
    }
    if let Some((cp, sig)) = shown {
        if let Some((_, _, scp)) = d.sealed.iter().find(|(_, _, s)| s.cp.epoch == cp.epoch) {
            if scp.cp != cp {
                ev.push(("equivocation", Evidence::LogEquivocation { a: (cp, sig), b: (scp.cp.clone(), scp.log_sig.clone()) }));
            }
        }
    }
    if let Some(t) = stalled {
        d.advance_committee();
        let stmts: Vec<_> = (0..d.committee.members.len()).filter_map(|i| d.missed_seal(i, t)).collect();
        let held = ids.witnesses.iter().flat_map(|w| d.evidence.get(w).into_iter().flatten()).map(|e| &e.p_stmt).find(|p| p.epoch == t).cloned();
        if let Some(pr) = held {
            ev.push(("missed seal", Evidence::MissedSeal { promise: pr, stmts }));
        }
    }
    let mut found = vec![];
    let mut false_blame = false;
    for (who, e) in &ev {
        let b = blame(&d.dir, e);
        if kind == "honest" && !b.is_empty() {
            false_blame = true;
        }
        if b.iter().any(|c| *c != Culprit::LogServer) {
            false_blame = true;
        }
        if b == vec![Culprit::LogServer] && !found.contains(who) {
            found.push(*who);
        }
    }
    (found, false_blame, ev.len(), acts)
}
