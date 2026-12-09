//! Fault injection and refusal flooding.
//!
//! Part 1, crashes. Over many random actions, a witness crashes after it has
//! executed and stored its receipt but before it answered (it then runs
//! `witness_finish` again on restart), or the agent crashes after the witness
//! answered but before it recorded completion (it then completes again).
//! Assumption (viii) says neither may execute twice, sign two receipts or
//! raise a finding. We count executions, receipts, findings and blame.
//!
//! Part 2, refusal flooding. A key-compromised agent submits only requests
//! outside its scope, so every one becomes a signed refusal in the log. We
//! measure the log server's cost per refusal record and the bytes per
//! refusal, and the share of a single core that a given refusal rate takes;
//! a per-delegation rate limit at the witness bounds that rate.
//!
//! usage: faults <out.json> [actions] [seed]
use rand::{Rng, SeedableRng};
use rand::rngs::StdRng;
use serde_json::json;
use std::time::Instant;
use wdal::audit::{verify_epoch, AuditState};
use wdal::blame::blame;
use wdal::proto::Record;
use wdal::proto::scope_from;
use wdal::sim::Deployment;

const T: u32 = 64;

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let out = a.get(1).expect("usage: faults <out.json> [actions] [seed]");
    let n_actions: usize = a.get(2).and_then(|x| x.parse().ok()).unwrap_or(2000);
    let seed: u64 = a.get(3).and_then(|x| x.parse().ok()).unwrap_or(7);
    let mut rng = StdRng::seed_from_u64(seed);

    // ---- part 1: crashes and restarts ----
    let (mut d, ids) = Deployment::new(1, 4, 4, 7, 5, T);
    d.bind_all(0..16);
    let p = ids.principals[0];
    for &ag in &ids.agents {
        d.delegate(p, ag, scope_from(&(0..16).collect::<Vec<_>>()), T - 1, [0u8; 32]);
    }
    let (mut witness_crashes, mut agent_crashes, mut executions, mut second_receipts) = (0u64, 0u64, 0u64, 0u64);
    for i in 0..n_actions {
        let ag = ids.agents[rng.gen_range(0..ids.agents.len())];
        let w = ids.witnesses[rng.gen_range(0..ids.witnesses.len())];
        let req = format!("req {i}");
        let (stmt, sig) = d.agent_statement(ag, w, rng.gen_range(0..16), req.as_bytes(), vec![]);
        let Some((hs, _)) = d.witness_begin(stmt, sig, req.as_bytes()) else { continue };
        let r1 = d.witness_finish(hs, b"ok").expect("first finish");
        executions += 1;
        if rng.gen_bool(0.2) {
            // witness crashed after storing its receipt: on restart it must
            // return the stored receipt, not execute or sign again
            witness_crashes += 1;
            let records_before = d.log.records.len();
            let r2 = d.witness_finish(hs, b"ok").expect("restart finish");
            if r2.pos != r1.pos || d.log.records.len() != records_before {
                second_receipts += 1;
            }
        }
        d.complete(ag, hs);
        if rng.gen_bool(0.2) {
            // agent crashed before persisting completion: completing again is
            // idempotent
            agent_crashes += 1;
            d.complete(ag, hs);
        }
        if i % 200 == 199 {
            d.seal();
        }
    }
    d.seal();
    let mut st = AuditState::default();
    let mut findings = 0usize;
    for (recs, agg, scp) in &d.sealed {
        findings += verify_epoch(&mut st, &d.dir, recs, agg.as_ref(), scp, true).expect("audit").findings.len();
    }
    let mut blamed = 0usize;
    for (wi, w) in ids.witnesses.iter().enumerate() {
        let _ = wi;
        for idx in 0..d.sealed.len() {
            for e in d.witness_monitor(*w, idx).evidence {
                blamed += blame(&d.dir, &e).len();
            }
        }
    }
    let receipts = d.log.records.iter().filter(|r| matches!(r, Record::Rcpt(_))).count();

    // ---- part 2: refusal flooding ----
    let (mut f, fids) = Deployment::new(1, 1, 1, 7, 5, T);
    f.bind_all(0..16);
    f.delegate(fids.principals[0], fids.agents[0], scope_from(&[0]), T - 1, [0u8; 32]);
    let (ag, w) = (fids.agents[0], fids.witnesses[0]);
    let n_ref = 2000usize;
    let bytes0: usize = f.log.records.iter().map(|r| r.ser().len()).sum();
    let t0 = Instant::now();
    let mut refused = 0usize;
    for i in 0..n_ref {
        let req = format!("out of scope {i}");
        let (stmt, sig) = f.agent_statement(ag, w, 9, req.as_bytes(), vec![]);
        if f.witness_begin(stmt, sig, req.as_bytes()).is_none() {
            refused += 1;
        }
    }
    let us_per_refusal = t0.elapsed().as_secs_f64() * 1e6 / n_ref as f64;
    let bytes1: usize = f.log.records.iter().map(|r| r.ser().len()).sum();
    let bytes_per_refusal = (bytes1 - bytes0) as f64 / n_ref as f64;
    let t1 = Instant::now();
    f.seal();
    let seal_ms = t1.elapsed().as_secs_f64() * 1e3;

    let res = json!({
        "crash": {"actions": n_actions, "executions": executions, "witness_crashes": witness_crashes,
                  "agent_crashes": agent_crashes, "receipts": receipts, "second_receipts": second_receipts,
                  "findings": findings, "blamed": blamed, "epochs": d.sealed.len()},
        "flood": {"refusals": n_ref, "refused": refused, "us_per_refusal_all_roles": us_per_refusal,
                  "bytes_per_refusal": bytes_per_refusal, "seal_ms_after_flood": seal_ms,
                  "refusals_per_core_second": 1e6 / us_per_refusal},
    });
    std::fs::write(out, serde_json::to_string_pretty(&res).unwrap()).unwrap();
    println!("{}", serde_json::to_string_pretty(&res).unwrap());
}
