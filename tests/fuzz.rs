//! Randomized adversarial tests of Audit and Blame, beyond the scripted
//! attack scenarios. Three properties, each over many random deployments:
//!
//! 1. Honest executions: random agents, tools, parent sets, parallel calls
//!    and epoch boundaries always give an accepted view without findings,
//!    and no executor's evidence blames anyone.
//! 2. Tampering by a third party: random deletions, duplications, swaps,
//!    truncations and byte-level corruptions of a sealed view are rejected by
//!    Audit, and Blame never convicts the honest log server on the tampered
//!    view (non-frameability).
//! 3. A randomly misbehaving log server (replace or drop a promised record at
//!    a random position before sealing) is convicted by the evidence of the
//!    executor whose promise it broke, and nobody else is.
//!
//! The number of iterations is set by WDAL_FUZZ_ITERS (default 60).

use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use wdal::audit::{verify_epoch, AuditState};
use wdal::blame::{blame, Culprit, Evidence};
use wdal::merkle::inclusion_proof;
use wdal::proto::{scope_from, Record, Stmt};
use wdal::sim::Deployment;
use wdal::{h, H32};

const T: u32 = 32;

fn iters() -> u64 {
    std::env::var("WDAL_FUZZ_ITERS").ok().and_then(|s| s.parse().ok()).unwrap_or(60)
}

fn setup() -> (Deployment, wdal::sim::Ids) {
    let (mut d, ids) = Deployment::new(1, 3, 3, 4, 3, T);
    d.bind_all(0..8);
    let p = ids.principals[0];
    let root = d.delegate(p, ids.agents[0], scope_from(&[0, 1, 2, 3, 4, 5]), T - 1, [0u8; 32]);
    d.delegate(ids.agents[0], ids.agents[1], scope_from(&[1, 2, 3]), T - 1, root);
    d.delegate(p, ids.agents[2], scope_from(&[4, 5, 6, 7]), T - 1, [0u8; 32]);
    (d, ids)
}

fn scope_of(i: usize) -> &'static [u16] {
    match i {
        0 => &[0, 1, 2, 3, 4, 5],
        1 => &[1, 2, 3],
        _ => &[4, 5, 6, 7],
    }
}

/// A random honest run: returns the statement hashes in order.
fn random_run(d: &mut Deployment, ids: &wdal::sim::Ids, rng: &mut StdRng) -> Vec<H32> {
    let mut done: Vec<H32> = vec![];
    let n = rng.gen_range(4..20);
    for _ in 0..n {
        let ai = rng.gen_range(0..ids.agents.len());
        let a = ids.agents[ai];
        let sc = scope_of(ai);
        let tool = sc[rng.gen_range(0..sc.len())];
        let w = ids.witnesses[rng.gen_range(0..ids.witnesses.len())];
        // cite a random subset of results the agent may have consumed
        let mut parents = vec![];
        for x in done.iter().rev().take(3) {
            if rng.gen_bool(0.4) {
                parents.push(*x);
            }
        }
        let req = format!("req-{}", rng.r#gen::<u32>());
        let res = format!("res-{}", rng.r#gen::<u32>());
        if let Some((hs, _)) = d.act(a, w, tool, req.as_bytes(), res.as_bytes(), parents) {
            done.push(hs);
        }
        if rng.gen_bool(0.2) {
            d.seal();
        }
    }
    d.seal();
    done
}

fn audit(d: &Deployment, view: &[(Vec<Record>, Option<blst::min_sig::Signature>, wdal::proto::SignedCheckpoint)]) -> Result<usize, ()> {
    let mut st = AuditState::default();
    let mut f = 0;
    for (recs, agg, scp) in view {
        f += verify_epoch(&mut st, &d.dir, recs, agg.as_ref(), scp, true).map_err(|_| ())?.findings.len();
    }
    Ok(f)
}

/// Omission evidence for a promise against the sealed view.
fn omission_ev(d: &Deployment, p: &wdal::proto::Promise) -> Option<Evidence> {
    let (_, _, scp) = d.sealed.iter().find(|(_, _, s)| s.cp.epoch == p.epoch)?;
    let n = scp.cp.size as usize;
    let pos = p.pos as usize;
    let leaf_at_pos = (pos < n).then(|| (d.log.leaves[pos], inclusion_proof(pos, &d.log.leaves[..n])));
    Some(Evidence::Omission { promise: p.clone(), scp: scp.clone(), leaf_at_pos })
}

#[test]
fn fuzz_honest_runs_accept_without_findings_or_blame() {
    let (mut actions, mut checked) = (0usize, 0usize);
    for seed in 0..iters() {
        let mut rng = StdRng::seed_from_u64(seed);
        let (mut d, ids) = setup();
        actions += random_run(&mut d, &ids, &mut rng).len();
        assert_eq!(audit(&d, &d.sealed), Ok(0), "seed {seed}");
        for evs in d.evidence.values() {
            for ev in evs {
                for p in std::iter::once(&ev.p_stmt).chain(ev.p_rcpt.iter()) {
                    if let Some(e) = omission_ev(&d, p) {
                        assert!(blame(&d.dir, &e).is_empty(), "seed {seed}: honest log server blamed");
                        checked += 1;
                    }
                }
            }
        }
    }
    eprintln!("FUZZ honest deployments={} actions={} promises_checked={}", iters(), actions, checked);
}

#[test]
fn fuzz_third_party_tampering_is_rejected_and_frames_nobody() {
    let mut rejected = 0u64;
    for seed in 0..iters() {
        let mut rng = StdRng::seed_from_u64(1_000 + seed);
        let (mut d, ids) = setup();
        random_run(&mut d, &ids, &mut rng);
        for _ in 0..8 {
            let mut view = d.sealed.clone();
            let e = rng.gen_range(0..view.len());
            let recs = &mut view[e].0;
            if recs.is_empty() {
                continue;
            }
            let i = rng.gen_range(0..recs.len());
            match rng.gen_range(0..5) {
                0 => {
                    recs.remove(i);
                }
                1 => {
                    let r = recs[i].clone();
                    recs.insert(i, r);
                }
                2 => {
                    let j = rng.gen_range(0..recs.len());
                    if recs[i] == recs[j] {
                        continue;
                    }
                    recs.swap(i, j);
                }
                3 => recs.truncate(i),
                _ => {
                    let mut b = recs[i].ser();
                    let k = rng.gen_range(0..b.len());
                    b[k] ^= 1 << rng.gen_range(0..8);
                    match Record::de(&b) {
                        Some(r) if r != recs[i] => recs[i] = r,
                        _ => continue,
                    }
                }
            }
            if view.len() == d.sealed.len() && view.iter().zip(&d.sealed).all(|(x, y)| x.0 == y.0) {
                continue;
            }
            assert!(audit(&d, &view).is_err(), "seed {seed}: tampered view accepted");
            rejected += 1;
            let ev = Evidence::InvalidView { prefix: view.clone() };
            assert!(blame(&d.dir, &ev).is_empty(), "seed {seed}: honest log server framed by tampering");
        }
    }
    eprintln!("FUZZ tampered_views_rejected={rejected}");
    assert!(rejected > iters() * 4);
}

#[test]
fn fuzz_misbehaving_log_server_is_convicted_by_the_executor() {
    let mut convicted = 0u64;
    for seed in 0..iters() {
        let mut rng = StdRng::seed_from_u64(2_000 + seed);
        let (mut d, ids) = setup();
        random_run(&mut d, &ids, &mut rng);
        // a few more actions in the open epoch, then misbehave before the seal
        let a = ids.agents[0];
        let mut last = None;
        for k in 0..rng.gen_range(2..6) {
            let w = ids.witnesses[rng.gen_range(0..ids.witnesses.len())];
            last = d.act(a, w, 0, format!("q{k}").as_bytes(), b"r", vec![]).map(|x| (w, x));
        }
        let (w, _) = last.unwrap();
        let open_epoch = d.epoch();
        let evs: Vec<_> = d.evidence[&w].iter().filter(|e| e.p_stmt.epoch == open_epoch).cloned().collect();
        let victim = evs[rng.gen_range(0..evs.len())].clone();
        if rng.gen_bool(0.5) {
            let fake = Record::Stmt(Stmt { h_req: h(&[b"REQ", b"other"]), ..victim.stmt.clone() });
            d.log.malicious_replace(victim.p_stmt.pos as usize, fake);
        } else {
            d.log.malicious_drop_last();
        }
        d.seal();
        // every executor checks its promises of the epoch (monitoring)
        let mut blamed = vec![];
        for evs in d.evidence.values() {
            for ev in evs {
                for p in std::iter::once(&ev.p_stmt).chain(ev.p_rcpt.iter()) {
                    if p.epoch == open_epoch {
                        if let Some(e) = omission_ev(&d, p) {
                            blamed.extend(blame(&d.dir, &e));
                        }
                    }
                }
            }
        }
        assert!(!blamed.is_empty(), "seed {seed}: misbehaviour not convicted");
        assert!(blamed.iter().all(|c| *c == Culprit::LogServer), "seed {seed}: someone else blamed");
        convicted += 1;
    }
    eprintln!("FUZZ misbehaving_log_convicted={convicted} of {}", iters());
    assert_eq!(convicted, iters());
}
