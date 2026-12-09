//! Log-server throughput: validation of submissions
//! with 1 and 2 threads, verifying signatures individually or in
//! randomized batches across a window of submissions.
//!
//! The order-dependent part of validation (hard checks, findings, state
//! update, Merkle append, aggregation) runs sequentially in arrival order;
//! signature verification and promise signing run in parallel. If a batch
//! check fails, the log server falls back to individual checks and rejects
//! the invalid submissions before promising (never exercised here).
//!
//! usage: throughput <actions> <window>

use blst::min_sig::{AggregateSignature, PublicKey, Signature};
use blst::*;
use rand::RngCore;
use serde_json::json;
use std::collections::HashMap;
use std::time::Instant;
use wdal::audit::{apply_record, check_record_hard, findings, grouped_verify, AuditState, Directory};
use wdal::keys::KeyChain;
use wdal::merkle::Frontier;
use wdal::proto::{scope_from, Promise, Record};
use wdal::sim::Deployment;
use wdal::{aug_msg, tag, DST};

/// One signature of a submission.
struct Part {
    sig: Signature,
    msg: Vec<u8>,
    signer: u32,
}

/// A submission: a record and its signatures (two for a statement: the
/// agent's and the witness's acceptance; one for a receipt).
struct Sub {
    rec: Record,
    parts: Vec<Part>,
}

/// Randomized batch verification of signatures by many signers:
/// e(sum r_i s_i, g2) = prod_j e(sum_{i in j} r_i H(m_i), pk_j).
fn batch_multi(subs: &[&Part], pks: &HashMap<u32, PublicKey>, threads: usize) -> bool {
    let empty: [u8; 0] = [];
    let chunk = subs.len().div_ceil(threads).max(1);
    let parts: Vec<Option<(blst_p1, HashMap<u32, blst_p1>)>> = std::thread::scope(|sc| {
        let hs: Vec<_> = subs
            .chunks(chunk)
            .map(|c| {
                sc.spawn(move || {
                    let mut rng = rand::thread_rng();
                    let mut acc_s = blst_p1::default();
                    let mut first = true;
                    let mut per: HashMap<u32, blst_p1> = HashMap::new();
                    for s in c {
                        let mut sa = blst_p1_affine::default();
                        let b = s.sig.compress();
                        unsafe {
                            if blst_p1_uncompress(&mut sa, b.as_ptr()) != BLST_ERROR::BLST_SUCCESS || !blst_p1_affine_in_g1(&sa) {
                                return None;
                            }
                            let mut sp = blst_p1::default();
                            blst_p1_from_affine(&mut sp, &sa);
                            let mut hp = blst_p1::default();
                            blst_hash_to_g1(&mut hp, s.msg.as_ptr(), s.msg.len(), DST.as_ptr(), DST.len(), empty.as_ptr(), 0);
                            let mut r = [0u8; 32];
                            rng.fill_bytes(&mut r[..16]);
                            r[0] |= 1;
                            let (mut rs, mut rh) = (blst_p1::default(), blst_p1::default());
                            blst_p1_mult(&mut rs, &sp, r.as_ptr(), 128);
                            blst_p1_mult(&mut rh, &hp, r.as_ptr(), 128);
                            if first {
                                acc_s = rs;
                                first = false;
                            } else {
                                let a = acc_s;
                                blst_p1_add_or_double(&mut acc_s, &a, &rs);
                            }
                            match per.get_mut(&s.signer) {
                                None => {
                                    per.insert(s.signer, rh);
                                }
                                Some(x) => {
                                    let a = *x;
                                    blst_p1_add_or_double(x, &a, &rh);
                                }
                            }
                        }
                    }
                    Some((acc_s, per))
                })
            })
            .collect();
        hs.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let mut acc_s: Option<blst_p1> = None;
    let mut per: HashMap<u32, blst_p1> = HashMap::new();
    for p in parts {
        let Some((s, m)) = p else { return false };
        unsafe {
            acc_s = Some(match acc_s {
                None => s,
                Some(a) => {
                    let mut o = blst_p1::default();
                    blst_p1_add_or_double(&mut o, &a, &s);
                    o
                }
            });
            for (k, v) in m {
                match per.get_mut(&k) {
                    None => {
                        per.insert(k, v);
                    }
                    Some(x) => {
                        let a = *x;
                        blst_p1_add_or_double(x, &a, &v);
                    }
                }
            }
        }
    }
    // one Miller loop per distinct signer (in parallel), one final exponentiation
    let items: Vec<(u32, blst_p1)> = per.into_iter().collect();
    let chunk = items.len().div_ceil(threads).max(1);
    let partial: Vec<blst_fp12> = std::thread::scope(|sc| {
        let hs: Vec<_> = items
            .chunks(chunk)
            .map(|c| {
                sc.spawn(move || unsafe {
                    let mut acc = blst_fp12::default();
                    let mut first = true;
                    for (k, hsum) in c {
                        let mut ha = blst_p1_affine::default();
                        blst_p1_to_affine(&mut ha, hsum);
                        let mut pka = blst_p2_affine::default();
                        blst_p2_uncompress(&mut pka, pks[k].compress().as_ptr());
                        let mut ml = blst_fp12::default();
                        blst_miller_loop(&mut ml, &pka, &ha);
                        if first {
                            acc = ml;
                            first = false;
                        } else {
                            let a = acc;
                            blst_fp12_mul(&mut acc, &a, &ml);
                        }
                    }
                    acc
                })
            })
            .collect();
        hs.into_iter().map(|h| h.join().unwrap()).collect()
    });
    unsafe {
        let mut acc = partial[0];
        for p in &partial[1..] {
            let a = acc;
            blst_fp12_mul(&mut acc, &a, p);
        }
        let mut sa = blst_p1_affine::default();
        blst_p1_to_affine(&mut sa, &acc_s.unwrap());
        let mut lhs = blst_fp12::default();
        blst_miller_loop(&mut lhs, blst_p2_affine_generator(), &sa);
        blst_fp12_finalverify(&lhs, &acc)
    }
}

/// Validate and append all submissions; returns wall-clock seconds.
fn run(subs: &[Sub], dir: &Directory, pks: &HashMap<u32, PublicKey>, lkey: &KeyChain, threads: usize, window: usize, batch: bool) -> f64 {
    let mut st = AuditState::default();
    let mut f = Frontier::default();
    let mut agg: Option<AggregateSignature> = None;
    let mut promises: Vec<Promise> = Vec::with_capacity(subs.len());
    let t0 = Instant::now();
    for w in subs.chunks(window) {
        // 1. order-dependent checks and state update, in arrival order
        let mut positions = vec![];
        for s in w {
            check_record_hard(&st, dir, &s.rec, 0).expect("hard check");
            let fd = findings(&st, dir, &s.rec, 0);
            let pos = st.frontier.size;
            apply_record(&mut st, &s.rec, pos, &fd);
            positions.push((pos, s.rec.leaf()));
        }
        // 2. signatures, in parallel (individually or as one batch)
        let refs: Vec<&Part> = w.iter().flat_map(|s| s.parts.iter()).collect();
        let ok = if batch {
            batch_multi(&refs, pks, threads)
        } else {
            let chunk = refs.len().div_ceil(threads).max(1);
            std::thread::scope(|sc| {
                let hs: Vec<_> = refs
                    .chunks(chunk)
                    .map(|c| sc.spawn(move || c.iter().all(|s| s.sig.validate(true).is_ok() && grouped_verify(&[(pks[&s.signer], vec![s.msg.clone()])], &s.sig))))
                    .collect();
                hs.into_iter().all(|h| h.join().unwrap())
            })
        };
        assert!(ok);
        // 3. append and aggregate, then sign the promises in parallel
        for s in w {
            f.push(s.rec.leaf());
            for pt in &s.parts {
                match &mut agg {
                    None => agg = Some(AggregateSignature::from_signature(&pt.sig)),
                    Some(a) => a.add_signature(&pt.sig, false).unwrap(),
                }
            }
        }
        let chunk = positions.len().div_ceil(threads).max(1);
        let signed: Vec<Vec<Promise>> = std::thread::scope(|sc| {
            let hs: Vec<_> = positions
                .chunks(chunk)
                .map(|c| {
                    sc.spawn(move || {
                        c.iter()
                            .map(|(pos, leaf)| Promise { epoch: 0, pos: *pos, leaf: *leaf, sig: lkey.sign(tag::PRM, &Promise::body(0, *pos, leaf)) })
                            .collect::<Vec<_>>()
                    })
                })
                .collect();
            hs.into_iter().map(|h| h.join().unwrap()).collect()
        });
        promises.extend(signed.into_iter().flatten());
    }
    let dt = t0.elapsed().as_secs_f64();
    assert_eq!(promises.len(), subs.len());
    assert_eq!(f.root(), st.frontier.root());
    dt
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let n_actions: usize = a.get(1).map(|x| x.parse().unwrap()).unwrap_or(3000);
    let max_threads = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1);
    // 64 agents and 32 witnesses: a few dozen distinct signers per window,
    // as in the busier epochs of the full-corpus replay
    let (mut d, ids) = Deployment::new(1, 64, 32, 7, 5, 16);
    d.bind_all(0..32);
    let all: Vec<u16> = (0..32).collect();
    for &ag in &ids.agents {
        d.delegate(ids.principals[0], ag, scope_from(&all), 15, [0u8; 32]);
    }
    // Build the submissions (statement, then receipt, per action) without
    // logging them, by running the agent and witness sides only.
    let mut subs = vec![];
    let delegs: Vec<Record> = d.log.records.clone();
    for i in 0..n_actions {
        let ag = ids.agents[i % 64];
        let w = ids.witnesses[(i * 7 + 3) % 32];
        let (stmt, sig) = d.agent_statement(ag, w, (i % 32) as u16, &(i as u64).to_le_bytes(), vec![]);
        let p = &d.dir.parties[&ag];
        let pw = &d.dir.parties[&w];
        let acc = d.witnesses[&w].sign(tag::ACC, &stmt.hash());
        subs.push(Sub {
            parts: vec![
                Part { msg: aug_msg(tag::ACT, &p.rt, 0, &stmt.ser()), signer: ag, sig },
                Part { msg: aug_msg(tag::ACC, &pw.rt, 0, &stmt.hash()), signer: w, sig: acc },
            ],
            rec: Record::Stmt(stmt.clone()),
        });
        let rc = wdal::proto::Rcpt { witness: w, h_stmt: stmt.hash(), h_res: [1u8; 32], epoch: 0 };
        let sw = d.witnesses[&w].sign(tag::RCP, &rc.ser());
        let pw = &d.dir.parties[&w];
        subs.push(Sub { parts: vec![Part { msg: aug_msg(tag::RCP, &pw.rt, 0, &rc.ser()), signer: w, sig: sw }], rec: Record::Rcpt(rc) });
    }
    let pks: HashMap<u32, PublicKey> = d.dir.parties.iter().map(|(k, p)| (*k, p.epks[0])).collect();
    // Delegation records must precede actions: prepend them as submissions.
    let mut all_subs: Vec<Sub> = vec![];
    for r in &delegs {
        let Record::Deleg(dl) = r else { continue };
        let key = &d.principals[&dl.issuer];
        let sig = key.sign(tag::DLG, &dl.ser());
        let p = &d.dir.parties[&dl.issuer];
        all_subs.push(Sub { parts: vec![Part { msg: aug_msg(tag::DLG, &p.rt, 0, &dl.ser()), signer: dl.issuer, sig }], rec: r.clone() });
    }
    let n_pre = all_subs.len();
    all_subs.extend(subs);
    let lkey = wdal::keys::register(9999, 16, b"tp").0;
    let mut rows = vec![];
    for &batch in &[false, true] {
        // 1, 2, 4, ... up to the cores available (2 on the evaluation VM;
        // scripts/run_scaling.sh runs this on a larger machine)
        let sweep: Vec<usize> = [1usize, 2, 4, 8, 16, 32, 64].into_iter().filter(|t| *t <= max_threads).collect();
        for &threads in &sweep {
            for &window in &[16usize, 64] {
                if !batch && window != 16 {
                    continue;
                }
                let mut xs = vec![];
                for _ in 0..3 {
                    xs.push(run(&all_subs, &d.dir, &pks, &lkey, threads, window, batch));
                }
                xs.sort_by(|a, b| a.partial_cmp(b).unwrap());
                let secs = xs[1];
                let actions_per_s = n_actions as f64 / secs;
                eprintln!("batch {batch} threads {threads} window {window}: {:.0} actions/s", actions_per_s);
                rows.push(json!({"batch": batch, "threads": threads, "window": window,
                    "seconds": secs, "actions": n_actions, "records": all_subs.len() - n_pre,
                    "actions_per_s": actions_per_s}));
            }
        }
    }
    let s = serde_json::to_string_pretty(&json!({"rows": rows, "cores": max_threads, "signers": 96})).unwrap();
    std::fs::create_dir_all("results").unwrap();
    std::fs::write("results/throughput.json", &s).unwrap();
    println!("{s}");
}
