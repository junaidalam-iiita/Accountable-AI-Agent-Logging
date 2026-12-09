//! RQ1 and part of RQ4: microbenchmarks per operation and per role,
//! registration cost against T, committee cosigning against N.

use blst::min_sig::AggregateSignature;
use ed25519_dalek::{Signer, SigningKey, Verifier};
use serde_json::json;
use std::time::Instant;
use wdal::audit::{grouped_verify, verify_one};
use wdal::keys::{evolve, register};
use wdal::merkle::{leaf_hash, Frontier};
use wdal::proto::{Rcpt, Stmt};
use wdal::stats::{bench, summarize};
use wdal::{aug_msg, tag, DST};

/// The parent agent's signature on a KEY record (part of the spawn cost).
fn kc_parent_sign(k: &wdal::proto::KeyRec) -> blst::min_sig::Signature {
    thread_local! {
        static PARENT: wdal::keys::KeyChain = register(1, 16, b"parent").0;
    }
    PARENT.with(|p| p.sign(tag::KEY, &k.ser()))
}

fn main() {
    let runs = 1000;
    let warm = 50;
    let mut out = serde_json::Map::new();

    let (kc, pubrec) = register(1, 16, b"micro");
    let stmt = Stmt {
        agent: 1, witness: 2, epoch: 0, ctr: 41, prev: [1; 32], parents: vec![wdal::proto::Parent { stmt: [2; 32], rcpt: [5; 32] }],
        h_req: [3; 32], h_dlg: [4; 32], tool: 7, h_desc: [6; 32], ..Default::default()
    };
    let body = stmt.ser();
    let m = aug_msg(tag::ACT, &pubrec.rt, 0, &body);
    let sig = kc.sign(tag::ACT, &body);
    let (epk, path) = pubrec.epk_with_path(0);

    out.insert("stmt_bytes".into(), json!(body.len()));
    // a refusal record carries the statement, the reason and two signatures
    let rej = wdal::proto::Record::Rej(wdal::proto::Rej { stmt: stmt.clone(), reason: 1 });
    out.insert("rej_record_bytes".into(), json!(rej.ser().len() + 2 * 48));
    out.insert("bls_sign".into(), json!(bench(warm, runs, || { std::hint::black_box(kc.sign(tag::ACT, &body)); })));
    out.insert("bls_verify".into(), json!(bench(warm, runs, || { assert!(verify_one(&epk, &m, &sig)); })));
    out.insert("hash_to_g1".into(), json!(bench(warm, runs, || {
        let mut p = blst::blst_p1::default();
        unsafe { blst::blst_hash_to_g1(&mut p, m.as_ptr(), m.len(), DST.as_ptr(), DST.len(), [].as_ptr(), 0); }
        std::hint::black_box(p);
    })));
    let mut agg = AggregateSignature::from_signature(&sig);
    out.insert("aggregate_add".into(), json!(bench(warm, runs, || { agg.add_signature(&sig, false).unwrap(); })));
    let sk = kc.leak();
    out.insert("key_evolve".into(), json!(bench(warm, runs, || { std::hint::black_box(evolve(&sk)); })));
    out.insert("epk_path_check".into(), json!(bench(warm, runs, || {
        assert!(wdal::keys::check_epk(&pubrec.rt, 16, 0, &epk, &path));
    })));
    let mut f = Frontier::default();
    let leaf = leaf_hash(&body);
    out.insert("merkle_append".into(), json!(bench(warm, runs, || f.push(leaf))));

    // Per-role cost of one action under the two-phase protocol, measured
    // on a deployment so that every check is included (one-shot timings
    // over fresh actions). The log server validates and promises two
    // records per action: the statement before execution and the receipt.
    {
        let (mut d, ids) = wdal::sim::Deployment::new(1, 1, 1, 7, 5, 16);
        d.bind_all(0..64);
        let all: Vec<u16> = (0..64).collect();
        d.delegate(ids.principals[0], ids.agents[0], wdal::proto::scope_from(&all), 15, [0u8; 32]);
        let (a, w) = (ids.agents[0], ids.witnesses[0]);
        let n = warm + runs;
        let (mut ta, mut tw, mut tl, mut tp) = (vec![], vec![], vec![], vec![]);
        let mut proms = vec![];
        for i in 0..n {
            let req = (i as u64).to_le_bytes();
            let res = [7u8; 197];
            // agent: commitment to the request and signature
            let t0 = Instant::now();
            let (stmt, sig) = d.agent_statement(a, w, (i % 64) as u16, &req, vec![]);
            let x0 = t0.elapsed().as_secs_f64() * 1e6;
            let rho = d.openings[&stmt.hash()];
            // witness, phase 1: verify the statement, the opening and the
            // delegation chain, and sign its acceptance of H(m)
            let t1 = Instant::now();
            let p = &d.dir.parties[&a];
            assert!(verify_one(&p.epks[0], &aug_msg(tag::ACT, &p.rt, 0, &stmt.ser()), &sig));
            assert_eq!(stmt.h_req, wdal::sim::commit(b"REQ", &req, &rho));
            assert!(wdal::audit::witness_chain_ok(&d.delegs, &d.dir.principals, &stmt.h_dlg, a, stmt.tool, 0).is_some());
            let hs = stmt.hash();
            let acc = d.witnesses[&w].sign(tag::ACC, &hs);
            let mut x1 = t1.elapsed().as_secs_f64() * 1e6;
            // log server: validate the statement (two signatures), append,
            // aggregate and promise
            let t2 = Instant::now();
            let p1 = d.log.append(wdal::proto::Record::Stmt(stmt), &[sig, acc], &d.dir).unwrap();
            let mut x2 = t2.elapsed().as_secs_f64() * 1e6;
            // witness: verify the statement's promise individually before
            // executing, then commit to the result and sign the receipt
            let t3 = Instant::now();
            let lp = &d.dir.parties[&d.dir.log_server];
            assert!(wdal::sim::promise_ok(&lp.epks[0], &lp.rt, &p1));
            let rho_res = wdal::sim::fresh_rho();
            let rcpt = Rcpt { witness: w, h_stmt: hs, h_res: wdal::sim::commit(b"RES", &res, &rho_res), epoch: 0 };
            let sw = d.witnesses[&w].sign(tag::RCP, &rcpt.ser());
            x1 += t3.elapsed().as_secs_f64() * 1e6;
            // log server: validate, append, aggregate and promise the receipt
            let t4 = Instant::now();
            let p2 = d.log.append(wdal::proto::Record::Rcpt(rcpt), &[sw], &d.dir).unwrap();
            x2 += t4.elapsed().as_secs_f64() * 1e6;
            proms.push(p2);
            if i >= warm {
                ta.push(x0);
                tw.push(x1);
                tl.push(x2);
            }
        }
        // witness: batched check of the receipts' promises at the end of
        // the epoch, per action (one promise)
        let lp = &d.dir.parties[&d.dir.log_server];
        let refs: Vec<&wdal::proto::Promise> = proms.iter().collect();
        for _ in 0..10 {
            let t3 = Instant::now();
            assert!(wdal::sim::promises_ok(&lp.epks[0], &lp.rt, 0, &refs));
            tp.push(t3.elapsed().as_secs_f64() * 1e6 / refs.len() as f64);
        }
        out.insert("role_agent".into(), json!(summarize(ta)));
        out.insert("role_witness".into(), json!(summarize(tw)));
        out.insert("role_log".into(), json!(summarize(tl)));
        out.insert("role_witness_promise_batched".into(), json!(summarize(tp)));
        out.insert("promise_batch_size".into(), json!(refs.len()));
    }

    // Threshold witnessing (k of n): end-to-end phase 1 and phase 2 of one
    // action in process (witnesses and log server), with k - 1 co-witnesses,
    // and the statement record's size.
    {
        let mut kofn = serde_json::Map::new();
        for k in 1..=3usize {
            let (mut d, ids) = wdal::sim::Deployment::new(1, 1, 3, 7, 5, 16);
            d.bind_all(0..64);
            let all: Vec<u16> = (0..64).collect();
            d.delegate(ids.principals[0], ids.agents[0], wdal::proto::scope_from(&all), 15, [0u8; 32]);
            let a = ids.agents[0];
            let co: Vec<u32> = ids.witnesses[1..k].to_vec();
            let mut ts = vec![];
            let mut bytes = 0;
            for i in 0..(warm + runs / 2) {
                let req = (i as u64).to_le_bytes();
                let (stmt, sig) = d.agent_statement(a, ids.witnesses[0], (i % 64) as u16, &req, vec![]);
                let t0 = Instant::now();
                let (hs, p) = d.witness_begin_ext(stmt, sig, &req, vec![], co.clone()).unwrap();
                d.witness_finish(hs, &[7u8; 197]).unwrap();
                ts.push(t0.elapsed().as_secs_f64() * 1e6);
                d.complete(a, hs);
                if i == 0 {
                    bytes = d.log.records[p.pos as usize].ser().len();
                }
                if d.log.records.len() > 4000 {
                    d.seal();
                }
            }
            let ts = ts[warm..].to_vec();
            kofn.insert(format!("k{k}"), json!({"action_us": summarize(ts), "stmt_record_bytes": bytes}));
        }
        out.insert("kofn".into(), serde_json::Value::Object(kofn));
    }

    // Witness-side inclusion monitoring: after a seal, one witness checks
    // the cosignature once and one inclusion proof per promise it holds.
    {
        let mut mon = serde_json::Map::new();
        for &n in &[100usize, 1000, 5000] {
            let (mut d, ids) = wdal::sim::Deployment::new(1, 1, 1, 7, 5, 16);
            d.bind_all(0..64);
            let all: Vec<u16> = (0..64).collect();
            d.delegate(ids.principals[0], ids.agents[0], wdal::proto::scope_from(&all), 15, [0u8; 32]);
            for i in 0..n {
                d.act(ids.agents[0], ids.witnesses[0], (i % 64) as u16, &(i as u64).to_le_bytes(), b"r", vec![]).unwrap();
            }
            d.seal();
            let idx = d.sealed.len() - 1;
            let mut ts = vec![];
            let mut checked = 0;
            for _ in 0..11 {
                let t0 = Instant::now();
                let r = d.witness_monitor(ids.witnesses[0], idx);
                ts.push(t0.elapsed().as_secs_f64() * 1e6);
                checked = r.checked;
                assert!(r.evidence.is_empty());
            }
            // Split the cost: the log server's proofs (computed here from the
            // leaf list, as our log server does) and the witness's own work,
            // one cosignature check and one proof verification per promise.
            let (_, _, scp) = &d.sealed[idx];
            let size = scp.cp.size as usize;
            let leaves = &d.log.leaves[..size];
            let proms: Vec<_> = d.evidence[&ids.witnesses[0]].iter()
                .flat_map(|ev| std::iter::once(ev.p_stmt.clone()).chain(ev.p_rcpt.iter().cloned()))
                .filter(|p| p.epoch == scp.cp.epoch).collect();
            let t0 = Instant::now();
            let proofs: Vec<Vec<[u8; 32]>> = proms.iter().map(|p| wdal::merkle::inclusion_proof(p.pos as usize, leaves)).collect();
            let server_us = t0.elapsed().as_secs_f64() * 1e6;
            let mut vts = vec![];
            for _ in 0..11 {
                let t0 = Instant::now();
                wdal::audit::verify_cosig(&d.dir, scp).unwrap();
                for (p, path) in proms.iter().zip(&proofs) {
                    assert!(wdal::merkle::verify_inclusion(p.pos, scp.cp.size, &p.leaf, path, &scp.cp.root));
                }
                vts.push(t0.elapsed().as_secs_f64() * 1e6);
            }
            mon.insert(format!("n{n}"), json!({"promises": checked, "epoch_us": summarize(ts),
                "server_proofs_us": server_us, "witness_verify_us": summarize(vts)}));
        }
        out.insert("monitor".into(), serde_json::Value::Object(mon));
    }

    // The same roles in B4 (forward-secure Ed25519 epoch keys, no
    // aggregation). The log server runs the same hard and soft checks.
    {
        use wdal::baselines::hced_register;
        let (mut d, ids) = wdal::sim::Deployment::new(1, 1, 1, 7, 5, 16);
        d.bind_all(0..64);
        let all: Vec<u16> = (0..64).collect();
        d.delegate(ids.principals[0], ids.agents[0], wdal::proto::scope_from(&all), 15, [0u8; 32]);
        let (a, w) = (ids.agents[0], ids.witnesses[0]);
        let (ea, eap) = hced_register(a, 16);
        let (ew, ewp) = hced_register(w, 16);
        let (el, elp) = hced_register(999, 16);
        let mut st = wdal::audit::AuditState::default();
        let mut f = Frontier::default();
        let n = warm + runs;
        let (mut ta, mut tw, mut tl, mut tp) = (vec![], vec![], vec![], vec![]);
        let mut proms = vec![];
        for i in 0..n {
            let req = (i as u64).to_le_bytes();
            let res = [7u8; 197];
            let t0 = Instant::now();
            let stmt = d.agent_statement_body(a, w, (i % 64) as u16, &req, vec![]);
            let sig = ea.sign(tag::ACT, &stmt.ser());
            let x0 = t0.elapsed().as_secs_f64() * 1e6;
            let rho = d.openings[&stmt.hash()];
            let t1 = Instant::now();
            assert!(eap.epks[0].verify(&aug_msg(tag::ACT, &eap.rt, 0, &stmt.ser()), &sig).is_ok());
            assert_eq!(stmt.h_req, wdal::sim::commit(b"REQ", &req, &rho));
            assert!(wdal::audit::witness_chain_ok(&d.delegs, &d.dir.principals, &stmt.h_dlg, a, stmt.tool, 0).is_some());
            let hs = stmt.hash();
            let acc = ew.sign(tag::ACC, &hs);
            let mut x1 = t1.elapsed().as_secs_f64() * 1e6;
            // the log server validates a record: hard checks, every signed
            // part, findings, append, promise
            let mut log_step = |rec: wdal::proto::Record, sigs: Vec<ed25519_dalek::Signature>| {
                wdal::audit::check_record_hard(&st, &d.dir, &rec, 0).unwrap();
                for ((signer, tg, body), s) in rec.signed_parts().into_iter().zip(&sigs) {
                    let (key, rt) = if signer == a { (&eap.epks[0], &eap.rt) } else { (&ewp.epks[0], &ewp.rt) };
                    assert!(key.verify(&aug_msg(tg, rt, 0, &body), s).is_ok());
                }
                let fd = wdal::audit::findings(&st, &d.dir, &rec, 0);
                let pos = st.frontier.size;
                wdal::audit::apply_record(&mut st, &rec, pos, &fd);
                f.push(rec.leaf());
                (pos, rec.leaf(), el.sign(tag::PRM, &wdal::proto::Promise::body(0, pos, &rec.leaf())))
            };
            let t2 = Instant::now();
            let p1 = log_step(wdal::proto::Record::Stmt(stmt), vec![sig, acc]);
            let mut x2 = t2.elapsed().as_secs_f64() * 1e6;
            let t3 = Instant::now();
            assert!(elp.epks[0].verify(&aug_msg(tag::PRM, &elp.rt, 0, &wdal::proto::Promise::body(0, p1.0, &p1.1)), &p1.2).is_ok());
            let rho_res = wdal::sim::fresh_rho();
            let rcpt = Rcpt { witness: w, h_stmt: hs, h_res: wdal::sim::commit(b"RES", &res, &rho_res), epoch: 0 };
            let sw = ew.sign(tag::RCP, &rcpt.ser());
            x1 += t3.elapsed().as_secs_f64() * 1e6;
            let t4 = Instant::now();
            let p2 = log_step(wdal::proto::Record::Rcpt(rcpt), vec![sw]);
            x2 += t4.elapsed().as_secs_f64() * 1e6;
            proms.push(p2);
            if i >= warm {
                ta.push(x0);
                tw.push(x1);
                tl.push(x2);
            }
        }
        let msgs: Vec<Vec<u8>> = proms.iter().map(|(p, l, _)| aug_msg(tag::PRM, &elp.rt, 0, &wdal::proto::Promise::body(0, *p, l))).collect();
        let refs: Vec<&[u8]> = msgs.iter().map(|m| m.as_slice()).collect();
        let sigs: Vec<_> = proms.iter().map(|x| x.2).collect();
        let vks = vec![elp.epks[0]; sigs.len()];
        for _ in 0..10 {
            let t3 = Instant::now();
            assert!(ed25519_dalek::verify_batch(&refs, &sigs, &vks).is_ok());
            tp.push(t3.elapsed().as_secs_f64() * 1e6 / sigs.len() as f64);
        }
        out.insert("b4_role_agent".into(), json!(summarize(ta)));
        out.insert("b4_role_witness".into(), json!(summarize(tw)));
        out.insert("b4_role_log".into(), json!(summarize(tl)));
        out.insert("b4_role_witness_promise_batched".into(), json!(summarize(tp)));
        let mut regs = vec![];
        for r in 0..3 {
            let s = Instant::now();
            std::hint::black_box(hced_register(500 + r, 1 << 16).0.rt);
            regs.push(s.elapsed().as_secs_f64() * 1e6);
        }
        out.insert("b4_registration_2_16".into(), json!(summarize(regs)));
    }

    // The same roles in B5 (forward-secure ML-DSA-44 epoch keys, no
    // aggregation or batching): every signature, including the promises,
    // is ML-DSA, and each is verified individually.
    {
        use wdal::baselines::mldsa;
        let (mut d, ids) = wdal::sim::Deployment::new(1, 1, 1, 7, 5, 16);
        d.bind_all(0..64);
        let all: Vec<u16> = (0..64).collect();
        d.delegate(ids.principals[0], ids.agents[0], wdal::proto::scope_from(&all), 15, [0u8; 32]);
        let (a, w) = (ids.agents[0], ids.witnesses[0]);
        let (ma, map) = mldsa::register(a, 16);
        let (mw, mwp) = mldsa::register(w, 16);
        let (ml, mlp) = mldsa::register(999, 16);
        let mut st = wdal::audit::AuditState::default();
        let mut f = Frontier::default();
        let n = warm + runs;
        let (mut ta, mut tw, mut tl, mut tp) = (vec![], vec![], vec![], vec![]);
        for i in 0..n {
            let req = (i as u64).to_le_bytes();
            let res = [7u8; 197];
            let t0 = Instant::now();
            let stmt = d.agent_statement_body(a, w, (i % 64) as u16, &req, vec![]);
            let sig = ma.sign(tag::ACT, &stmt.ser());
            let x0 = t0.elapsed().as_secs_f64() * 1e6;
            let rho = d.openings[&stmt.hash()];
            let t1 = Instant::now();
            assert!(mldsa::verify(&map.epks[0], &aug_msg(tag::ACT, &map.rt, 0, &stmt.ser()), &sig));
            assert_eq!(stmt.h_req, wdal::sim::commit(b"REQ", &req, &rho));
            assert!(wdal::audit::witness_chain_ok(&d.delegs, &d.dir.principals, &stmt.h_dlg, a, stmt.tool, 0).is_some());
            let hs = stmt.hash();
            let acc = mw.sign(tag::ACC, &hs);
            let mut x1 = t1.elapsed().as_secs_f64() * 1e6;
            let mut log_step = |rec: wdal::proto::Record, sigs: Vec<mldsa::Sig>| {
                wdal::audit::check_record_hard(&st, &d.dir, &rec, 0).unwrap();
                for ((signer, tg, body), s) in rec.signed_parts().into_iter().zip(&sigs) {
                    let (key, rt) = if signer == a { (&map.epks[0], &map.rt) } else { (&mwp.epks[0], &mwp.rt) };
                    assert!(mldsa::verify(key, &aug_msg(tg, rt, 0, &body), s));
                }
                let fd = wdal::audit::findings(&st, &d.dir, &rec, 0);
                let pos = st.frontier.size;
                wdal::audit::apply_record(&mut st, &rec, pos, &fd);
                f.push(rec.leaf());
                (pos, rec.leaf(), ml.sign(tag::PRM, &wdal::proto::Promise::body(0, pos, &rec.leaf())))
            };
            let t2 = Instant::now();
            let p1 = log_step(wdal::proto::Record::Stmt(stmt), vec![sig, acc]);
            let mut x2 = t2.elapsed().as_secs_f64() * 1e6;
            let t3 = Instant::now();
            assert!(mldsa::verify(&mlp.epks[0], &aug_msg(tag::PRM, &mlp.rt, 0, &wdal::proto::Promise::body(0, p1.0, &p1.1)), &p1.2));
            let rho_res = wdal::sim::fresh_rho();
            let rcpt = Rcpt { witness: w, h_stmt: hs, h_res: wdal::sim::commit(b"RES", &res, &rho_res), epoch: 0 };
            let sw = mw.sign(tag::RCP, &rcpt.ser());
            x1 += t3.elapsed().as_secs_f64() * 1e6;
            let t4 = Instant::now();
            let p2 = log_step(wdal::proto::Record::Rcpt(rcpt), vec![sw]);
            x2 += t4.elapsed().as_secs_f64() * 1e6;
            // end of epoch: the witness checks pi_2 (no batching available)
            let t5 = Instant::now();
            assert!(mldsa::verify(&mlp.epks[0], &aug_msg(tag::PRM, &mlp.rt, 0, &wdal::proto::Promise::body(0, p2.0, &p2.1)), &p2.2));
            let x3 = t5.elapsed().as_secs_f64() * 1e6;
            if i >= warm {
                ta.push(x0);
                tw.push(x1);
                tl.push(x2);
                tp.push(x3);
            }
        }
        out.insert("b5_role_agent".into(), json!(summarize(ta)));
        out.insert("b5_role_witness".into(), json!(summarize(tw)));
        out.insert("b5_role_log".into(), json!(summarize(tl)));
        out.insert("b5_role_witness_promise".into(), json!(summarize(tp)));
        let (k5, p5) = mldsa::register(77, 16);
        let body5 = vec![0u8; 140];
        let s5 = k5.sign(tag::ACT, &body5);
        let m5 = aug_msg(tag::ACT, &p5.rt, 0, &body5);
        // ML-DSA signing uses rejection sampling, so its time depends on the
        // message; deterministic signing of one fixed message would repeat
        // the same number of rounds. Sign a different message each time.
        let mut ctr5 = 0u64;
        out.insert("mldsa_sign".into(), json!(bench(warm, runs, || {
            ctr5 += 1;
            let mut b = body5.clone();
            b[..8].copy_from_slice(&ctr5.to_le_bytes());
            std::hint::black_box(k5.sign(tag::ACT, &b));
        })));
        out.insert("mldsa_verify".into(), json!(bench(warm, runs, || { assert!(mldsa::verify(&p5.epks[0], &m5, &s5)); })));
        let mut regs = vec![];
        for r in 0..3 {
            let s = Instant::now();
            std::hint::black_box(mldsa::register(600 + r, 1 << 10).1.rt);
            regs.push(s.elapsed().as_secs_f64() * 1e6);
        }
        out.insert("b5_registration_2_10".into(), json!(summarize(regs)));
        out.insert("mldsa_sizes".into(), json!({"sig": mldsa::SIG_BYTES, "vk": mldsa::VK_BYTES}));
    }

    // Sub-agent provisioning: the sub-agent generates a short chain and its
    // parent signs a KEY record that admits it (no directory update).
    {
        let mut sp = vec![];
        for logt in [2u32, 4, 6] {
            let t = 1u32 << logt;
            let mut xs = vec![];
            for r in 0..50 {
                let s = Instant::now();
                let (kc, _p) = wdal::keys::register_at(3000 + r, 5, t, b"spawn");
                let k = wdal::proto::KeyRec { party: 3000 + r, issuer: 1, rt: kc.rt, t_start: 5, t_max: t, epoch: 5 };
                std::hint::black_box(kc_parent_sign(&k));
                xs.push(s.elapsed().as_secs_f64() * 1e6);
            }
            sp.push(json!({"log2T": logt, "T": t, "time": summarize(xs), "key_record_bytes": 1 + 52 + 48}));
        }
        out.insert("spawn".into(), json!(sp));
    }

    // Ed25519 reference.
    let ek = SigningKey::from_bytes(&[9u8; 32]);
    let es = ek.sign(&body);
    out.insert("ed25519_sign".into(), json!(bench(warm, runs, || { std::hint::black_box(ek.sign(&body)); })));
    out.insert("ed25519_verify".into(), json!(bench(warm, runs, || { assert!(ek.verifying_key().verify(&body, &es).is_ok()); })));

    // Registration against T (RQ4).
    let mut reg = vec![];
    for logt in [10u32, 12, 14, 16] {
        let t = 1u32 << logt;
        let reps = if logt >= 16 { 3 } else { 5 };
        let mut xs = vec![];
        for r in 0..reps {
            let s = Instant::now();
            let (_k, p) = register(100 + r, t, b"reg");
            xs.push(s.elapsed().as_secs_f64() * 1e6);
            std::hint::black_box(p.rt);
        }
        let pub_bytes = t as usize * 96; // compressed G2 epoch keys
        reg.push(json!({"log2T": logt, "T": t, "time": summarize(xs), "public_key_bytes": pub_bytes}));
    }
    out.insert("registration".into(), json!(reg));

    // Committee cosigning and verification against N (RQ4).
    let mut com = vec![];
    for n in [4usize, 7, 13, 21, 31] {
        let k = 2 * n / 3 + 1;
        let members: Vec<_> = (0..n).map(|i| register(1000 + i as u32, 16, b"com")).collect();
        let cpbody = vec![0u8; 108];
        let sigs: Vec<_> = members[..k].iter().map(|(kc, _)| kc.sign(tag::CKP, &cpbody)).collect();
        let mut a = AggregateSignature::from_signature(&sigs[0]);
        for s in &sigs[1..] {
            a.add_signature(s, false).unwrap();
        }
        let cosig = a.to_signature();
        let groups: Vec<_> = members[..k]
            .iter()
            .map(|(_, p)| (p.epk_with_path(0).0, vec![aug_msg(tag::CKP, &p.rt, 0, &cpbody)]))
            .collect();
        let v = bench(100, 2000, || assert!(grouped_verify(&groups, &cosig)));
        com.push(json!({"N": n, "k": k, "verify": v}));
    }
    out.insert("committee".into(), json!(com));

    let s = serde_json::to_string_pretty(&out).unwrap();
    std::fs::create_dir_all("results").unwrap();
    std::fs::write("results/micro.json", &s).unwrap();
    println!("{s}");
}
