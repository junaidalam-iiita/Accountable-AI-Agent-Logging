//! RQ2: auditor cost and storage against the number of records n and the
//! number of distinct signers s, compared with baselines B1 to B4.

use serde_json::json;
use std::time::Instant;
use wdal::audit::{verify_epoch, AuditState};
use wdal::baselines::*;
use wdal::proto::{scope_from, Record};
use wdal::sim::Deployment;
use wdal::stats::summarize;

fn time<F: FnMut() -> bool>(reps: usize, mut f: F) -> wdal::stats::Summary {
    let mut xs = vec![];
    for _ in 0..reps {
        let t = Instant::now();
        assert!(f());
        xs.push(t.elapsed().as_secs_f64() * 1e6);
    }
    summarize(xs)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let sizes: Vec<usize> = args.get(1).map(|s| s.split(',').map(|x| x.parse().unwrap()).collect())
        .unwrap_or(vec![100, 1000, 10000, 50000]);
    let mut rows = vec![];
    for &signers_half in &[4u32, 32] {
        // s = agents + witnesses (+ principal for the delegation records)
        for &n in &sizes {
            let (mut d, ids) = Deployment::new(1, signers_half, signers_half, 7, 5, 16);
            d.bind_all(0..64);
            let all_tools: Vec<u16> = (0..64).collect();
            for &a in &ids.agents {
                d.delegate(ids.principals[0], a, scope_from(&all_tools), 15, [0u8; 32]);
            }
            let mut last: Option<[u8; 32]> = None;
            let t_gen = Instant::now();
            for i in 0..n {
                let a = ids.agents[i % ids.agents.len()];
                let w = ids.witnesses[(i * 7 + 3) % ids.witnesses.len()];
                let req = (i as u64).to_le_bytes();
                let parents = last.map(|p| vec![p]).unwrap_or_default();
                let (hs, _) = d.act(a, w, (i % 64) as u16, &req, &[0u8; 197], parents).unwrap();
                last = Some(hs);
            }
            let gen_s = t_gen.elapsed().as_secs_f64();
            d.seal();
            let (recs, agg, scp) = d.sealed[0].clone();
            let reps = 15;
            // keep each run's phase breakdown and report that of the median
            // run, so that the phases add up to the reported total
            let mut runs_g = vec![];
            let g = time(reps, || {
                let mut st = AuditState::default();
                let t = Instant::now();
                let rep = verify_epoch(&mut st, &d.dir, &recs, agg.as_ref(), &scp, true).unwrap();
                runs_g.push((t.elapsed().as_secs_f64() * 1e6, rep));
                true
            });
            runs_g.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap());
            let (median_run_us, rep_g) = runs_g.swap_remove(runs_g.len() / 2);
            let u = if n <= 10000 {
                Some(time(if n >= 10000 { 3 } else { 5 }, || {
                    let mut st = AuditState::default();
                    verify_epoch(&mut st, &d.dir, &recs, agg.as_ref(), &scp, false).is_ok()
                }))
            } else {
                None
            };

            // Baselines over the same serialized records.
            let bytes: Vec<Vec<u8>> = recs.iter().map(|r| r.ser()).collect();
            let mut b1 = B1::new(7);
            let sigs: Vec<_> = bytes.iter().map(|r| b1.append(r)).collect();
            let vk = b1.vk();
            let b1i = time(reps, || b1_verify(&vk, &bytes, &sigs, false));
            let b1b = time(reps, || b1_verify(&vk, &bytes, &sigs, true));
            let b2v = if n <= 10000 {
                let (b2sk, b2pks) = b2_keys(bytes.len(), b"s");
                let mut b2 = B2::new(b2sk);
                for r in &bytes {
                    b2.append(r);
                }
                let b2agg = b2.agg.as_ref().unwrap().to_signature();
                Some(time(3, || b2_verify(&b2pks, &bytes, &b2agg)))
            } else {
                None
            };
            let (_, lpub) = wdal::keys::register(999, 16, b"b3");
            let (lkc, _) = wdal::keys::register(999, 16, b"b3");
            let (root, s3) = b3_seal(&lkc.leak(), &bytes);
            let pk3 = lpub.epks[0];
            let b3v = time(reps, || b3_verify(&pk3, &bytes, &root, &s3));

            // B4: same records, each signed with the signer's forward-secure
            // Ed25519 epoch key; the auditor checks key paths and batch-verifies.
            let mut ids_seen: Vec<u32> = vec![];
            let mut who = vec![];
            let mut msgs = vec![];
            let mut parts = vec![];
            for r in &recs {
                for (signer, tg, body) in r.signed_parts() {
                    let i = match ids_seen.iter().position(|x| *x == signer) {
                        Some(i) => i,
                        None => {
                            ids_seen.push(signer);
                            ids_seen.len() - 1
                        }
                    };
                    who.push(i);
                    parts.push((tg, body));
                }
            }
            let ed: Vec<(HcEd, HcEdPub)> = ids_seen.iter().map(|id| hced_register(*id, 16)).collect();
            let mut b4sigs = vec![];
            for (k, (tg, body)) in who.iter().zip(&parts) {
                let (signer, p) = &ed[*k];
                msgs.push(wdal::aug_msg(tg, &p.rt, 0, body));
                b4sigs.push(signer.sign(tg, body));
            }
            let b4signers: Vec<(&HcEdPub, u32)> = ed.iter().map(|(_, p)| (p, 0u32)).collect();
            let b4sig = time(reps, || b4_verify(&b4signers, &msgs, &who, &b4sigs));
            let b4_total = b4sig.median_us + rep_g.t_struct_us + rep_g.t_checkpoint_us;
            // B5: the same records signed with forward-secure ML-DSA-44 keys,
            // each signature verified individually
            let ml: Vec<(mldsa::HcMl, mldsa::HcMlPub)> = ids_seen.iter().map(|id| mldsa::register(*id, 16)).collect();
            let mut b5msgs = Vec::with_capacity(who.len());
            let mut b5sigs = Vec::with_capacity(who.len());
            for (k, (tg, body)) in who.iter().zip(&parts) {
                let (signer, p) = &ml[*k];
                b5msgs.push(wdal::aug_msg(tg, &p.rt, 0, body));
                b5sigs.push(signer.sign(tg, body));
            }
            let b5signers: Vec<(&mldsa::HcMlPub, u32)> = ml.iter().map(|(_, p)| (p, 0u32)).collect();
            let b5sig = time(if n >= 10000 { 5 } else { reps }, || mldsa::b5_verify(&b5signers, &b5msgs, &who, &b5sigs));
            let b5_total = b5sig.median_us + rep_g.t_struct_us + rep_g.t_checkpoint_us;

            let rec_bytes: usize = bytes.iter().map(|b| b.len()).sum();
            let n_actions = recs.iter().filter(|r| matches!(r, Record::Stmt(_))).count();
            let ev = d.evidence.values().next().unwrap()[0].clone();
            // statement, agent signature, acceptance, opening, promise; then
            // receipt, signature, opening, promise
            let ev_bytes = ev.stmt.ser().len() + 48 + 48 + 32 + (44 + 48)
                + ev.rcpt.as_ref().unwrap().ser().len() + 48 + 32 + (44 + 48);
            let row = json!({
                "n": n, "records": recs.len(), "actions": n_actions,
                "signers": rep_g.signers, "signatures": rep_g.signatures,
                "generate_s": gen_s,
                "wdal_grouped": g, "wdal_ungrouped": u,
                "wdal_median_run_us": median_run_us,
                "wdal_breakdown_us": {"struct": rep_g.t_struct_us, "keys": rep_g.t_keys_us, "sig": rep_g.t_sig_us, "checkpoint": rep_g.t_checkpoint_us},
                "b1_individual": b1i, "b1_batch": b1b, "b2": b2v, "b3": b3v,
                "b4_sig": b4sig, "b4_total_us": b4_total,
                "b5_sig": b5sig, "b5_total_us": b5_total,
                "storage_bytes": {
                    "records": rec_bytes,
                    "wdal_sig": 48, "wdal_checkpoint": 108 + 48 + 48,
                    "b1_sig": 64 * recs.len(), "b2_sig": 48, "b3_sig": 48,
                    "b4_sig": 64 * msgs.len(),
                    "b5_sig": mldsa::SIG_BYTES * msgs.len(),
                    "witness_evidence_per_action": ev_bytes
                }
            });
            eprintln!("{}", row);
            rows.push(row);
        }
    }
    std::fs::create_dir_all("results").unwrap();
    std::fs::write("results/scaling.json", serde_json::to_string_pretty(&rows).unwrap()).unwrap();
}
