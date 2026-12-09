//! Delegation depth. A principal delegates to agent
//! A1, which delegates to A2, and so on to depth d; the last agent acts.
//! Reported per depth: the witness's chain check with cached delegations
//! and on first use (verifying the d delegation signatures), and the
//! auditor's chain resolution per action and its time for the epoch.
//!
//! usage: delegation <max_depth> <actions>

use serde_json::json;
use std::time::Instant;
use wdal::audit::{check_chain, verify_epoch, verify_one, witness_chain_ok, AuditState};
use wdal::proto::{scope_from, Record};
use wdal::sim::Deployment;
use wdal::stats::{bench, summarize};
use wdal::{aug_msg, tag};

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let max_d: u32 = a.get(1).map(|x| x.parse().unwrap()).unwrap_or(8);
    let n: usize = a.get(2).map(|x| x.parse().unwrap()).unwrap_or(500);
    let mut rows = vec![];
    for depth in 1..=max_d {
        let (mut d, ids) = Deployment::new(1, depth, 1, 7, 5, 16);
        d.bind_all(0..64);
        let w = ids.witnesses[0];
        // principal -> A1 -> ... -> Ad, each link attenuating by one tool
        let mut parent = [0u8; 32];
        let mut issuer = ids.principals[0];
        for (k, ag) in ids.agents.iter().enumerate() {
            let tools: Vec<u16> = (0..(64 - k as u16)).collect();
            parent = d.delegate(issuer, *ag, scope_from(&tools), 15, parent);
            issuer = *ag;
        }
        let leaf = *ids.agents.last().unwrap();
        for i in 0..n {
            d.act(leaf, w, (i % 32) as u16, &(i as u64).to_le_bytes(), b"r", vec![]).unwrap();
        }
        let h_dlg = d.agents[&leaf].h_dlg;
        // witness, cached delegations: structural chain check
        let cached = bench(50, 500, || {
            assert_eq!(witness_chain_ok(&d.delegs, &d.dir.principals, &h_dlg, leaf, 3, 0), Some(depth as usize));
        });
        // witness, first use: also verify each delegation's signature
        let links: Vec<_> = d
            .log
            .records
            .iter()
            .filter_map(|r| if let Record::Deleg(x) = r { Some(x.clone()) } else { None })
            .map(|x| {
                let sig = if let Some(k) = d.principals.get(&x.issuer) { k.sign(tag::DLG, &x.ser()) } else { d.agents[&x.issuer].key.sign(tag::DLG, &x.ser()) };
                (x, sig)
            })
            .collect();
        let dir = &d.dir;
        let first_use = bench(10, 200, || {
            for (x, sig) in &links {
                let p = &dir.parties[&x.issuer];
                assert!(verify_one(&p.epks[0], &aug_msg(tag::DLG, &p.rt, 0, &x.ser()), sig));
            }
            assert!(witness_chain_ok(&d.delegs, &d.dir.principals, &h_dlg, leaf, 3, 0).is_some());
        });
        d.seal();
        // auditor: whole epoch, then chain resolution per action on the final state
        let (recs, agg, scp) = d.sealed[0].clone();
        let mut xs = vec![];
        let mut st_final = AuditState::default();
        // two warm-up runs, then 50 timed runs
        for run in 0..52 {
            let mut st = AuditState::default();
            let t = Instant::now();
            let rep = verify_epoch(&mut st, &d.dir, &recs, agg.as_ref(), &scp, true).unwrap();
            if run >= 2 {
                xs.push(t.elapsed().as_secs_f64() * 1e6);
            }
            assert!(rep.findings.is_empty());
            st_final = st;
        }
        let resolve = bench(50, 500, || {
            assert!(check_chain(&st_final, &d.dir, &h_dlg, leaf, 3, 0).is_ok());
        });
        let audit = summarize(xs);
        eprintln!(
            "depth {depth}: witness cached {:.2} us, first use {:.2} ms, auditor resolve {:.2} us, epoch audit {:.1} ms",
            cached.median_us, first_use.median_us / 1e3, resolve.median_us, audit.median_us / 1e3
        );
        rows.push(json!({"depth": depth, "actions": n, "witness_cached_us": cached, "witness_first_use_us": first_use,
            "auditor_resolve_us": resolve, "audit_epoch_us": audit}));
    }
    let s = serde_json::to_string_pretty(&rows).unwrap();
    std::fs::create_dir_all("results").unwrap();
    std::fs::write("results/delegation.json", &s).unwrap();
    println!("{s}");
}
