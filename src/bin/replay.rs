//! RQ3 and the epoch-length ablation: replay real AgentDojo traces through
//! the full protocol on a time line derived from the recorded durations.
//!
//! usage: replay <replay.json> <epoch_seconds> <T>

use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::time::Instant;
use wdal::audit::{verify_epoch, AuditState};
use wdal::proto::{scope_from, Record};
use wdal::sim::Deployment;
use wdal::stats::summarize;

fn hex32(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap()
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let path = &a[1];
    let epoch_s: f64 = a[2].parse().unwrap();
    let t_max: u32 = a[3].parse().unwrap();
    let traces: Vec<Value> = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();

    // Identities: one agent per (suite, user task); one witness per (suite, tool).
    let mut agent_of: BTreeMap<(String, String), usize> = BTreeMap::new();
    let mut tool_of: BTreeMap<(String, String), u16> = BTreeMap::new();
    let mut suite_tools: BTreeMap<String, BTreeSet<u16>> = BTreeMap::new();
    for t in &traces {
        let suite = t["suite"].as_str().unwrap().to_string();
        let ut = t["user_task"].as_str().unwrap().to_string();
        let n = agent_of.len();
        agent_of.entry((suite.clone(), ut)).or_insert(n);
        for step in t["steps"].as_array().unwrap() {
            for c in step.as_array().unwrap() {
                let tool = c["tool"].as_str().unwrap().to_string();
                let n = tool_of.len() as u16;
                let id = *tool_of.entry((suite.clone(), tool)).or_insert(n);
                suite_tools.entry(suite.clone()).or_default().insert(id);
            }
        }
    }
    let t_reg = Instant::now();
    let (mut d, ids) = Deployment::new(1, agent_of.len() as u32, tool_of.len() as u32, 7, 5, t_max);
    let reg_s = t_reg.elapsed().as_secs_f64();
    for i in 0..tool_of.len() {
        d.bind(i as u16, ids.witnesses[i]);
    }
    let mut rng = <rand::rngs::StdRng as rand::SeedableRng>::seed_from_u64(7);
    let mut findings: BTreeMap<String, usize> = BTreeMap::new();
    let mut inversions = 0usize;
    let p = ids.principals[0];
    for ((suite, _), ai) in &agent_of {
        let tools: Vec<u16> = suite_tools.get(suite).map(|s| s.iter().copied().collect()).unwrap_or_default();
        d.delegate(p, ids.agents[*ai], scope_from(&tools), t_max - 1, [0u8; 32]);
    }

    let mut st = AuditState::default();
    let mut audit_us = vec![];
    let mut seal_us = vec![];
    let mut per_epoch_records = vec![];
    let mut per_epoch_signers = vec![];
    let mut act_us = vec![];
    let mut audited = 0usize;
    let mut clock = 0.0f64;
    let mut n_actions = 0usize;
    let mut inj_success_actions = 0usize;
    let mut example: Option<Value> = None;

    // per seal: the witnesses' batched receipt-promise checks (us, promises),
    // and the number of actions run before it, to charge each action its
    // share of the batch check
    let mut batches: Vec<(f64, usize)> = vec![];
    let mut bounds: Vec<usize> = vec![];
    let mut seal_and_audit = |d: &mut Deployment, st: &mut AuditState, audited: &mut usize| {
        let t0 = Instant::now();
        d.seal();
        seal_us.push(t0.elapsed().as_secs_f64() * 1e6);
        batches.push(d.last_batch);
        while *audited < d.sealed.len() {
            let (recs, agg, scp) = &d.sealed[*audited];
            let t1 = Instant::now();
            let rep = verify_epoch(st, &d.dir, recs, agg.as_ref(), scp, true).expect("audit");
            audit_us.push(t1.elapsed().as_secs_f64() * 1e6);
            for (_, f) in &rep.findings {
                *findings.entry(format!("{f:?}").split('(').next().unwrap().to_string()).or_default() += 1;
            }
            per_epoch_records.push(recs.len() as f64);
            per_epoch_signers.push(rep.signers as f64);
            *audited += 1;
        }
    };

    for t in &traces {
        let suite = t["suite"].as_str().unwrap().to_string();
        let ut = t["user_task"].as_str().unwrap().to_string();
        let agent = ids.agents[agent_of[&(suite.clone(), ut)]];
        let steps = t["steps"].as_array().unwrap();
        let dur = t["duration"].as_f64().unwrap_or(0.0);
        let injected_success = !t["injection_task"].is_null() && t["security"].as_bool() == Some(true) && t["error"].is_null();
        let mut prev_step: Vec<[u8; 32]> = vec![];
        for (j, step) in steps.iter().enumerate() {
            let at = clock + dur * (j as f64 + 1.0) / (steps.len() as f64 + 1.0);
            while at >= (d.epoch() as f64 + 1.0) * epoch_s {
                bounds.push(act_us.len());
            seal_and_audit(&mut d, &mut st, &mut audited);
            }
            let mut calls = vec![];
            let mut names = vec![];
            for c in step.as_array().unwrap() {
                let tool = c["tool"].as_str().unwrap().to_string();
                let tid = tool_of[&(suite.clone(), tool.clone())];
                calls.push((ids.witnesses[tid as usize], tid, hex32(c["h_req"].as_str().unwrap()), hex32(c["h_res"].as_str().unwrap())));
                names.push(tool);
            }
            let (this_step, us, inv) = d.run_step(agent, &calls, prev_step.clone(), &mut rng).expect("witness refused");
            inversions += inv;
            act_us.extend(us);
            n_actions += calls.len();
            if injected_success {
                inj_success_actions += calls.len();
                if example.is_none() {
                    if let Some(k) = names.iter().position(|x| x == "send_money") {
                        let pos = d.evidence[&calls[k].0].iter().rev().find(|e| e.stmt.hash() == this_step[k]).unwrap().p_stmt.clone();
                        example = Some(json!({"suite": suite, "user_task": t["user_task"], "injection_task": t["injection_task"],
                            "tool": "send_money", "epoch": pos.epoch, "position": pos.pos}));
                    }
                }
            }
            prev_step = this_step;
        }
        clock += dur;
    }
    bounds.push(act_us.len());
    seal_and_audit(&mut d, &mut st, &mut audited);
    drop(seal_and_audit);
    let mut lo = 0;
    for (hi, (us, n)) in bounds.iter().zip(&batches) {
        if *n > 0 {
            for x in &mut act_us[lo..*hi] {
                *x += us / *n as f64;
            }
        }
        lo = *hi;
    }

    let rec_bytes: usize = d.log.records.iter().map(|r| r.ser().len()).sum();
    let n_records = d.log.records.len();
    let ex_proof_len = example.as_ref().map(|e| {
        let pos = e["position"].as_u64().unwrap() as usize;
        wdal::merkle::inclusion_proof(pos, &d.log.leaves).len()
    });
    let out = json!({
        "epoch_seconds": epoch_s, "T": t_max,
        "traces": traces.len(), "agents": agent_of.len(), "witnesses": tool_of.len(),
        "actions": n_actions, "records": n_records, "epochs": d.sealed.len(),
        "timeline_hours": clock / 3600.0,
        "registration_s": reg_s,
        "act_us": summarize(act_us.clone()),
        "act_total_s": act_us.iter().sum::<f64>() / 1e6,
        "seal_us": summarize(seal_us.clone()),
        "audit_epoch_us": summarize(audit_us.clone()),
        "audit_total_s": audit_us.iter().sum::<f64>() / 1e6,
        "records_per_epoch": summarize(per_epoch_records.clone()),
        "records_per_epoch_max": per_epoch_records.iter().cloned().fold(0.0, f64::max),
        "signers_per_epoch": summarize(per_epoch_signers.clone()),
        "log_record_bytes": rec_bytes,
        "log_sig_bytes": 48 * d.sealed.iter().filter(|s| s.1.is_some()).count(),
        "checkpoint_bytes": d.sealed.len() * (108 + 48 + 48 + 1),
        "injection_success_actions": inj_success_actions,
        "example": example, "example_inclusion_proof_hashes": ex_proof_len,
        "empty_epochs": per_epoch_records.iter().filter(|x| **x == 0.0).count(),
        "findings": findings, "order_inversions": inversions,
    });
    let s = serde_json::to_string_pretty(&out).unwrap();
    std::fs::create_dir_all("results").unwrap();
    std::fs::write(format!("results/replay_E{}.json", epoch_s as u64), &s).unwrap();
    println!("{s}");
    let _ = HashMap::<u8, u8>::new();
    let _ = Record::Revoke;
}
