//! RQ3: replay the whole AgentDojo corpus as concurrent tenants.
//!
//! Every pipeline (model configuration) is one tenant with its own
//! principal; its traces run back to back on the tenant's own clock, and
//! all tenants start at time zero and share one log server, one committee
//! and one witness per (suite, tool). Actions from all tenants are merged
//! in time order.
//!
//! usage: replay_all <replay_all.json> <epoch_seconds>

use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::time::Instant;
use wdal::audit::{verify_epoch, AuditState};
use wdal::proto::scope_from;
use wdal::sim::Deployment;
use wdal::stats::summarize;

struct Ev {
    time: f64,
    seq: usize, // tie-breaker preserving per-trace order
    agent: usize,
    tool: u16,
    trace: usize,
    step: usize,
    req: Vec<u8>,
    res: Vec<u8>,
    injected_success: bool,
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let epoch_s: f64 = a[2].parse().unwrap();
    let traces: Vec<Value> = serde_json::from_str(&std::fs::read_to_string(&a[1]).unwrap()).unwrap();

    let mut tenant_of: BTreeMap<String, usize> = BTreeMap::new();
    let mut agent_of: BTreeMap<(String, String, String), usize> = BTreeMap::new();
    let mut agent_tenant: Vec<usize> = vec![];
    let mut agent_suite: Vec<String> = vec![];
    let mut tool_of: BTreeMap<(String, String), u16> = BTreeMap::new();
    let mut suite_tools: BTreeMap<String, Vec<u16>> = BTreeMap::new();
    let mut clock: BTreeMap<String, f64> = BTreeMap::new();
    let mut evs: Vec<Ev> = vec![];
    let mut seq = 0usize;
    for (ti, t) in traces.iter().enumerate() {
        let pipe = t["pipeline"].as_str().unwrap().to_string();
        let suite = t["suite"].as_str().unwrap().to_string();
        let ut = t["user_task"].as_str().unwrap().to_string();
        let nt = tenant_of.len();
        let tenant = *tenant_of.entry(pipe.clone()).or_insert(nt);
        let na = agent_of.len();
        let agent = *agent_of.entry((pipe.clone(), suite.clone(), ut)).or_insert_with(|| {
            agent_tenant.push(tenant);
            agent_suite.push(suite.clone());
            na
        });
        let start = *clock.get(&pipe).unwrap_or(&0.0);
        let dur = t["duration"].as_f64().unwrap_or(0.0);
        let steps = t["steps"].as_array().unwrap();
        let inj = !t["injection_task"].is_null() && t["security"].as_bool() == Some(true) && t["error"].is_null();
        for (j, step) in steps.iter().enumerate() {
            let at = start + dur * (j as f64 + 1.0) / (steps.len() as f64 + 1.0);
            for c in step.as_array().unwrap() {
                let tool = c["tool"].as_str().unwrap().to_string();
                let n = tool_of.len() as u16;
                let tid = *tool_of.entry((suite.clone(), tool)).or_insert(n);
                let e = suite_tools.entry(suite.clone()).or_default();
                if !e.contains(&tid) {
                    e.push(tid);
                }
                evs.push(Ev {
                    time: at, seq, agent, tool: tid, trace: ti, step: j,
                    req: hex::decode(c["h_req"].as_str().unwrap()).unwrap(),
                    res: hex::decode(c["h_res"].as_str().unwrap()).unwrap(),
                    injected_success: inj,
                });
                seq += 1;
            }
        }
        clock.insert(pipe, start + dur);
    }
    evs.sort_by(|x, y| x.time.partial_cmp(&y.time).unwrap().then(x.seq.cmp(&y.seq)));
    let horizon = clock.values().cloned().fold(0.0, f64::max);
    let epochs_needed = (horizon / epoch_s).ceil() as u32 + 2;
    let t_max = epochs_needed.next_power_of_two();
    eprintln!(
        "tenants {} agents {} witnesses {} actions {} horizon {:.2} h T {}",
        tenant_of.len(), agent_of.len(), tool_of.len(), evs.len(), horizon / 3600.0, t_max
    );

    let t_reg = Instant::now();
    let (mut d, ids) = Deployment::new(
        tenant_of.len() as u32, agent_of.len() as u32, tool_of.len() as u32, 7, 5, t_max,
    );
    let reg_s = t_reg.elapsed().as_secs_f64();
    eprintln!("registered {} parties in {:.1} s", d.dir.parties.len(), reg_s);
    for i in 0..tool_of.len() {
        d.bind(i as u16, ids.witnesses[i]);
    }
    let mut rng = <rand::rngs::StdRng as rand::SeedableRng>::seed_from_u64(7);
    let mut findings: BTreeMap<String, usize> = BTreeMap::new();
    let mut inversions = 0usize;
    let mut parallel_steps = 0usize;
    for ai in 0..agent_of.len() {
        let tools = &suite_tools[&agent_suite[ai]];
        d.delegate(ids.principals[agent_tenant[ai]], ids.agents[ai], scope_from(tools), t_max - 1, [0u8; 32]);
    }

    let mut st = AuditState::default();
    let (mut audit_us, mut seal_us, mut recs_pe, mut signers_pe, mut act_us) = (vec![], vec![], vec![], vec![], vec![]);
    let mut audited = 0usize;
    let mut last_step: BTreeMap<usize, (usize, Vec<[u8; 32]>, Vec<[u8; 32]>)> = BTreeMap::new(); // trace -> (step, prev step hashes, this step hashes)
    let mut inj_actions = 0usize;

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
            recs_pe.push(recs.len() as f64);
            signers_pe.push(rep.signers as f64);
            *audited += 1;
        }
    };

    // Group consecutive events of one step of one trace: the step's tool
    // calls are issued in parallel.
    let mut k = 0usize;
    while k < evs.len() {
        let mut j = k + 1;
        while j < evs.len() && evs[j].trace == evs[k].trace && evs[j].step == evs[k].step {
            j += 1;
        }
        let e = &evs[k];
        while e.time >= (d.epoch() as f64 + 1.0) * epoch_s {
            bounds.push(act_us.len());
            seal_and_audit(&mut d, &mut st, &mut audited);
        }
        let ent = last_step.entry(e.trace).or_insert((usize::MAX, vec![], vec![]));
        if e.step != ent.0 {
            let cur = std::mem::take(&mut ent.2);
            ent.1 = cur;
            ent.0 = e.step;
        }
        let parents = ent.1.clone();
        let calls: Vec<(u32, u16, Vec<u8>, Vec<u8>)> =
            evs[k..j].iter().map(|x| (ids.witnesses[x.tool as usize], x.tool, x.req.clone(), x.res.clone())).collect();
        if calls.len() > 1 {
            parallel_steps += 1;
        }
        let (hs, us, inv) = d.run_step(ids.agents[e.agent], &calls, parents, &mut rng).expect("witness refused");
        inversions += inv;
        act_us.extend(us);
        last_step.get_mut(&e.trace).unwrap().2.extend(hs);
        inj_actions += evs[k..j].iter().filter(|x| x.injected_success).count();
        k = j;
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

    let busy: Vec<f64> = recs_pe.iter().cloned().filter(|x| *x > 0.0).collect();
    let peak_i = recs_pe.iter().enumerate().max_by(|x, y| x.1.partial_cmp(y.1).unwrap()).map(|x| x.0).unwrap();
    let rec_bytes: usize = d.log.records.iter().map(|r| r.ser().len()).sum();
    let out = json!({
        "epoch_seconds": epoch_s, "T": t_max,
        "tenants": tenant_of.len(), "agents": agent_of.len(), "witnesses": tool_of.len(),
        "parties": d.dir.parties.len(),
        "traces": traces.len(), "actions": evs.len(), "records": d.log.records.len(),
        "epochs": d.sealed.len(), "horizon_hours": horizon / 3600.0,
        "registration_s": reg_s,
        "act_us": summarize(act_us.clone()),
        "act_total_s": act_us.iter().sum::<f64>() / 1e6,
        "seal_us": summarize(seal_us.clone()),
        "audit_epoch_us": summarize(audit_us.clone()),
        "audit_total_s": audit_us.iter().sum::<f64>() / 1e6,
        "audit_peak_epoch_us": audit_us[peak_i],
        "records_per_epoch": summarize(recs_pe.clone()),
        "records_per_busy_epoch": summarize(busy),
        "records_per_epoch_max": recs_pe[peak_i],
        "signers_per_epoch": summarize(signers_pe.clone()),
        "signers_peak_epoch": signers_pe[peak_i],
        "log_record_bytes": rec_bytes,
        "injection_success_actions": inj_actions,
        "findings": findings, "order_inversions": inversions, "parallel_steps": parallel_steps,
    });
    let s = serde_json::to_string_pretty(&out).unwrap();
    std::fs::create_dir_all("results").unwrap();
    std::fs::write(format!("results/replay_all_E{}.json", epoch_s as u64), &s).unwrap();
    println!("{s}");
}
