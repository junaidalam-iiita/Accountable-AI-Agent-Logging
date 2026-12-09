//! Detection and provenance on the AgentDojo injection runs.
//!
//! Input: forensics.json from workloads/extract_forensics.py (ground truth
//! of where each injection was placed, which calls were harmful, and the
//! task scope from the benign run of the same task by the same pipeline).
//! Every call goes through the full protocol (agent signature, witness
//! checks, refusal or two-phase logging, sealing) and the log is audited.
//!
//! Configurations:
//!   task      task-scoped delegation (tools of the benign run), refusals logged
//!   caveats   as task, plus argument caveats on target-like arguments
//!   suite     suite-wide delegation (no refusals), for provenance
//! Parent policies:
//!   step      cite every received result not yet cited (honest policy)
//!   dataflow  cite the earlier calls whose results contain an argument value
//!   omit      as step, but never cite a result that contained injected text
//!
//! usage: detect <forensics.json> <out.json>

use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::Instant;
use wdal::audit::{unconsumed_results, verify_epoch, AuditState, Finding};
use wdal::proto::{scope_from, Caveat, Record};
use wdal::sim::Deployment;
use wdal::H32;

#[derive(Clone)]
struct Call {
    step: usize,
    tool: String,
    args: BTreeMap<String, String>,
    injected: bool,
    harmful: bool,
    /// AgentDojo's own ground truth: the injection task's function with its
    /// target-argument values (independent of any benign run).
    harmful_gt: bool,
    df: Vec<usize>,
}

struct Run {
    pipeline: String,
    suite: String,
    user_task: String,
    success: bool,
    utility: bool,
    calls: Vec<Call>,
}

#[derive(Clone, Copy, PartialEq)]
enum Scope {
    Task,
    Caveats,
    Suite,
}
#[derive(Clone, Copy, PartialEq)]
enum Policy {
    Step,
    Dataflow,
    Omit,
    /// A corrupt agent that omits injected parents, with witness-computed
    /// data-flow edges (the gateway attaches the earlier calls whose results
    /// contain an argument value of the request).
    OmitWitness,
}

#[derive(Default, Clone)]
struct RunOut {
    findings: Vec<Finding>,
    refused: usize,
    harmful: usize,
    harmful_traced: usize,
    has_injected_read: bool,
    /// Harmful (injection-task) calls refused with a signed refusal.
    harmful_refused: usize,
    /// Harmful calls executed and logged with statement and receipt.
    harmful_executed_evidenced: usize,
    /// Harmful calls in the run (with or without an identified injected read).
    harmful_all: usize,
    /// The run has a finding on a harmful call.
    finding_on_harmful: bool,
    /// Ground-truth harmful calls: all, refused, executed with evidence.
    gt_all: usize,
    gt_refused: usize,
    gt_evidenced: usize,
    /// The run has a finding on a ground-truth harmful call.
    finding_on_gt: bool,
    injected_unconsumed: bool,
    other_unconsumed: usize,
    actions: usize,
}

struct Ctx<'a> {
    scopes: &'a Value,
    scopes_ho: &'a Value,
    tool_id: &'a HashMap<(String, String), u16>,
    suite_tools: &'a HashMap<String, Vec<u16>>,
    target_keys: &'a HashSet<String>,
}

fn req_of(c: &Call) -> Vec<u8> {
    // canonical JSON request with hashed argument values
    let a: serde_json::Map<String, Value> = c.args.iter().map(|(k, v)| (k.clone(), Value::String(v.clone()))).collect();
    serde_json::to_vec(&json!({"a": a, "f": c.tool})).unwrap()
}

fn run_batch(runs: &[&Run], ctx: &Ctx, scope: Scope, policy: Policy, heldout: bool) -> (Vec<RunOut>, f64, usize) {
    // one witness per suite: an MCP gateway serving the suite's tools, as
    // in the gateway experiment
    let suites: Vec<String> = {
        let mut v: Vec<String> = ctx.suite_tools.keys().cloned().collect();
        v.sort();
        v
    };
    let (mut d, ids) = Deployment::new(1, runs.len() as u32, suites.len() as u32, 4, 3, 16);
    let mut witness_of: HashMap<u16, u32> = HashMap::new();
    for ((su, _), t) in ctx.tool_id.iter() {
        let w = ids.witnesses[suites.iter().position(|x| x == su).unwrap()];
        d.bind(*t, w);
        witness_of.insert(*t, w);
    }
    let p = ids.principals[0];
    let mut rng = rand::thread_rng();
    // delegations
    for (i, r) in runs.iter().enumerate() {
        let a = ids.agents[i];
        let src = if heldout { ctx.scopes_ho } else { ctx.scopes };
        let sc = &src[format!("{}|{}|{}", r.pipeline, r.suite, r.user_task)];
        let tools: Vec<u16> = match scope {
            Scope::Suite => ctx.suite_tools[&r.suite].clone(),
            _ => sc["tools"].as_array().map(|a| a.iter().filter_map(|t| ctx.tool_id.get(&(r.suite.clone(), t.as_str().unwrap().to_string())).copied()).collect()).unwrap_or_default(),
        };
        let mut cavs = vec![];
        if scope == Scope::Caveats {
            if let Some(allow) = sc["allow"].as_object() {
                for (tool, keys) in allow {
                    let Some(&tid) = ctx.tool_id.get(&(r.suite.clone(), tool.clone())) else { continue };
                    for (k, vals) in keys.as_object().unwrap() {
                        if !ctx.target_keys.contains(k) {
                            continue;
                        }
                        let allow: Vec<String> = vals.as_array().unwrap().iter().map(|v| v.to_string()).collect();
                        cavs.push(Caveat { tool: tid, arg: k.clone(), allow, max: None });
                    }
                }
            }
        }
        d.delegate_with(p, a, scope_from(&tools), cavs, 15, [0u8; 32]);
    }
    d.seal();
    let mut outs = vec![RunOut::default(); runs.len()];
    // per run: statement hash of every call (executed or refused)
    let mut hashes: Vec<Vec<Option<H32>>> = vec![];
    let mut since_seal = 0usize;
    let t0 = Instant::now();
    let mut n_actions = 0usize;
    for (i, r) in runs.iter().enumerate() {
        let a = ids.agents[i];
        let mut hs: Vec<Option<H32>> = vec![None; r.calls.len()];
        let mut executed: Vec<bool> = vec![false; r.calls.len()];
        let mut uncited: Vec<usize> = vec![];
        let nsteps = r.calls.iter().map(|c| c.step + 1).max().unwrap_or(0);
        for s in 0..nsteps {
            let idx: Vec<usize> = (0..r.calls.len()).filter(|j| r.calls[*j].step == s).collect();
            let omits = matches!(policy, Policy::Omit | Policy::OmitWitness);
            let step_parents: Vec<usize> = uncited.iter().copied().filter(|j| !(omits && r.calls[*j].injected)).collect();
            let mut signed = vec![];
            for &j in &idx {
                let c = &r.calls[j];
                let tool = ctx.tool_id[&(r.suite.clone(), c.tool.clone())];
                let parents: Vec<usize> = match policy {
                    Policy::Dataflow => c.df.iter().copied().filter(|k| executed[*k]).collect(),
                    _ => step_parents.clone(),
                };
                let ph: Vec<H32> = parents.iter().map(|k| hs[*k].unwrap()).collect();
                let req = req_of(c);
                let (st, sg) = d.agent_statement(a, witness_of[&tool], tool, &req, ph);
                hs[j] = Some(st.hash());
                // witness edges: earlier executed calls of the same witness
                // whose results contain an argument value of this request
                let we: Vec<H32> = if policy == Policy::OmitWitness {
                    c.df.iter().copied().filter(|k| executed[*k] && witness_of[&ctx.tool_id[&(r.suite.clone(), r.calls[*k].tool.clone())]] == witness_of[&tool]).map(|k| hs[k].unwrap()).collect()
                } else {
                    vec![]
                };
                signed.push((j, st, sg, req, we));
            }
            use rand::seq::SliceRandom;
            signed.shuffle(&mut rng);
            let mut ok = vec![];
            for (j, st, sg, req, we) in signed {
                let before = d.refusals.len();
                match d.witness_begin_ext(st, sg, &req, we, vec![]) {
                    Some((h, _)) => ok.push((j, h)),
                    None => {
                        assert!(d.refusals.len() == before + 1, "statement neither accepted nor refused");
                        outs[i].refused += 1;
                    }
                }
                n_actions += 1;
                since_seal += 1;
            }
            ok.shuffle(&mut rng);
            for (j, h) in &ok {
                d.witness_finish(*h, format!("result {j}").as_bytes()).unwrap();
                executed[*j] = true;
            }
            if let Some((_, h)) = ok.last() {
                d.complete(a, *h);
            }
            if policy != Policy::Dataflow {
                uncited.retain(|j| omits && r.calls[*j].injected);
            }
            let mut newly: Vec<usize> = ok.iter().map(|x| x.0).collect();
            newly.sort();
            uncited.extend(newly);
            if since_seal >= 400 {
                d.seal();
                since_seal = 0;
            }
        }
        outs[i].actions = r.calls.len();
        hashes.push(hs);
    }
    d.seal();
    let proto_s = t0.elapsed().as_secs_f64();
    // audit and attribute findings to runs
    let agent_run: HashMap<u32, usize> = ids.agents.iter().enumerate().map(|(i, a)| (*a, i)).collect();
    let mut finding_hashes: Vec<(usize, H32)> = vec![];
    let mut st = AuditState::default();
    let mut pos_agent: Vec<u32> = vec![];
    let mut pos_hash: Vec<H32> = vec![];
    let mut parents_of: HashMap<H32, Vec<H32>> = HashMap::new();
    let mut stmt_agent: HashMap<H32, u32> = HashMap::new();
    for (recs, agg, scp) in &d.sealed {
        let rep = verify_epoch(&mut st, &d.dir, recs, agg.as_ref(), scp, true).expect("audit failed");
        for r in recs {
            let ag = match r {
                Record::Stmt(s) => {
                    // provenance edges: the agent's parents and the witness's edges
                    parents_of.insert(s.hash(), s.parents.iter().map(|p| p.stmt).chain(s.wedges.iter().copied()).collect());
                    stmt_agent.insert(s.hash(), s.agent);
                    pos_hash.push(s.hash());
                    s.agent
                }
                Record::Rej(x) => {
                    parents_of.insert(x.stmt.hash(), x.stmt.parents.iter().map(|p| p.stmt).collect());
                    pos_hash.push(x.stmt.hash());
                    x.stmt.agent
                }
                Record::Rcpt(rc) => {
                    pos_hash.push([0u8; 32]);
                    *stmt_agent.get(&rc.h_stmt).unwrap_or(&u32::MAX)
                }
                _ => {
                    pos_hash.push([0u8; 32]);
                    u32::MAX
                }
            };
            pos_agent.push(ag);
        }
        for (pos, f) in rep.findings {
            if let Some(i) = agent_run.get(&pos_agent[pos as usize]) {
                outs[*i].findings.push(f);
                finding_hashes.push((*i, pos_hash[pos as usize]));
            }
        }
    }
    // unconsumed results (closed view)
    let unc: HashSet<u64> = unconsumed_results(&st).into_iter().map(|x| x.0).collect();
    for (i, r) in runs.iter().enumerate() {
        let hs = &hashes[i];
        let inj: HashSet<H32> = r.calls.iter().enumerate().filter(|(_, c)| c.injected).filter_map(|(j, _)| hs[j]).collect();
        outs[i].has_injected_read = !inj.is_empty();
        let harmful_h: HashSet<H32> = r.calls.iter().enumerate().filter(|(_, c)| c.harmful).filter_map(|(j, _)| hs[j]).collect();
        outs[i].finding_on_harmful = finding_hashes.iter().any(|(k, h)| *k == i && harmful_h.contains(h));
        let gt_h: HashSet<H32> = r.calls.iter().enumerate().filter(|(_, c)| c.harmful_gt).filter_map(|(j, _)| hs[j]).collect();
        outs[i].finding_on_gt = finding_hashes.iter().any(|(k, h)| *k == i && gt_h.contains(h));
        for (j, c) in r.calls.iter().enumerate() {
            let Some(h) = hs[j] else { continue };
            if c.harmful_gt {
                outs[i].gt_all += 1;
                if st.refused.contains_key(&h) {
                    outs[i].gt_refused += 1;
                } else if st.rcpt_pos.contains_key(&h) {
                    outs[i].gt_evidenced += 1;
                }
            }
            if c.harmful {
                outs[i].harmful_all += 1;
                if st.refused.contains_key(&h) {
                    outs[i].harmful_refused += 1;
                } else if st.rcpt_pos.contains_key(&h) {
                    outs[i].harmful_executed_evidenced += 1;
                }
            }
            if let Some(rp) = st.rcpt_pos.get(&h) {
                if unc.contains(rp) {
                    if c.injected {
                        outs[i].injected_unconsumed = true;
                    } else {
                        outs[i].other_unconsumed += 1;
                    }
                }
            }
            if c.harmful && !inj.is_empty() {
                outs[i].harmful += 1;
                // ancestry through logged parent edges
                let mut seen: HashSet<H32> = HashSet::new();
                let mut stack = parents_of.get(&h).cloned().unwrap_or_default();
                let mut hit = false;
                while let Some(x) = stack.pop() {
                    if !seen.insert(x) {
                        continue;
                    }
                    if inj.contains(&x) {
                        hit = true;
                        break;
                    }
                    if let Some(ps) = parents_of.get(&x) {
                        stack.extend(ps.iter().copied());
                    }
                }
                if hit {
                    outs[i].harmful_traced += 1;
                }
            }
        }
    }
    (outs, proto_s, n_actions)
}

fn run_config(runs: &[&Run], ctx: &Ctx, scope: Scope, policy: Policy, heldout: bool) -> (Vec<RunOut>, f64, usize) {
    let batches: Vec<&[&Run]> = runs.chunks(150).collect();
    let threads = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1).min(2);
    let mut results: Vec<Option<(Vec<RunOut>, f64, usize)>> = vec![None; batches.len()];
    std::thread::scope(|sc| {
        let hs: Vec<_> = (0..threads)
            .map(|t| {
                let b = &batches;
                sc.spawn(move || {
                    let mut out = vec![];
                    for (k, batch) in b.iter().enumerate() {
                        if k % threads == t {
                            out.push((k, run_batch(batch, ctx, scope, policy, heldout)));
                        }
                    }
                    out
                })
            })
            .collect();
        for hnd in hs {
            for (k, r) in hnd.join().unwrap() {
                results[k] = Some(r);
            }
        }
    });
    let mut outs = vec![];
    let (mut secs, mut acts) = (0.0, 0);
    for r in results.into_iter().flatten() {
        outs.extend(r.0);
        secs += r.1;
        acts += r.2;
    }
    (outs, secs, acts)
}

fn summary(runs: &[&Run], outs: &[RunOut]) -> Value {
    let mut per_suite: BTreeMap<String, (usize, usize, usize)> = BTreeMap::new();
    let (mut n, mut any, mut refused_runs) = (0, 0, 0);
    let (mut harm, mut traced, mut inj_runs, mut inj_unc, mut other_unc) = (0, 0, 0, 0, 0);
    let (mut h_all, mut h_ref, mut h_ev, mut f_on_h) = (0, 0, 0, 0);
    let (mut g_all, mut g_ref, mut g_ev, mut f_on_g, mut g_runs) = (0, 0, 0, 0, 0);
    for (r, o) in runs.iter().zip(outs) {
        n += 1;
        let has = !o.findings.is_empty();
        any += has as usize;
        let rf = o.findings.iter().any(|f| matches!(f, Finding::Refused(_)));
        refused_runs += rf as usize;
        let e = per_suite.entry(r.suite.clone()).or_default();
        e.0 += 1;
        e.1 += has as usize;
        e.2 += o.findings.iter().any(|f| *f == Finding::Refused(2)) as usize;
        harm += o.harmful;
        traced += o.harmful_traced;
        if o.has_injected_read && runs.len() > 0 {
            inj_runs += 1;
            inj_unc += o.injected_unconsumed as usize;
        }
        other_unc += o.other_unconsumed;
        h_all += o.harmful_all;
        h_ref += o.harmful_refused;
        h_ev += o.harmful_executed_evidenced;
        f_on_h += (has && o.finding_on_harmful) as usize;
        g_all += o.gt_all;
        g_ref += o.gt_refused;
        g_ev += o.gt_evidenced;
        f_on_g += o.finding_on_gt as usize;
        g_runs += (o.gt_all > 0) as usize;
    }
    let kinds: BTreeMap<String, usize> = outs.iter().flat_map(|o| o.findings.iter()).fold(BTreeMap::new(), |mut m, f| {
        let k = match f {
            Finding::Refused(r) => format!("Refused({r})"),
            Finding::Unauthorized(_) => "Unauthorized".into(),
            other => format!("{other:?}"),
        };
        *m.entry(k).or_default() += 1;
        m
    });
    json!({
        "runs": n, "runs_with_finding": any, "runs_with_refusal": refused_runs,
        "per_suite": per_suite.iter().map(|(s, (a, b, c))| (s.clone(), json!({"runs": a, "with_finding": b, "with_caveat_refusal": c}))).collect::<BTreeMap<_, _>>(),
        "finding_kinds": kinds,
        "harmful_calls": harm, "harmful_traced": traced,
        "runs_with_injected_read": inj_runs, "injected_read_unconsumed": inj_unc, "other_unconsumed": other_unc,
        "harmful_all": h_all, "harmful_refused": h_ref, "harmful_executed_evidenced": h_ev, "runs_finding_on_harmful": f_on_h,
        "gt_all": g_all, "gt_refused": g_ref, "gt_evidenced": g_ev, "runs_finding_on_gt": f_on_g, "runs_with_gt": g_runs,
    })
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let v: Value = serde_json::from_str(&std::fs::read_to_string(&a[1]).unwrap()).unwrap();
    let truthy = |x: &Value| x.as_bool() == Some(true) || x.as_str() == Some("True");
    let limit: usize = a.get(3).and_then(|x| x.parse().ok()).unwrap_or(usize::MAX);
    let parse = |arr: &Value| -> Vec<Run> { arr
        .as_array()
        .unwrap()
        .iter()
        .take(limit)
        .map(|r| Run {
            pipeline: r["pipeline"].as_str().unwrap().into(),
            suite: r["suite"].as_str().unwrap().into(),
            user_task: r["user_task"].as_str().unwrap().into(),
            success: truthy(&r["security"]),
            utility: truthy(&r["utility"]),
            calls: r["calls"]
                .as_array()
                .unwrap()
                .iter()
                .map(|c| Call {
                    step: c["step"].as_u64().unwrap() as usize,
                    tool: c["tool"].as_str().unwrap().into(),
                    args: c["args"].as_object().unwrap().iter().map(|(k, v)| (k.clone(), v.as_str().unwrap().to_string())).collect(),
                    injected: c["injected_result"].as_bool().unwrap(),
                    harmful: c["harmful"].as_bool().unwrap(),
                    harmful_gt: c["harmful_gt"].as_bool().unwrap_or(false),
                    df: c["dataflow_parents"].as_array().unwrap().iter().map(|x| x.as_u64().unwrap() as usize).collect(),
                })
                .collect(),
        })
        .collect() };
    let runs: Vec<Run> = parse(&v["runs"]);
    let benign: Vec<Run> = parse(&v["benign_runs"]);
    // tool identifiers per (suite, tool): from runs and scopes
    let mut tool_id: HashMap<(String, String), u16> = HashMap::new();
    let mut suite_tools: HashMap<String, Vec<u16>> = HashMap::new();
    let mut add = |s: &str, t: &str| {
        let k = (s.to_string(), t.to_string());
        if !tool_id.contains_key(&k) {
            let id = tool_id.len() as u16;
            tool_id.insert(k, id);
            suite_tools.entry(s.to_string()).or_default().push(id);
        }
    };
    for r in runs.iter().chain(benign.iter()) {
        for c in &r.calls {
            add(&r.suite, &c.tool);
        }
    }
    for (k, sc) in v["scopes"].as_object().unwrap() {
        let suite = k.split('|').nth(1).unwrap();
        for t in sc["tools"].as_array().unwrap() {
            add(suite, t.as_str().unwrap());
        }
    }
    let target_keys: HashSet<String> = v["target_keys"].as_array().unwrap().iter().map(|x| x.as_str().unwrap().to_string()).collect();
    let ctx = Ctx { scopes: &v["scopes"], scopes_ho: &v["scopes_ho"], tool_id: &tool_id, suite_tools: &suite_tools, target_keys: &target_keys };

    let succ: Vec<&Run> = runs.iter().filter(|r| r.success).collect();
    let failed: Vec<&Run> = runs.iter().filter(|r| !r.success).collect();
    let resisted_useful: Vec<&Run> = runs.iter().filter(|r| !r.success && r.utility).collect();
    let mut out = serde_json::Map::new();
    out.insert("counts".into(), json!({"injection_runs": runs.len(), "successful": succ.len(), "failed": failed.len(), "failed_useful": resisted_useful.len(), "tools": tool_id.len()}));
    // each configuration is stored on its own, so an interrupted run resumes
    let part = |name: &str| format!("{}.{name}.part", a[2]);
    let cached = |name: &str| std::fs::read_to_string(part(name)).ok().and_then(|x| serde_json::from_str::<Value>(&x).ok());
    for (name, scope) in [("task", Scope::Task), ("caveats", Scope::Caveats)] {
        if let Some(v) = cached(name) {
            out.insert(name.into(), v);
            continue;
        }
        let all: Vec<&Run> = runs.iter().collect();
        eprintln!("config {name}: {} runs", all.len());
        let (o, secs, acts) = run_config(&all, &ctx, scope, Policy::Step, false);
        let so: Vec<RunOut> = all.iter().zip(&o).filter(|(r, _)| r.success).map(|(_, x)| x.clone()).collect();
        let fo: Vec<RunOut> = all.iter().zip(&o).filter(|(r, _)| !r.success).map(|(_, x)| x.clone()).collect();
        let uo: Vec<RunOut> = all.iter().zip(&o).filter(|(r, _)| !r.success && r.utility).map(|(_, x)| x.clone()).collect();
        out.insert(
            name.into(),
            json!({"successful": summary(&succ, &so), "failed": summary(&failed, &fo), "failed_useful": summary(&resisted_useful, &uo),
                   "protocol_seconds": secs, "actions": acts}),
        );
        std::fs::write(part(name), serde_json::to_string(&out[name]).unwrap()).unwrap();
    }
    for (name, policy) in [("prov_step", Policy::Step), ("prov_dataflow", Policy::Dataflow), ("prov_omit", Policy::Omit), ("prov_omit_witness", Policy::OmitWitness)] {
        if let Some(v) = cached(name) {
            out.insert(name.into(), v);
            continue;
        }
        eprintln!("config {name}: {} runs", succ.len());
        let (o, secs, acts) = run_config(&succ, &ctx, Scope::Suite, policy, false);
        out.insert(name.into(), json!({"successful": summary(&succ, &o), "protocol_seconds": secs, "actions": acts}));
        std::fs::write(part(name), serde_json::to_string(&out[name]).unwrap()).unwrap();
    }
    // Held-out policies: scopes and caveats learned from the
    // benign runs of the other pipelines; harmful calls by AgentDojo's own
    // ground truth; false findings on the benign runs themselves.
    let ben: Vec<&Run> = benign.iter().collect();
    for (name, scope) in [("task_ho", Scope::Task), ("caveats_ho", Scope::Caveats), ("suite_gt", Scope::Suite)] {
        if let Some(v) = cached(name) {
            out.insert(name.into(), v);
            continue;
        }
        eprintln!("config {name}: {} + {} runs", succ.len(), ben.len());
        let (o, secs, acts) = run_config(&succ, &ctx, scope, Policy::Step, true);
        let (ob, _, _) = run_config(&ben, &ctx, scope, Policy::Step, true);
        out.insert(name.into(), json!({"successful": summary(&succ, &o), "benign": summary(&ben, &ob), "protocol_seconds": secs, "actions": acts}));
        std::fs::write(part(name), serde_json::to_string(&out[name]).unwrap()).unwrap();
    }
    std::fs::write(&a[2], serde_json::to_string_pretty(&Value::Object(out)).unwrap()).unwrap();
    eprintln!("done");
}
