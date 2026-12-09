//! WDAL roles as separate processes for the MCP gateway experiment.
//!
//!   wdal_service log     <config.json> <port> [rtt_ms jitter_ms loss]
//!   wdal_service agent   <config.json> <port>
//!   wdal_service witness <config.json> <port> <log_addr>
//!
//! Each process builds the same deployment from the configuration
//! (deterministic key generation, the same delegations and sub-agent
//! spawns), and then uses only the keys of its own role: the agent service
//! signs statements, the witness service (called by the MCP gateway) runs
//! phase 1, refusals and phase 2 against the log service over TCP, and the
//! log service sequences, promises, seals and audits. Requests are JSON
//! lines. The log service can emulate a round-trip time with jitter and
//! packet loss (a lost segment costs a 200 ms retransmission timeout).

use blst::min_sig::Signature;
use rand::Rng;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};
use wdal::audit::{caveats_ok, key_for, unconsumed_results, verify_epoch, verify_one, witness_chain_ok, AuditState};
use wdal::proto::{reason, scope_from, Caveat, Promise, Rcpt, Record, Rej, Stmt};
use wdal::sim::{commit, fresh_rho, promise_ok, Deployment};
use wdal::{aug_msg, tag, H32};

fn hx(b: &[u8]) -> String {
    hex::encode(b)
}
fn unhx(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap_or("")).unwrap_or_default()
}
fn h32(v: &Value) -> H32 {
    unhx(v).try_into().unwrap_or([0u8; 32])
}

/// Deployment and the name -> identifier maps of the configuration.
struct Setup {
    d: Deployment,
    tools: HashMap<String, u16>,
    agents: HashMap<String, u32>,
    witness_of: HashMap<u16, u32>,
    ed_agent: HashMap<u32, wdal::baselines::HcEd>,
    ed_tmax: u32,
}

fn setup(cfg: &Value) -> Setup {
    let tools: Vec<String> = cfg["tools"].as_array().unwrap().iter().map(|x| x.as_str().unwrap().to_string()).collect();
    let agents_cfg = cfg["agents"].as_array().unwrap();
    let t_max = cfg["t_max"].as_u64().unwrap_or(256) as u32;
    let (mut d, ids) = Deployment::new(1, agents_cfg.len() as u32, tools.len() as u32, 7, 5, t_max);
    let tool_id: HashMap<String, u16> = tools.iter().enumerate().map(|(i, t)| (t.clone(), i as u16)).collect();
    if let Some(m) = cfg["tool_desc"].as_object() {
        for (name, hh) in m {
            if let Some(t) = tool_id.get(name) {
                d.dir.tool_desc.insert(*t, h32(hh));
            }
        }
    }
    let mut witness_of = HashMap::new();
    for i in 0..tools.len() {
        d.bind(i as u16, ids.witnesses[i]);
        witness_of.insert(i as u16, ids.witnesses[i]);
    }
    let caveats = |c: &Value| -> Vec<Caveat> {
        c.as_array()
            .map(|a| {
                a.iter()
                    .map(|x| Caveat {
                        tool: tool_id[x["tool"].as_str().unwrap()],
                        arg: x["arg"].as_str().unwrap().into(),
                        allow: x["allow"].as_array().map(|v| v.iter().map(|y| y.to_string()).collect()).unwrap_or_default(),
                        max: x["max"].as_f64(),
                    })
                    .collect()
            })
            .unwrap_or_default()
    };
    let mut agents = HashMap::new();
    let mut roots = HashMap::new();
    for (i, a) in agents_cfg.iter().enumerate() {
        let id = ids.agents[i];
        let ts: Vec<u16> = a["tools"].as_array().unwrap().iter().map(|t| tool_id[t.as_str().unwrap()]).collect();
        let hd = d.delegate_with(ids.principals[0], id, scope_from(&ts), caveats(&a["caveats"]), t_max - 1, [0u8; 32]);
        agents.insert(a["name"].as_str().unwrap().to_string(), id);
        roots.insert(id, hd);
    }
    for s in cfg["subagents"].as_array().cloned().unwrap_or_default() {
        let parent = agents[s["parent"].as_str().unwrap()];
        let (sub, _) = d.spawn_subagent(parent, s["t_max"].as_u64().unwrap_or(t_max as u64) as u32);
        let ts: Vec<u16> = s["tools"].as_array().unwrap().iter().map(|t| tool_id[t.as_str().unwrap()]).collect();
        let hd = d.delegate_with(parent, sub, scope_from(&ts), caveats(&s["caveats"]), t_max - 1, roots[&parent]);
        agents.insert(s["name"].as_str().unwrap().to_string(), sub);
        roots.insert(sub, hd);
    }
    Setup { d, tools: tool_id, agents, witness_of, ed_agent: HashMap::new(), ed_tmax: t_max }
}

fn serve<F: Fn(&Value) -> Value + Send + Sync + 'static>(port: u16, f: F) {
    let l = TcpListener::bind(("127.0.0.1", port)).unwrap();
    println!("serving on {port}");
    std::io::stdout().flush().unwrap();
    let f = Arc::new(f);
    for s in l.incoming() {
        let s = s.unwrap();
        s.set_nodelay(true).unwrap();
        let f = f.clone();
        std::thread::spawn(move || {
            let mut w = s.try_clone().unwrap();
            for line in BufReader::new(s).lines() {
                let Ok(line) = line else { break };
                let req: Value = serde_json::from_str(&line).unwrap_or(json!({}));
                let mut out = serde_json::to_vec(&f(&req)).unwrap();
                out.push(b'\n');
                if w.write_all(&out).is_err() {
                    break;
                }
            }
        });
    }
}

fn rpc(c: &mut (TcpStream, BufReader<TcpStream>), req: &Value) -> Value {
    let mut b = serde_json::to_vec(req).unwrap();
    b.push(b'\n');
    c.0.write_all(&b).unwrap();
    let mut line = String::new();
    c.1.read_line(&mut line).unwrap();
    serde_json::from_str(&line).unwrap()
}

/// Like `rpc`, but gives up when the connection's read timeout expires
/// (the connection is then dropped, so a late answer cannot be misread).
fn rpc_timeout(c: &mut (TcpStream, BufReader<TcpStream>), req: &Value) -> Option<Value> {
    let mut b = serde_json::to_vec(req).unwrap();
    b.push(b'\n');
    c.0.write_all(&b).ok()?;
    let mut line = String::new();
    c.1.read_line(&mut line).ok()?;
    serde_json::from_str(&line).ok()
}

fn connect(addr: &str) -> (TcpStream, BufReader<TcpStream>) {
    let s = TcpStream::connect(addr).unwrap();
    s.set_nodelay(true).unwrap();
    (s.try_clone().unwrap(), BufReader::new(s))
}

fn submit_req(rec: &Record, sigs: &[Signature]) -> Value {
    json!({"op": "submit", "rec": hx(&rec.ser()), "sigs": sigs.iter().map(|s| hx(&s.compress())).collect::<Vec<_>>()})
}

fn promise_of(v: &Value) -> Option<Promise> {
    if v.get("pos").is_none() {
        return None;
    }
    Some(Promise {
        epoch: v["epoch"].as_u64()? as u32,
        pos: v["pos"].as_u64()?,
        leaf: h32(&v["leaf"]),
        sig: Signature::uncompress(&unhx(&v["sig"])).ok()?,
    })
}

fn log_main(cfg: Value, port: u16, rtt_ms: f64, jitter_ms: f64, loss: f64) {
    let st = Arc::new(Mutex::new(setup(&cfg)));
    // an outage window: submissions in it are lost (the server is
    // unreachable); the submitter sees no answer until its timeout
    let outage_until: Arc<Mutex<Option<Instant>>> = Arc::new(Mutex::new(None));
    let ou = outage_until.clone();
    // a censoring log server never answers statements for these tools
    // (an attack used to test the committee relay and Blame case 9)
    let censored: Arc<Mutex<std::collections::HashSet<u16>>> = Arc::new(Mutex::new(Default::default()));
    let cz = censored.clone();
    let tool_ids: HashMap<String, u16> = setup(&cfg).tools.clone();
    // the emulated network: each direction costs rtt/2 plus uniform jitter,
    // and a lost segment costs a retransmission timeout of 200 ms
    let delay = move || {
        let mut r = rand::thread_rng();
        let mut x = rtt_ms / 2.0 + if jitter_ms > 0.0 { r.gen_range(-jitter_ms..jitter_ms) } else { 0.0 };
        if r.gen_bool(loss.clamp(0.0, 1.0)) {
            x += 200.0;
        }
        std::thread::sleep(Duration::from_secs_f64(x.max(0.0) / 1000.0));
    };
    serve(port, move |req| {
        let op = req["op"].as_str().unwrap_or("");
        if op == "outage" {
            *ou.lock().unwrap() = Some(Instant::now() + Duration::from_secs_f64(req["ms"].as_f64().unwrap_or(0.0) / 1000.0));
            return json!({"ok": true});
        }
        if op == "censor" {
            let mut c = cz.lock().unwrap();
            c.clear();
            for t in req["tools"].as_array().into_iter().flatten() {
                if let Some(id) = t.as_str().and_then(|n| tool_ids.get(n)) {
                    c.insert(*id);
                }
            }
            return json!({"ok": true, "censored": c.len()});
        }
        if op == "submit" {
            if let Some(Record::Stmt(m)) = Record::de(&unhx(&req["rec"])) {
                if cz.lock().unwrap().contains(&m.tool) {
                    std::thread::sleep(Duration::from_secs(30));
                    return json!({"error": "silent"});
                }
            }
            let until = *ou.lock().unwrap();
            if let Some(u) = until.filter(|u| Instant::now() < *u) {
                // unreachable: the request is lost and never answered in time
                std::thread::sleep(u - Instant::now() + Duration::from_secs(5));
                return json!({"error": "unavailable"});
            }
            delay();
        }
        let out = {
            let mut s = st.lock().unwrap();
            match op {
                "submit" => {
                    let rec = Record::de(&unhx(&req["rec"]));
                    let sigs: Vec<Signature> = req["sigs"].as_array().unwrap().iter().filter_map(|x| Signature::uncompress(&unhx(x)).ok()).collect();
                    let Setup { d, .. } = &mut *s;
                    match rec.map(|r| d.log.append(r, &sigs, &d.dir)) {
                        Some(Ok(p)) => json!({"epoch": p.epoch, "pos": p.pos, "leaf": hx(&p.leaf), "sig": hx(&p.sig.compress())}),
                        Some(Err(e)) => json!({"error": format!("{e:?}")}),
                        None => json!({"error": "malformed record"}),
                    }
                }
                "seal" => {
                    let cp = s.d.seal();
                    json!({"epoch": cp.cp.epoch, "size": cp.cp.size})
                }
                "audit" => {
                    let mut a = AuditState::default();
                    let mut findings = vec![];
                    let t0 = Instant::now();
                    for (recs, agg, scp) in &s.d.sealed {
                        match verify_epoch(&mut a, &s.d.dir, recs, agg.as_ref(), scp, true) {
                            Ok(rep) => findings.extend(rep.findings.into_iter().map(|(p, f)| json!([p, format!("{f:?}")]))),
                            Err(e) => return json!({"error": format!("{e:?}")}),
                        }
                    }
                    let unc: Vec<Value> = unconsumed_results(&a).into_iter().map(|(p, f)| json!([p, format!("{f:?}")])).collect();
                    let recs: Vec<Value> = s.d.sealed.iter().flat_map(|e| e.0.iter()).map(|r| json!(hx(&r.ser()))).collect();
                    let summ: Vec<Value> = s.d.sealed.iter().flat_map(|e| e.0.iter()).map(rec_summary).collect();
                    json!({"findings": findings, "unconsumed": unc, "audit_ms": t0.elapsed().as_secs_f64() * 1e3,
                           "records": recs.len(), "record_hex": if req["dump"].as_bool() == Some(true) { Value::Array(recs) } else { Value::Null },
                           "summary": if req["dump"].as_bool() == Some(true) { Value::Array(summ) } else { Value::Null },
                           "agents": json!(s.agents), "tools": json!(s.tools)})
                }
                _ => json!({"error": "unknown op"}),
            }
        };
        if op == "submit" {
            delay();
        }
        out
    });
}

fn agent_main(cfg: Value, port: u16) {
    let st = Arc::new(Mutex::new(setup(&cfg)));
    serve(port, move |req| {
        let mut s = st.lock().unwrap();
        match req["op"].as_str().unwrap_or("") {
            // the agent signs a statement for a call
            "stmt" => {
                let (Some(&agent), Some(&tool)) = (s.agents.get(req["agent"].as_str().unwrap_or("")), s.tools.get(req["tool"].as_str().unwrap_or(""))) else {
                    return json!({"error": "unknown agent or tool"});
                };
                let w = s.witness_of[&tool];
                let parents: Vec<H32> = req["parents"].as_array().map(|v| v.iter().map(h32).collect()).unwrap_or_default();
                let reqb = unhx(&req["req"]);
                if let Some(dh) = req.get("h_desc") {
                    s.d.desc_shown.insert(tool, h32(dh));
                }
                let (stmt, sig) = s.d.agent_statement(agent, w, tool, &reqb, parents);
                let rho = s.d.openings[&stmt.hash()];
                json!({"stmt": hx(&stmt.ser()), "sig": hx(&sig.compress()), "rho": hx(&rho), "h": hx(&stmt.hash())})
            }
            // the agent received a result and its receipt
            "received" => {
                let hs = h32(&req["h"]);
                s.d.rcpt_hash.insert(hs, h32(&req["rcpt"]));
                if let Some(a) = req["agent"].as_str() {
                    let id = s.agents[a];
                    s.d.complete(id, hs);
                }
                json!({"ok": true})
            }
            "advance" => {
                s.d.seal();
                json!({"epoch": s.d.epoch()})
            }
            // the principal of an agent signs a revocation of its root
            // delegation (this service holds the principal's key as well)
            "revocation" => {
                let agent = s.agents[req["agent"].as_str().unwrap()];
                let h_dlg = s.d.agents[&agent].h_dlg;
                let dl = s.d.delegs[&h_dlg].clone();
                let r = wdal::proto::Revoke { issuer: dl.issuer, h_dlg, epoch: s.d.epoch() };
                let sig = if let Some(k) = s.d.principals.get(&dl.issuer) { k.sign(tag::REV, &r.ser()) } else { s.d.agents[&dl.issuer].key.sign(tag::REV, &r.ser()) };
                json!({"h_dlg": hx(&h_dlg), "sig": hx(&sig.compress()), "rec": hx(&Record::Revoke(r).ser())})
            }
            // WDAL-Ed: the agent signs its statement with its Ed25519 epoch key
            "estmt" => {
                let agent = s.agents[req["agent"].as_str().unwrap()];
                let tool = s.tools[req["tool"].as_str().unwrap()];
                let w = s.witness_of[&tool];
                let parents: Vec<H32> = req["parents"].as_array().map(|v| v.iter().map(h32).collect()).unwrap_or_default();
                let reqb = unhx(&req["req"]);
                if let Some(dh) = req.get("h_desc") {
                    s.d.desc_shown.insert(tool, h32(dh));
                }
                let stmt = s.d.agent_statement_body(agent, w, tool, &reqb, parents);
                let t = stmt.epoch;
                let t_max = s.ed_tmax;
                let k = s.ed_agent.entry(agent).or_insert_with(|| ed_signer(agent, t_max, 0));
                while k.epoch < t {
                    k.update();
                }
                let sig = k.sign(tag::ACT, &stmt.ser());
                let rho = s.d.openings[&stmt.hash()];
                json!({"stmt": hx(&stmt.ser()), "sig": hx(&sig.to_bytes()), "rho": hx(&rho), "h": hx(&stmt.hash())})
            }
            // the agent signs a statement with a static Ed25519 key, for
            // the gateway-plus-transparency-log baseline
            "tstmt" => {
                use ed25519_dalek::Signer;
                let agent = s.agents[req["agent"].as_str().unwrap()];
                let tool = s.tools[req["tool"].as_str().unwrap()];
                let w = s.witness_of[&tool];
                let parents: Vec<H32> = req["parents"].as_array().map(|v| v.iter().map(h32).collect()).unwrap_or_default();
                let reqb = unhx(&req["req"]);
                let stmt = s.d.agent_statement_body(agent, w, tool, &reqb, parents);
                let sig = ed_key(b"agent", agent).sign(&stmt.ser());
                let rho = s.d.openings[&stmt.hash()];
                json!({"stmt": hx(&stmt.ser()), "sig": hx(&sig.to_bytes()), "rho": hx(&rho), "h": hx(&stmt.hash())})
            }
            _ => json!({"error": "unknown op"}),
        }
    });
}

/// Deterministic static Ed25519 keys for the transparency-log baseline.
fn ed_key(role: &[u8], id: u32) -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&wdal::h(&[b"tlog-baseline", role, &id.to_le_bytes()]))
}

/// Transparency-log baseline: a transparency log with the semantics of Rekor v1
/// (each entry is integrated at once and the submitter receives a signed
/// entry timestamp naming its index) or, with `batch_ms` > 0, of a Static
/// CT API log (entries are sequenced in batches, and the response waits for
/// the batch). The log key is static; tree heads are signed on demand.
fn tlog_main(port: u16, batch_ms: u64, rtt_ms: f64) {
    use ed25519_dalek::{Signer, Verifier};
    struct T {
        entries: Vec<Vec<u8>>,
        leaves: Vec<H32>,
        seq: u64,
    }
    let st = Arc::new((Mutex::new(T { entries: vec![], leaves: vec![], seq: 0 }), std::sync::Condvar::new()));
    let lk = ed_key(b"log", 0);
    if batch_ms > 0 {
        // sequencer: integrates the pool every batch_ms
        let st2 = st.clone();
        std::thread::spawn(move || loop {
            std::thread::sleep(Duration::from_millis(batch_ms));
            let (m, cv) = &*st2;
            let mut t = m.lock().unwrap();
            t.seq = t.entries.len() as u64;
            cv.notify_all();
        });
    }
    serve(port, move |req| {
        let half = || std::thread::sleep(Duration::from_secs_f64(rtt_ms / 2000.0));
        match req["op"].as_str().unwrap_or("") {
            "add" => {
                half();
                let e = unhx(&req["entry"]);
                let (m, cv) = &*st;
                let mut t = m.lock().unwrap();
                let idx = t.entries.len() as u64;
                let leaf = wdal::merkle::leaf_hash(&e);
                t.entries.push(e);
                t.leaves.push(leaf);
                if batch_ms > 0 {
                    while t.seq <= idx {
                        t = cv.wait(t).unwrap();
                    }
                }
                drop(t);
                let time = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
                let mut body = idx.to_le_bytes().to_vec();
                body.extend_from_slice(&leaf);
                body.extend_from_slice(&time.to_le_bytes());
                let set = lk.sign(&body);
                half();
                json!({"index": idx, "time": time, "leaf": hx(&leaf), "set": hx(&set.to_bytes())})
            }
            "audit" => {
                // an auditor downloads every entry, checks the agent's and the
                // gateway's signatures and recomputes the signed tree head
                let (m, _) = &*st;
                let t = m.lock().unwrap();
                let t0 = Instant::now();
                let mut bad = 0usize;
                let mut bytes = 0usize;
                for e in &t.entries {
                    bytes += e.len() + 64 + 16; // stored entry with its SET, index and time
                    let (kind, rest) = (e[0], &e[1..]);
                    let n = rest.len() - 64;
                    let sig = ed25519_dalek::Signature::from_bytes(rest[n..].try_into().unwrap());
                    let ok = match kind {
                        0 => Stmt::de(&rest[..n]).is_some_and(|s| ed_key(b"agent", s.agent).verifying_key().verify(&rest[..n], &sig).is_ok()),
                        3 => Rcpt::de(&rest[..n]).is_some_and(|r| ed_key(b"witness", r.witness).verifying_key().verify(&rest[..n], &sig).is_ok()),
                        _ => false,
                    };
                    bad += usize::from(!ok);
                }
                let root = wdal::merkle::mth(&t.leaves);
                let mut sth = (t.leaves.len() as u64).to_le_bytes().to_vec();
                sth.extend_from_slice(&root);
                let s = lk.sign(&sth);
                let ok = lk.verifying_key().verify(&sth, &s).is_ok();
                json!({"entries": t.entries.len(), "bad": bad, "sth_ok": ok, "audit_ms": t0.elapsed().as_secs_f64() * 1e3, "bytes": bytes})
            }
            _ => json!({"error": "unknown op"}),
        }
    });
}

/// Baseline gateway witness: checks the agent's Ed25519 signature, the
/// opening, the delegation and caveats of the configuration (as a policy,
/// without logging refusals), submits the statement with the agent's
/// signature to the transparency log, waits for the signed entry
/// timestamp and verifies it, and only then lets the call execute; the
/// receipt, signed with the gateway's static key, is submitted afterwards.
fn twitness_main(cfg: Value, port: u16, log_addr: String) {
    use ed25519_dalek::{Signer, Verifier};
    let st = Arc::new(Mutex::new(setup(&cfg)));
    let pending: Arc<Mutex<HashMap<H32, Stmt>>> = Arc::new(Mutex::new(HashMap::new()));
    let (tx, rx) = mpsc::channel::<Value>();
    let la = log_addr.clone();
    std::thread::spawn(move || {
        let mut c = connect(&la);
        for r in rx {
            rpc(&mut c, &r);
        }
    });
    let tx = Mutex::new(tx);
    let conns: Arc<Mutex<Vec<(TcpStream, BufReader<TcpStream>)>>> = Arc::new(Mutex::new(vec![]));
    let lvk = ed_key(b"log", 0).verifying_key();
    serve(port, move |req| match req["op"].as_str().unwrap_or("") {
        "begin" => {
            let b = unhx(&req["stmt"]);
            let Some(stmt) = Stmt::de(&b) else { return json!({"error": "bad statement"}) };
            let sb = unhx(&req["sig"]);
            let Ok(sig) = <[u8; 64]>::try_from(sb.as_slice()) else { return json!({"error": "bad signature"}) };
            if ed_key(b"agent", stmt.agent).verifying_key().verify(&b, &ed25519_dalek::Signature::from_bytes(&sig)).is_err() {
                return json!({"error": "invalid agent signature"});
            }
            let reqb = unhx(&req["req"]);
            if stmt.h_req != commit(b"REQ", &reqb, &h32(&req["rho"])) {
                return json!({"error": "request does not open the commitment"});
            }
            {
                let s = st.lock().unwrap();
                let d = &s.d;
                if witness_chain_ok(&d.delegs, &d.dir.principals, &stmt.h_dlg, stmt.agent, stmt.tool, stmt.epoch).is_none()
                    || !caveats_ok(&d.delegs, &stmt.h_dlg, stmt.tool, &reqb)
                {
                    return json!({"refused": 1});
                }
            }
            let mut e = vec![0u8];
            e.extend_from_slice(&b);
            e.extend_from_slice(&sig);
            let mut c = conns.lock().unwrap().pop().unwrap_or_else(|| connect(&log_addr));
            let resp = rpc(&mut c, &json!({"op": "add", "entry": hx(&e)}));
            conns.lock().unwrap().push(c);
            let mut body = resp["index"].as_u64().unwrap_or(0).to_le_bytes().to_vec();
            body.extend_from_slice(&unhx(&resp["leaf"]));
            body.extend_from_slice(&resp["time"].as_u64().unwrap_or(0).to_le_bytes());
            let set = unhx(&resp["set"]);
            let ok = <[u8; 64]>::try_from(set.as_slice()).map(|x| lvk.verify(&body, &ed25519_dalek::Signature::from_bytes(&x)).is_ok()).unwrap_or(false);
            if !ok || unhx(&resp["leaf"]) != wdal::merkle::leaf_hash(&e) {
                return json!({"error": "invalid entry timestamp"});
            }
            pending.lock().unwrap().insert(stmt.hash(), stmt.clone());
            json!({"h": hx(&stmt.hash()), "pos": resp["index"]})
        }
        "finish" => {
            let hs = h32(&req["h"]);
            let Some(stmt) = pending.lock().unwrap().remove(&hs) else { return json!({"error": "unknown statement"}) };
            let rc = Rcpt { witness: stmt.witness, h_stmt: hs, h_res: commit(b"RES", &unhx(&req["res"]), &fresh_rho()), epoch: 0 };
            let sig = ed_key(b"witness", stmt.witness).sign(&rc.ser());
            let mut e = vec![3u8];
            e.extend_from_slice(&rc.ser());
            e.extend_from_slice(&sig.to_bytes());
            tx.lock().unwrap().send(json!({"op": "add", "entry": hx(&e)})).unwrap();
            json!({"rcpt": hx(&rc.hash())})
        }
        _ => json!({"error": "unknown op"}),
    });
}


/// A committee member's relay (Blame case 9): it forwards a submission to the
/// log server and passes back any answer; if none arrives within 2*Delta it
/// signs a timeout statement on the record hash and the current epoch.
fn member_main(cfg: Value, port: u16, log_addr: String, idx: usize) {
    let st = Arc::new(Mutex::new(setup(&cfg)));
    let delta_ms: u64 = std::env::var("WDAL_DELTA_MS").ok().and_then(|x| x.parse().ok()).unwrap_or(250);
    serve(port, move |req| match req["op"].as_str().unwrap_or("") {
        "relay" => {
            let Some(rec) = Record::de(&unhx(&req["rec"])) else { return json!({"error": "malformed record"}) };
            let h = match &rec {
                Record::Stmt(m) => m.hash(),
                other => other.leaf(),
            };
            let mut c = connect(&log_addr);
            c.0.set_read_timeout(Some(Duration::from_millis(2 * delta_ms))).unwrap();
            if let Some(resp) = rpc_timeout(&mut c, &json!({"op": "submit", "rec": req["rec"], "sigs": req["sigs"]})) {
                return json!({"answer": resp});
            }
            let s = st.lock().unwrap();
            let t = s.d.epoch();
            let k = &s.d.committee.members[idx];
            let sig = k.sign(tag::TMO, &wdal::blame::timeout_body(&h, t));
            json!({"tmo": [s.d.dir.committee[idx], k.epoch, hx(&sig.compress())], "epoch": t})
        }
        "advance" => {
            let mut s = st.lock().unwrap();
            s.d.seal();
            json!({"epoch": s.d.epoch()})
        }
        _ => json!({"error": "unknown op"}),
    });
}

fn witness_main(cfg: Value, port: u16, log_addr: String) {
    let st = Arc::new(Mutex::new(setup(&cfg)));
    // revocations pushed directly by issuers (delegation hashes)
    let pushed: Arc<Mutex<std::collections::HashSet<H32>>> = Arc::new(Mutex::new(Default::default()));
    // how long the witness waits for a promise before failing closed
    let timeout_ms: u64 = std::env::var("WDAL_PROMISE_TIMEOUT_MS").ok().and_then(|x| x.parse().ok()).unwrap_or(1000);
    // committee members for the censorship relay (empty: fail closed only)
    let members: Vec<String> = std::env::var("WDAL_MEMBERS").ok().map(|x| x.split(',').map(|y| y.to_string()).filter(|y| !y.is_empty()).collect()).unwrap_or_default();
    let delta_ms: u64 = std::env::var("WDAL_DELTA_MS").ok().and_then(|x| x.parse().ok()).unwrap_or(250);
    let pending: Arc<Mutex<HashMap<H32, Stmt>>> = Arc::new(Mutex::new(HashMap::new()));
    // phase 2 runs off the critical path on its own connection
    let (tx, rx) = mpsc::channel::<Value>();
    let la = log_addr.clone();
    let counts = Arc::new((std::sync::atomic::AtomicUsize::new(0), std::sync::atomic::AtomicUsize::new(0)));
    let c2 = counts.clone();
    std::thread::spawn(move || {
        let mut c = connect(&la);
        for r in rx {
            let resp = rpc(&mut c, &r);
            if resp.get("error").is_some() {
                eprintln!("receipt rejected: {resp}");
            }
            c2.1.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    });
    let tx = Mutex::new(tx);
    let conns: Arc<Mutex<Vec<(TcpStream, BufReader<TcpStream>)>>> = Arc::new(Mutex::new(vec![]));
    serve(port, move |req| {
        let get_conn = || {
            let c = conns.lock().unwrap().pop().unwrap_or_else(|| connect(&log_addr));
            c.0.set_read_timeout(Some(Duration::from_millis(timeout_ms))).unwrap();
            c
        };
        match req["op"].as_str().unwrap_or("") {
            // an issuer pushes a signed revocation; the witness checks the
            // signature and enforces it from now on (the issuer also submits
            // it to the log, which may or may not include it)
            "revoke" => {
                let s = st.lock().unwrap();
                let h_dlg = h32(&req["h_dlg"]);
                let Some(dl) = s.d.delegs.get(&h_dlg) else { return json!({"error": "unknown delegation"}) };
                let r = wdal::proto::Revoke { issuer: dl.issuer, h_dlg, epoch: s.d.epoch() };
                let Ok(sig) = Signature::uncompress(&unhx(&req["sig"])) else { return json!({"error": "bad signature"}) };
                let Some((rt, p)) = key_for(&s.d.dir, s.d.log.state(), r.issuer, r.epoch) else { return json!({"error": "unknown issuer"}) };
                if !verify_one(&p.epk(r.epoch), &aug_msg(tag::REV, &rt, r.epoch, &r.ser()), &sig) {
                    return json!({"error": "invalid revocation"});
                }
                pushed.lock().unwrap().insert(h_dlg);
                json!({"ok": true})
            }
            // phase 1: checks, acceptance or refusal, promise
            "begin" => {
                let Some(mut stmt) = Stmt::de(&unhx(&req["stmt"])) else { return json!({"error": "bad statement"}) };
                // data-flow edges computed by the gateway from its own results
                stmt.wedges = req["wedges"].as_array().map(|v| v.iter().map(h32).collect()).unwrap_or_default();
                let Ok(sig_a) = Signature::uncompress(&unhx(&req["sig"])) else { return json!({"error": "bad signature"}) };
                let reqb = unhx(&req["req"]);
                let rho = h32(&req["rho"]);
                let (rec, sigs, refused, lpk, lrt) = {
                    let s = st.lock().unwrap();
                    let d = &s.d;
                    // a witness signs edges only to its own statements: the gateway
                    // process serves several witness identities (one per tool)
                    stmt.wedges.retain(|e| matches!(d.log.state().stmt_pos.get(e), Some((_, _, w, _)) if *w == stmt.witness));
                    let Some((rt, p)) = key_for(&d.dir, d.log.state(), stmt.agent, stmt.epoch) else { return json!({"error": "unknown agent"}) };
                    if !verify_one(&p.epk(stmt.epoch), &aug_msg(tag::ACT, &rt, stmt.epoch, &stmt.ser()), &sig_a) {
                        return json!({"error": "invalid agent signature"});
                    }
                    if stmt.h_req != commit(b"REQ", &reqb, &rho) {
                        return json!({"error": "request does not open the commitment"});
                    }
                    let w = stmt.witness;
                    let rsn = if witness_chain_ok(&d.delegs, &d.dir.principals, &stmt.h_dlg, stmt.agent, stmt.tool, stmt.epoch).is_none() {
                        Some(reason::SCOPE)
                    } else if !caveats_ok(&d.delegs, &stmt.h_dlg, stmt.tool, &reqb) {
                        Some(reason::CAVEAT)
                    } else if {
                        let pr = pushed.lock().unwrap();
                        let mut h = stmt.h_dlg;
                        let mut hit = false;
                        while let Some(dl) = d.delegs.get(&h) {
                            if pr.contains(&h) {
                                hit = true;
                                break;
                            }
                            h = dl.parent;
                        }
                        hit
                    } {
                        Some(reason::REVOKED)
                    } else {
                        None
                    };
                    let hs = stmt.hash();
                    let lp = &d.dir.parties[&d.dir.log_server];
                    let (lpk, lrt) = (lp.epks[stmt.epoch as usize], lp.rt);
                    match rsn {
                        Some(r) => {
                            let sr = d.witnesses[&w].sign(tag::REJ, &Rej::body(&hs, r));
                            let mut st2 = stmt.clone();
                            st2.wedges.clear();
                            (Record::Rej(Rej { stmt: st2, reason: r }), vec![sig_a, sr], Some(r), lpk, lrt)
                        }
                        None => {
                            let acc = d.witnesses[&w].sign(tag::ACC, &stmt.acc_msg());
                            (Record::Stmt(stmt.clone()), vec![sig_a, acc], None, lpk, lrt)
                        }
                    }
                };
                let mut c = get_conn();
                let t_relay = Instant::now();
                let resp = match rpc_timeout(&mut c, &submit_req(&rec, &sigs)) {
                    Some(r) => {
                        conns.lock().unwrap().push(c);
                        r
                    }
                    None if members.is_empty() => {
                        // no promise in time: fail closed, do not execute
                        return json!({"error": "log unavailable", "fail_closed": true});
                    }
                    None => {
                        // relay through the committee (Blame case 9)
                        let t_relay = Instant::now();
                        let msg = submit_req(&rec, &sigs);
                        let handles: Vec<_> = members
                            .iter()
                            .map(|m| {
                                let m = m.clone();
                                let msg = json!({"op": "relay", "rec": msg["rec"], "sigs": msg["sigs"]});
                                std::thread::spawn(move || {
                                    let mut c = connect(&m);
                                    c.0.set_read_timeout(Some(Duration::from_millis(4 * delta_ms))).unwrap();
                                    rpc_timeout(&mut c, &msg)
                                })
                            })
                            .collect();
                        let outs: Vec<Value> = handles.into_iter().filter_map(|h| h.join().ok().flatten()).collect();
                        if let Some(a) = outs.iter().find_map(|o| o.get("answer").filter(|a| a.get("pos").is_some()).cloned()) {
                            a
                        } else {
                            let hs = stmt.hash();
                            let ep = outs.iter().find_map(|o| o["epoch"].as_u64()).unwrap_or(0) as u32;
                            let tmos: Vec<(u32, u32, Signature)> = outs
                                .iter()
                                .filter_map(|o| {
                                    let t = o.get("tmo")?.as_array()?;
                                    Some((t[0].as_u64()? as u32, t[1].as_u64()? as u32, Signature::uncompress(&unhx(&t[2])).ok()?))
                                })
                                .collect();
                            let n = tmos.len();
                            let culprits = {
                                let s = st.lock().unwrap();
                                wdal::blame::blame(&s.d.dir, &wdal::blame::Evidence::Censorship { h: hs, epoch: ep, tmos })
                            };
                            let ms = t_relay.elapsed().as_secs_f64() * 1e3;
                            eprintln!("CASE9 {}", json!({"timeouts": n, "culprits": format!("{culprits:?}"), "evidence_ms": ms}));
                            return json!({"error": "censored", "fail_closed": true, "case9": format!("{culprits:?}"), "evidence_ms": ms});
                        }
                    }
                };
                let _ = t_relay;
                let Some(p) = promise_of(&resp) else { return json!({"error": "no promise", "log": resp}) };
                // verify the promise individually before executing
                if !promise_ok(&lpk, &lrt, &p) || p.leaf != rec.leaf() {
                    return json!({"error": "invalid promise"});
                }
                if let Some(r) = refused {
                    return json!({"refused": r, "pos": p.pos});
                }
                pending.lock().unwrap().insert(stmt.hash(), stmt.clone());
                json!({"h": hx(&stmt.hash()), "pos": p.pos})
            }
            // phase 2: receipt after execution; returned at once, logged in the background
            "finish" => {
                let hs = h32(&req["h"]);
                let Some(stmt) = pending.lock().unwrap().remove(&hs) else { return json!({"error": "unknown statement"}) };
                let s = st.lock().unwrap();
                let res = unhx(&req["res"]);
                let rc = Rcpt { witness: stmt.witness, h_stmt: hs, h_res: commit(b"RES", &res, &fresh_rho()), epoch: s.d.epoch() };
                let sw = s.d.witnesses[&stmt.witness].sign(tag::RCP, &rc.ser());
                let r = submit_req(&Record::Rcpt(rc.clone()), &[sw]);
                counts.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                tx.lock().unwrap().send(r).unwrap();
                json!({"rcpt": hx(&rc.hash())})
            }
            // wait until every receipt has been logged (before a seal)
            "flush" => {
                use std::sync::atomic::Ordering::SeqCst;
                while counts.1.load(SeqCst) < counts.0.load(SeqCst) {
                    std::thread::sleep(Duration::from_millis(1));
                }
                json!({"ok": true})
            }
            "advance" => {
                let mut s = st.lock().unwrap();
                s.d.seal();
                json!({"epoch": s.d.epoch()})
            }
            _ => json!({"error": "unknown op"}),
        }
    });
}


// ---------------------------------------------------------------------
// WDAL-Ed: the same roles, records, checks and two-phase protocol with
// forward-secure Ed25519 epoch keys (hash-chained seeds whose epoch public
// keys are committed in a Merkle tree, baselines::HcEd) and no
// aggregation. Used to compare the protocol end to end with the
// gateway-plus-transparency-log baseline on the same signature scheme.
// ---------------------------------------------------------------------

struct EdKeys {
    pubs: HashMap<u32, wdal::baselines::HcEdPub>,
    t_max: u32,
}

impl EdKeys {
    fn new(ids: impl Iterator<Item = u32>, t_max: u32) -> Self {
        let pubs = ids.map(|i| (i, wdal::baselines::hced_register(i, t_max).1)).collect();
        EdKeys { pubs, t_max }
    }
    /// Epoch key of a party, checked against its commitment (as an auditor
    /// or a counterparty does once per party and epoch).
    fn epk(&self, id: u32, t: u32) -> Option<(ed25519_dalek::VerifyingKey, H32)> {
        let p = self.pubs.get(&id)?;
        let (vk, path) = p.epk_with_path(t);
        wdal::merkle::verify_inclusion(t as u64, self.t_max as u64, &wdal::merkle::leaf_hash(vk.as_bytes()), &path, &p.rt).then_some((vk, p.rt))
    }
    fn verify(&self, id: u32, t: u32, tg: &[u8; 3], body: &[u8], sig: &[u8]) -> bool {
        use ed25519_dalek::Verifier;
        let Ok(sb) = <[u8; 64]>::try_from(sig) else { return false };
        let Some((vk, rt)) = self.epk(id, t) else { return false };
        vk.verify(&aug_msg(tg, &rt, t, body), &ed25519_dalek::Signature::from_bytes(&sb)).is_ok()
    }
}

/// A signer that holds one party's current Ed25519 epoch key.
fn ed_signer(id: u32, t_max: u32, t: u32) -> wdal::baselines::HcEd {
    let mut k = wdal::baselines::hced_register(id, t_max).0;
    while k.epoch < t {
        k.update();
    }
    k
}

fn all_ids(s: &Setup) -> Vec<u32> {
    let mut v: Vec<u32> = s.agents.values().copied().collect();
    v.extend(s.witness_of.values().copied());
    v.push(s.d.dir.log_server);
    v.sort();
    v.dedup();
    v
}

fn edlog_main(cfg: Value, port: u16, rtt_ms: f64, jitter_ms: f64, loss: f64) {
    let s0 = setup(&cfg);
    let t_max = cfg["t_max"].as_u64().unwrap_or(256) as u32;
    let keys = EdKeys::new(all_ids(&s0).into_iter(), t_max);
    let lid = s0.d.dir.log_server;
    struct L {
        s: Setup,
        st: wdal::audit::AuditState,
        t: u32,
        signer: wdal::baselines::HcEd,
        issued: HashMap<H32, (u64, Vec<u8>)>,
        sigs_kept: usize,
        found: Vec<Value>,
    }
    // start from the records the deployment logged at setup (delegations,
    // key records), exactly as the HC-BLS log server does
    let st0 = s0.d.log.state().clone();
    let t0 = s0.d.epoch();
    let state = Arc::new(Mutex::new(L { s: s0, st: st0, t: t0, signer: ed_signer(lid, t_max, t0), issued: HashMap::new(), sigs_kept: 0, found: vec![] }));
    let delay = move || {
        let mut r = rand::thread_rng();
        let mut x = rtt_ms / 2.0 + if jitter_ms > 0.0 { r.gen_range(-jitter_ms..jitter_ms) } else { 0.0 };
        if r.gen_bool(loss.clamp(0.0, 1.0)) {
            x += 200.0;
        }
        std::thread::sleep(Duration::from_secs_f64(x.max(0.0) / 1000.0));
    };
    serve(port, move |req| {
        let op = req["op"].as_str().unwrap_or("");
        if op == "submit" {
            delay();
        }
        let out = {
            let mut g = state.lock().unwrap();
            match op {
                "submit" => {
                    let Some(rec) = Record::de(&unhx(&req["rec"])) else { return json!({"error": "malformed record"}) };
                    let sigs: Vec<Vec<u8>> = req["sigs"].as_array().unwrap().iter().map(unhx).collect();
                    let leaf = rec.leaf();
                    if let Some((pos, sig)) = g.issued.get(&leaf) {
                        json!({"epoch": g.t, "pos": pos, "leaf": hx(&leaf), "sig": hx(sig)})
                    } else {
                        let t = g.t;
                        let L { s, st, .. } = &mut *g;
                        if let Err(e) = wdal::audit::check_record_hard(st, &s.d.dir, &rec, t) {
                            json!({"error": format!("{e:?}")})
                        } else {
                            let parts = rec.signed_parts();
                            let ok = parts.len() == sigs.len() && parts.iter().zip(&sigs).all(|((who, tg, body), sg)| keys.verify(*who, t, tg, body, sg));
                            if !ok {
                                json!({"error": "Signature"})
                            } else {
                                let fd = wdal::audit::findings(st, &s.d.dir, &rec, t);
                                let pos = st.frontier.size;
                                wdal::audit::apply_record(st, &rec, pos, &fd);
                                let rf = wdal::audit::result_findings(st, &rec, pos);
                                let mut fv: Vec<Value> = fd.iter().map(|f| json!([pos, format!("{f:?}")])).collect();
                                fv.extend(rf.into_iter().map(|(p, f)| json!([p, format!("{f:?}")])));
                                g.found.extend(fv);
                                let sig = g.signer.sign(tag::PRM, &Promise::body(t, pos, &leaf)).to_bytes().to_vec();
                                g.sigs_kept += sigs.len();
                                g.issued.insert(leaf, (pos, sig.clone()));
                                json!({"epoch": t, "pos": pos, "leaf": hx(&leaf), "sig": hx(&sig)})
                            }
                        }
                    }
                }
                "seal" => {
                    // the checkpoint is signed by the log server; committee
                    // cosigning is off the critical path and not emulated here
                    g.t += 1;
                    let t = g.t;
                    while g.signer.epoch < t {
                        g.signer.update();
                    }
                    json!({"epoch": t, "size": g.st.frontier.size, "sigs_kept": g.sigs_kept})
                }
                // findings computed incrementally by the log server's checks
                "audit" => json!({"findings": g.found, "unconsumed": [], "audit_ms": 0.0, "records": g.st.frontier.size}),
                _ => json!({"error": "unknown op"}),
            }
        };
        if op == "submit" {
            delay();
        }
        out
    });
}

fn edwitness_main(cfg: Value, port: u16, log_addr: String) {
    let s0 = setup(&cfg);
    let t_max = cfg["t_max"].as_u64().unwrap_or(256) as u32;
    let keys = Arc::new(EdKeys::new(all_ids(&s0).into_iter(), t_max));
    let lid = s0.d.dir.log_server;
    let wids: Vec<u32> = s0.witness_of.values().copied().collect();
    let t0 = s0.d.epoch();
    let signers: Arc<Mutex<HashMap<u32, wdal::baselines::HcEd>>> = Arc::new(Mutex::new(wids.iter().map(|w| (*w, ed_signer(*w, t_max, t0))).collect()));
    let st = Arc::new(Mutex::new(s0));
    let epoch = Arc::new(Mutex::new(t0));
    let pending: Arc<Mutex<HashMap<H32, Stmt>>> = Arc::new(Mutex::new(HashMap::new()));
    let (tx, rx) = mpsc::channel::<Value>();
    let la = log_addr.clone();
    let counts = Arc::new((std::sync::atomic::AtomicUsize::new(0), std::sync::atomic::AtomicUsize::new(0)));
    let c2 = counts.clone();
    std::thread::spawn(move || {
        let mut c = connect(&la);
        for r in rx {
            let resp = rpc(&mut c, &r);
            if resp.get("error").is_some() {
                eprintln!("receipt rejected: {resp}");
            }
            c2.1.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    });
    let tx = Mutex::new(tx);
    let conns: Arc<Mutex<Vec<(TcpStream, BufReader<TcpStream>)>>> = Arc::new(Mutex::new(vec![]));
    serve(port, move |req| {
        match req["op"].as_str().unwrap_or("") {
            "begin" => {
                let Some(mut stmt) = Stmt::de(&unhx(&req["stmt"])) else { return json!({"error": "bad statement"}) };
                stmt.wedges.clear();
                let sig_a = unhx(&req["sig"]);
                let reqb = unhx(&req["req"]);
                let rho = h32(&req["rho"]);
                let t = *epoch.lock().unwrap();
                if !keys.verify(stmt.agent, stmt.epoch, tag::ACT, &stmt.ser(), &sig_a) {
                    return json!({"error": "invalid agent signature"});
                }
                if stmt.h_req != commit(b"REQ", &reqb, &rho) {
                    return json!({"error": "request does not open the commitment"});
                }
                let (rec, sigs, refused) = {
                    let s = st.lock().unwrap();
                    let d = &s.d;
                    let rsn = if witness_chain_ok(&d.delegs, &d.dir.principals, &stmt.h_dlg, stmt.agent, stmt.tool, stmt.epoch).is_none() {
                        Some(reason::SCOPE)
                    } else if !caveats_ok(&d.delegs, &stmt.h_dlg, stmt.tool, &reqb) {
                        Some(reason::CAVEAT)
                    } else {
                        None
                    };
                    let sg = signers.lock().unwrap();
                    let wk = &sg[&stmt.witness];
                    let hs = stmt.hash();
                    match rsn {
                        Some(r) => (Record::Rej(Rej { stmt: stmt.clone(), reason: r }), vec![sig_a.clone(), wk.sign(tag::REJ, &Rej::body(&hs, r)).to_bytes().to_vec()], Some(r)),
                        None => (Record::Stmt(stmt.clone()), vec![sig_a.clone(), wk.sign(tag::ACC, &stmt.acc_msg()).to_bytes().to_vec()], None),
                    }
                };
                let mut c = conns.lock().unwrap().pop().unwrap_or_else(|| connect(&log_addr));
                let resp = rpc(&mut c, &json!({"op": "submit", "rec": hx(&rec.ser()), "sigs": sigs.iter().map(|x| hx(x)).collect::<Vec<_>>()}));
                conns.lock().unwrap().push(c);
                let (Some(pos), Some(pe)) = (resp["pos"].as_u64(), resp["epoch"].as_u64()) else { return json!({"error": "no promise", "log": resp}) };
                let leaf = h32(&resp["leaf"]);
                // verify the promise individually before executing
                if leaf != rec.leaf() || pe as u32 != t || !keys.verify(lid, t, tag::PRM, &Promise::body(t, pos, &leaf), &unhx(&resp["sig"])) {
                    return json!({"error": "invalid promise"});
                }
                if let Some(r) = refused {
                    return json!({"refused": r, "pos": pos});
                }
                pending.lock().unwrap().insert(stmt.hash(), stmt.clone());
                json!({"h": hx(&stmt.hash()), "pos": pos})
            }
            "finish" => {
                let hs = h32(&req["h"]);
                let Some(stmt) = pending.lock().unwrap().remove(&hs) else { return json!({"error": "unknown statement"}) };
                let t = *epoch.lock().unwrap();
                let rc = Rcpt { witness: stmt.witness, h_stmt: hs, h_res: commit(b"RES", &unhx(&req["res"]), &fresh_rho()), epoch: t };
                let sw = signers.lock().unwrap()[&stmt.witness].sign(tag::RCP, &rc.ser()).to_bytes().to_vec();
                counts.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                tx.lock().unwrap().send(json!({"op": "submit", "rec": hx(&Record::Rcpt(rc.clone()).ser()), "sigs": [hx(&sw)]})).unwrap();
                json!({"rcpt": hx(&rc.hash())})
            }
            "flush" => {
                use std::sync::atomic::Ordering::SeqCst;
                while counts.1.load(SeqCst) < counts.0.load(SeqCst) {
                    std::thread::sleep(Duration::from_millis(1));
                }
                json!({"ok": true})
            }
            "advance" => {
                let mut e = epoch.lock().unwrap();
                *e += 1;
                for k in signers.lock().unwrap().values_mut() {
                    k.update();
                }
                st.lock().unwrap().d.seal();
                json!({"epoch": *e})
            }
            _ => json!({"error": "unknown op"}),
        }
    });
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let cfg: Value = serde_json::from_str(&std::fs::read_to_string(&a[2]).unwrap()).unwrap();
    let port: u16 = a[3].parse().unwrap();
    match a[1].as_str() {
        "log" => log_main(
            cfg,
            port,
            a.get(4).map(|x| x.parse().unwrap()).unwrap_or(0.0),
            a.get(5).map(|x| x.parse().unwrap()).unwrap_or(0.0),
            a.get(6).map(|x| x.parse().unwrap()).unwrap_or(0.0),
        ),
        "agent" => agent_main(cfg, port),
        "witness" => witness_main(cfg, port, a[4].clone()),
        // member <config> <port> <log addr> <index>
        "member" => member_main(cfg, port, a[4].clone(), a[5].parse().unwrap()),
        // tlog <config> <port> [batch_ms rtt_ms]
        "tlog" => tlog_main(port, a.get(4).map(|x| x.parse().unwrap()).unwrap_or(0), a.get(5).map(|x| x.parse().unwrap()).unwrap_or(0.0)),
        "twitness" => twitness_main(cfg, port, a[4].clone()),
        // WDAL-Ed roles (Ed25519 epoch keys, no aggregation)
        "edlog" => edlog_main(
            cfg,
            port,
            a.get(4).map(|x| x.parse().unwrap()).unwrap_or(0.0),
            a.get(5).map(|x| x.parse().unwrap()).unwrap_or(0.0),
            a.get(6).map(|x| x.parse().unwrap()).unwrap_or(0.0),
        ),
        "edwitness" => edwitness_main(cfg, port, a[4].clone()),
        _ => panic!("role"),
    }
}

/// Human-readable summary of a record, for figures of the record DAG.
fn rec_summary(r: &Record) -> Value {
    let st = |x: &Stmt| json!({"agent": x.agent, "witness": x.witness, "ctr": x.ctr, "tool": x.tool, "h": hx(&x.hash()),
        "prev": hx(&x.prev), "parents": x.parents.iter().map(|p| hx(&p.stmt)).collect::<Vec<_>>(),
        "wedges": x.wedges.iter().map(|e| hx(e)).collect::<Vec<_>>(), "co": x.co});
    match r {
        Record::Stmt(x) => json!({"kind": "stmt", "s": st(x)}),
        Record::Rej(x) => json!({"kind": "rej", "reason": x.reason, "s": st(&x.stmt)}),
        Record::Rcpt(x) => json!({"kind": "rcpt", "witness": x.witness, "h_stmt": hx(&x.h_stmt)}),
        Record::Deleg(x) => json!({"kind": "dlg", "issuer": x.issuer, "subject": x.subject, "caveats": x.caveats.len(), "h": hx(&x.hash())}),
        Record::Revoke(x) => json!({"kind": "rev", "issuer": x.issuer}),
        Record::Key(x) => json!({"kind": "key", "party": x.party, "issuer": x.issuer}),
    }
}
