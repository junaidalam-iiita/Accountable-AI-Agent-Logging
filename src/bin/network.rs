//! Executor (witness) latency over an emulated network. The log server
//! runs as a TCP server; a witness processes actions over a TCP
//! connection, waiting for the statement's promise before execution
//! (phase 1) and sending the receipt afterwards (phase 2, off the critical
//! path). A round-trip time is emulated by delaying each request and each
//! response by half of it at the server, since traffic shaping is not
//! available on the measurement machine.
//!
//! Reported per action: the time the witness adds to the tool call (from
//! receiving the agent's request until the result could be returned), with
//! execution itself taken as zero.
//!
//! Optionally each direction gets uniform jitter of +-jitter_ms and a
//! segment is lost with probability `loss`, costing a 200 ms retransmission
//! timeout (Linux's minimum RTO); the output then also holds the samples.
//!
//! usage: network <actions> <rtt_ms,...> [jitter_ms loss out.json]

use blst::min_sig::Signature;
use serde_json::json;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::{Duration, Instant};
use wdal::audit::{verify_one, witness_chain_ok};
use wdal::proto::{scope_from, Rcpt, Record};
use wdal::sim::{commit, fresh_rho, Deployment};
use wdal::stats::summarize;
use wdal::{aug_msg, tag};

/// Submission frame: length (4) || record || number of signatures (1) ||
/// signatures (48 each). A statement carries two (agent and acceptance).
fn send_frame(s: &mut TcpStream, rec: &Record, sigs: &[Signature]) -> usize {
    let b = rec.ser();
    let mut f = Vec::with_capacity(5 + b.len() + 48 * sigs.len());
    f.extend_from_slice(&(b.len() as u32).to_le_bytes());
    f.extend_from_slice(&b);
    f.push(sigs.len() as u8);
    for sg in sigs {
        f.extend_from_slice(&sg.compress());
    }
    s.write_all(&f).unwrap();
    f.len()
}

fn read_frame(s: &mut TcpStream) -> Option<(Record, Vec<Signature>)> {
    let mut l = [0u8; 4];
    s.read_exact(&mut l).ok()?;
    let mut b = vec![0u8; u32::from_le_bytes(l) as usize];
    s.read_exact(&mut b).ok()?;
    let mut k = [0u8; 1];
    s.read_exact(&mut k).ok()?;
    let mut sigs = vec![];
    for _ in 0..k[0] {
        let mut sg = [0u8; 48];
        s.read_exact(&mut sg).ok()?;
        sigs.push(Signature::uncompress(&sg).ok()?);
    }
    Some((Record::de(&b)?, sigs))
}

/// Promise frame: pos (8) || leaf (32) || signature (48).
fn read_promise(s: &mut TcpStream) -> wdal::proto::Promise {
    let mut b = [0u8; 88];
    s.read_exact(&mut b).unwrap();
    wdal::proto::Promise {
        epoch: 0,
        pos: u64::from_le_bytes(b[..8].try_into().unwrap()),
        leaf: b[8..40].try_into().unwrap(),
        sig: Signature::uncompress(&b[40..]).unwrap(),
    }
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let n: usize = a.get(1).map(|x| x.parse().unwrap()).unwrap_or(200);
    let rtts: Vec<f64> = a.get(2).map(|x| x.split(',').map(|y| y.parse().unwrap()).collect()).unwrap_or(vec![0.0, 1.0, 10.0, 50.0]);
    let jitter_ms: f64 = a.get(3).map(|x| x.parse().unwrap()).unwrap_or(0.0);
    let loss: f64 = a.get(4).map(|x| x.parse().unwrap()).unwrap_or(0.0);
    let out_path = a.get(5).cloned().unwrap_or("results/network.json".into());
    let mut rows = vec![];
    for &rtt_ms in &rtts {
        let (mut d, ids) = Deployment::new(1, 1, 1, 7, 5, 16);
        d.bind_all(0..16);
        let (ag, w) = (ids.agents[0], ids.witnesses[0]);
        d.delegate(ids.principals[0], ag, scope_from(&(0..16).collect::<Vec<_>>()), 15, [0u8; 32]);
        // the agent's requests (its signing cost is measured elsewhere)
        let reqs: Vec<_> = (0..n)
            .map(|i| {
                let req = (i as u64).to_le_bytes().to_vec();
                let (stmt, sig) = d.agent_statement(ag, w, (i % 16) as u16, &req, vec![]);
                let rho = d.openings[&stmt.hash()];
                (stmt, sig, req, rho)
            })
            .collect();
        let agent_pub = d.dir.parties[&ag].clone();
        let delegs = d.delegs.clone();
        let principals = d.dir.principals.clone();
        let wkey = d.witnesses.remove(&w).unwrap();
        let lpub = d.dir.parties[&d.dir.log_server].clone();
        let Deployment { dir, mut log, .. } = d;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let delay = move || {
            use rand::Rng;
            let mut r = rand::thread_rng();
            let mut x = rtt_ms / 2.0 + if jitter_ms > 0.0 { r.gen_range(-jitter_ms..jitter_ms) } else { 0.0 };
            if loss > 0.0 && r.gen_bool(loss) {
                x += 200.0;
            }
            std::thread::sleep(Duration::from_secs_f64(x.max(0.0) / 1000.0));
        };
        let server = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            s.set_nodelay(true).unwrap();
            while let Some((rec, sigs)) = read_frame(&mut s) {
                delay(); // request in flight
                let p = log.append(rec, &sigs, &dir).expect("rejected");
                let mut out = Vec::with_capacity(88);
                out.extend_from_slice(&p.pos.to_le_bytes());
                out.extend_from_slice(&p.leaf);
                out.extend_from_slice(&p.sig.compress());
                delay(); // response in flight
                s.write_all(&out).unwrap();
            }
        });
        let mut c = TcpStream::connect(addr).unwrap();
        c.set_nodelay(true).unwrap();
        let mut added = vec![];
        let mut wait = vec![];
        // ablation: logging after execution only. The witness's critical
        // path is then its checks, its acceptance and the receipt signature;
        // both records are submitted after the result is returned.
        let mut post = vec![];
        let mut bytes = 0usize;
        for (stmt, sig, req, rho) in reqs {
            let t0 = Instant::now();
            // witness checks (phase 1)
            assert!(verify_one(&agent_pub.epks[0], &aug_msg(tag::ACT, &agent_pub.rt, 0, &stmt.ser()), &sig));
            assert_eq!(stmt.h_req, commit(b"REQ", &req, &rho));
            assert!(witness_chain_ok(&delegs, &principals, &stmt.h_dlg, ag, stmt.tool, 0).is_some());
            let acc = wkey.sign(tag::ACC, &stmt.hash());
            let rec = Record::Stmt(stmt.clone());
            let pre_us = t0.elapsed().as_secs_f64() * 1e3;
            let t1 = Instant::now();
            bytes += send_frame(&mut c, &rec, &[sig, acc]) + 88;
            let p1 = read_promise(&mut c);
            wait.push(t1.elapsed().as_secs_f64() * 1e3);
            // verify the statement's promise individually before executing
            assert!(wdal::sim::promise_ok(&lpub.epks[0], &lpub.rt, &p1));
            // execute (taken as zero), commit to the result, sign the receipt
            let t2 = Instant::now();
            let rc = Rcpt { witness: w, h_stmt: stmt.hash(), h_res: commit(b"RES", b"result", &fresh_rho()), epoch: 0 };
            let sw = wkey.sign(tag::RCP, &rc.ser());
            post.push(pre_us + t2.elapsed().as_secs_f64() * 1e3);
            added.push(t0.elapsed().as_secs_f64() * 1e3);
            // phase 2 is off the critical path: the result is returned now
            let rrec = Record::Rcpt(rc);
            bytes += send_frame(&mut c, &rrec, &[sw]) + 88;
            let _ = read_promise(&mut c);
        }
        drop(c);
        server.join().unwrap();
        let samples = if jitter_ms > 0.0 || loss > 0.0 { json!(added.clone()) } else { serde_json::Value::Null };
        let s_added = summarize(added);
        let s_wait = summarize(wait);
        eprintln!("rtt {rtt_ms} ms: added {:.2} ms (promise wait {:.2} ms)", s_added.median_us, s_wait.median_us);
        rows.push(json!({"rtt_ms": rtt_ms, "added_ms": s_added, "promise_wait_ms": s_wait, "post_execution_ms": summarize(post),
            "bytes_per_action": bytes as f64 / n as f64, "actions": n, "jitter_ms": jitter_ms, "loss": loss, "samples_ms": samples}));
    }
    let s = serde_json::to_string_pretty(&rows).unwrap();
    std::fs::create_dir_all("results").unwrap();
    std::fs::write(&out_path, &s).unwrap();
    println!("{s}");
}
