//! Non-frameability on malformed evidence, and the epoch check of the log
//! server. These tests were added after a mutation check of Blame and Audit
//! (scripts/mutation_check.py) showed that the earlier tests did not fail
//! when the corresponding checks were removed.

use wdal::blame::{blame, Evidence};
use wdal::merkle::inclusion_proof;
use wdal::proto::{scope_from, Record, Stmt};
use wdal::sim::Deployment;
use wdal::{h, tag};

const T: u32 = 16;

fn setup() -> (Deployment, wdal::sim::Ids) {
    let (mut d, ids) = Deployment::new(1, 1, 2, 4, 3, T);
    d.bind_all(0..16);
    d.delegate(ids.principals[0], ids.agents[0], scope_from(&[0, 1, 2, 3]), T - 1, [0u8; 32]);
    (d, ids)
}

/// A statement of an earlier epoch is not accepted by an honest log server
/// in a later epoch, even with valid signatures.
#[test]
fn record_of_another_epoch_is_rejected() {
    let (mut d, ids) = setup();
    let (stmt, _) = d.agent_statement(ids.agents[0], ids.witnesses[0], 0, b"q", vec![]);
    d.seal();
    let t = d.log.epoch();
    assert_ne!(stmt.epoch, t);
    assert!(wdal::audit::check_record_hard(d.log.state(), &d.dir, &Record::Stmt(stmt), t).is_err());
}

/// Case 1: a leaf that differs from the promise convicts only with a valid
/// inclusion proof against the cosigned root.
#[test]
fn omission_with_an_invalid_proof_blames_nobody() {
    let (mut d, ids) = setup();
    d.act(ids.agents[0], ids.witnesses[0], 0, b"q1", b"r1", vec![]).unwrap();
    d.act(ids.agents[0], ids.witnesses[0], 0, b"q2", b"r2", vec![]).unwrap();
    let ev = d.evidence[&ids.witnesses[0]].last().unwrap().clone();
    let scp = d.seal();
    let pos = ev.p_stmt.pos as usize;
    let mut proof = inclusion_proof(pos, &d.log.leaves[..scp.cp.size as usize]);
    let other = h(&[b"not the leaf"]);
    assert!(blame(&d.dir, &Evidence::Omission { promise: ev.p_stmt.clone(), scp: scp.clone(), leaf_at_pos: Some((other, proof.clone())) }).is_empty());
    if let Some(x) = proof.first_mut() {
        x[0] ^= 1;
    }
    assert!(blame(&d.dir, &Evidence::Omission { promise: ev.p_stmt, scp, leaf_at_pos: Some((other, proof)) }).is_empty());
}

/// Case 2: the same checkpoint presented twice is not equivocation.
#[test]
fn one_checkpoint_twice_is_not_equivocation() {
    let (mut d, ids) = setup();
    d.act(ids.agents[0], ids.witnesses[0], 0, b"q", b"r", vec![]).unwrap();
    let scp = d.seal();
    let e = Evidence::LogEquivocation { a: (scp.cp.clone(), scp.log_sig.clone()), b: (scp.cp.clone(), scp.log_sig.clone()) };
    assert!(blame(&d.dir, &e).is_empty());
    assert!(blame(&d.dir, &Evidence::CommitteeConflict { a: scp.clone(), b: scp }).is_empty());
}

/// Case 3: the same statement presented twice is not counter reuse.
#[test]
fn one_statement_twice_is_not_counter_reuse() {
    let (mut d, ids) = setup();
    let (s1, sig1) = d.agent_statement(ids.agents[0], ids.witnesses[0], 0, b"q", vec![]);
    let e = Evidence::AgentEquivocation { s1: s1.clone(), sig1: sig1.clone(), s2: s1.clone(), sig2: sig1.clone() };
    assert!(blame(&d.dir, &e).is_empty());
    // a statement with the same counter but signed by someone else blames nobody
    let s2 = Stmt { h_req: h(&[b"REQ", b"other"]), ..s1.clone() };
    let forged = d.witnesses[&ids.witnesses[0]].sign(tag::ACT, &s2.ser());
    assert!(blame(&d.dir, &Evidence::AgentEquivocation { s1, sig1, s2, sig2: forged }).is_empty());
}

/// Case 9: timeout statements count only for the hash and epoch they sign.
#[test]
fn timeouts_for_another_statement_blame_nobody() {
    let (mut d, ids) = setup();
    let (s, _) = d.agent_statement(ids.agents[0], ids.witnesses[0], 0, b"q", vec![]);
    let h1 = s.hash();
    let h2 = h(&[b"another statement"]);
    let tmos: Vec<_> = (0..d.dir.committee.len()).map(|i| d.forged_timeout(i, &h2)).collect();
    let ev = Evidence::Censorship { h: h1, epoch: d.log.epoch(), tmos };
    assert!(blame(&d.dir, &ev).is_empty());
}

/// Case 8: the request must open the statement's commitment.
#[test]
fn caveat_evidence_with_a_wrong_opening_blames_nobody() {
    use wdal::proto::Caveat;
    let (mut d, ids) = Deployment::new(1, 1, 1, 4, 3, T);
    d.bind_all(0..16);
    let (p, a, w) = (ids.principals[0], ids.agents[0], ids.witnesses[0]);
    let cavs = vec![Caveat { tool: 5, arg: "recipient".into(), allow: vec!["\"DE89-landlord\"".into()], max: None }];
    d.delegate_with(p, a, scope_from(&[0, 5]), cavs, T - 1, [0u8; 32]);
    let bad = br#"{"a":{"amount":800,"recipient":"US133-attacker"},"f":"send_money"}"#;
    d.lax_witnesses.insert(w);
    let (h_bad, _) = d.act(a, w, 5, bad, b"sent", vec![]).unwrap();
    if let Some(Evidence::CaveatViolation { stmt, acc, req, chain, .. }) = d.caveat_evidence(&h_bad, bad) {
        let wrong_rho = [9u8; 32];
        assert!(blame(&d.dir, &Evidence::CaveatViolation { stmt, acc, req, rho: wrong_rho, chain }).is_empty());
    } else {
        panic!("no evidence");
    }
}
