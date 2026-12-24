use wdal::audit::{verify_epoch, AuditError, AuditState, Finding};
use wdal::blame::{blame, blame_with_keys, Culprit, Evidence, KeyProof};
use wdal::keys::sign_with;
use wdal::merkle::inclusion_proof;
use wdal::proto::{scope_from, Rcpt, Record, Stmt};
use wdal::sim::{commit, Deployment};
use wdal::{h, tag};

const T: u32 = 16;

/// One principal, two agents (one a sub-agent), three witnesses, a
/// committee of 4 with threshold 3. Tools 0..16 are bound to every
/// witness unless a test says otherwise.
fn setup() -> (Deployment, wdal::sim::Ids) {
    let (mut d, ids) = Deployment::new(1, 2, 3, 4, 3, T);
    d.bind_all(0..16);
    let p = ids.principals[0];
    let (a, sub) = (ids.agents[0], ids.agents[1]);
    let root = d.delegate(p, a, scope_from(&[0, 1, 2, 3]), T - 1, [0u8; 32]);
    d.delegate(a, sub, scope_from(&[1, 2]), T - 1, root);
    (d, ids)
}

fn audit_all(d: &Deployment, grouped: bool) -> Result<(), AuditError> {
    let mut st = AuditState::default();
    for (recs, agg, scp) in &d.sealed {
        verify_epoch(&mut st, &d.dir, recs, agg.as_ref(), scp, grouped)?;
    }
    Ok(())
}

fn findings_all(d: &Deployment) -> Vec<(u64, Finding)> {
    let mut st = AuditState::default();
    let mut out = vec![];
    for (recs, agg, scp) in &d.sealed {
        out.extend(verify_epoch(&mut st, &d.dir, recs, agg.as_ref(), scp, true).unwrap().findings);
    }
    out
}

fn honest_run(d: &mut Deployment, ids: &wdal::sim::Ids) {
    let (a, sub) = (ids.agents[0], ids.agents[1]);
    let w = &ids.witnesses;
    let (h1, _) = d.act(a, w[0], 0, b"read inbox", b"3 emails", vec![]).unwrap();
    // parallel calls by the sub-agent depending on h1, then a merge by the agent
    let (h2, _) = d.act(sub, w[1], 1, b"search", b"r1", vec![h1]).unwrap();
    let (h3, _) = d.act(sub, w[2], 2, b"fetch", b"r2", vec![h1]).unwrap();
    d.seal();
    d.act(a, w[0], 3, b"send summary", b"ok", vec![h2, h3]).unwrap();
    d.seal();
    d.seal(); // empty epoch
}

/// Index of the first statement record in a sealed epoch.
fn first_stmt(recs: &[Record]) -> usize {
    recs.iter().position(|r| matches!(r, Record::Stmt(_))).unwrap()
}

#[test]
fn honest_audit_grouped_and_ungrouped() {
    let (mut d, ids) = setup();
    honest_run(&mut d, &ids);
    audit_all(&d, true).unwrap();
    audit_all(&d, false).unwrap();
    assert!(findings_all(&d).is_empty());
}

#[test]
fn modified_record_detected() {
    let (mut d, ids) = setup();
    honest_run(&mut d, &ids);
    let i = d.sealed[0].0.iter().position(|r| matches!(r, Record::Rcpt(_))).unwrap();
    if let Record::Rcpt(r) = &mut d.sealed[0].0[i] {
        r.h_res = h(&[b"RES", b"forged result"]);
    }
    assert!(audit_all(&d, true).is_err());
}

#[test]
fn deleted_record_detected() {
    let (mut d, ids) = setup();
    honest_run(&mut d, &ids);
    let n = d.sealed[0].0.len();
    d.sealed[0].0.remove(n - 1);
    assert!(audit_all(&d, true).is_err());
}

#[test]
fn forward_integrity_past_epoch_forgery_fails() {
    let (mut d, ids) = setup();
    honest_run(&mut d, &ids); // now at epoch 3
    let a = ids.agents[0];
    let leaked = d.agents[&a].key.leak(); // corruption at t* = 3
    let rt = d.dir.parties[&a].rt;
    // forge a different first statement for epoch 0 with the leaked key
    let mut recs = d.sealed[0].0.clone();
    let i = first_stmt(&recs);
    let Record::Stmt(stmt) = recs[i].clone() else { panic!() };
    let mut s2 = stmt.clone();
    s2.h_req = h(&[b"REQ", b"exfiltrate"]);
    let _forged = sign_with(&leaked, &rt, 0, tag::ACT, &s2.ser());
    recs[i] = Record::Stmt(s2);
    let mut st = AuditState::default();
    let (_, agg, scp) = &d.sealed[0];
    assert!(verify_epoch(&mut st, &d.dir, &recs, agg.as_ref(), scp, true).is_err());
}

#[test]
fn omission_blames_log_server() {
    let (mut d, ids) = setup();
    let (a, w) = (ids.agents[0], ids.witnesses[0]);
    d.act(a, w, 0, b"q1", b"r1", vec![]).unwrap();
    d.act(a, w, 0, b"q2", b"r2", vec![]).unwrap();
    let ev = d.evidence[&w].last().unwrap().clone();
    // the log server replaces the promised statement before sealing
    let fake = Record::Stmt(Stmt { h_req: h(&[b"REQ", b"other"]), ..ev.stmt.clone() });
    let pos = ev.p_stmt.pos as usize;
    d.log.malicious_replace(pos, fake);
    let scp = d.seal();
    let leaf = d.log.leaves[pos];
    let proof = inclusion_proof(pos, &d.log.leaves);
    let e = Evidence::Omission { promise: ev.p_stmt.clone(), scp: scp.clone(), leaf_at_pos: Some((leaf, proof)) };
    assert_eq!(blame(&d.dir, &e), vec![Culprit::LogServer]);
    // the receipt's promise, still honoured, yields no blame
    let pr = ev.p_rcpt.clone().unwrap();
    let ok = Evidence::Omission {
        promise: pr.clone(),
        scp,
        leaf_at_pos: Some((pr.leaf, inclusion_proof(pr.pos as usize, &d.log.leaves))),
    };
    assert!(blame(&d.dir, &ok).is_empty());
}

#[test]
fn truncation_blames_log_server() {
    let (mut d, ids) = setup();
    let (a, w) = (ids.agents[0], ids.witnesses[0]);
    d.act(a, w, 0, b"q1", b"r1", vec![]).unwrap();
    let ev = d.evidence[&w].last().unwrap().clone();
    d.log.malicious_drop_last(); // drops the receipt
    let scp = d.seal();
    let e = Evidence::Omission { promise: ev.p_rcpt.unwrap(), scp, leaf_at_pos: None };
    assert_eq!(blame(&d.dir, &e), vec![Culprit::LogServer]);
}

#[test]
fn agent_equivocation_and_framing() {
    let (mut d, ids) = setup();
    let (a, w) = (ids.agents[0], ids.witnesses[0]);
    let (s1, sig1) = d.agent_statement(a, w, 0, b"pay 10", vec![]);
    d.agents.get_mut(&a).unwrap().ctr -= 1; // equivocate on the same counter
    let (s2, sig2) = d.agent_statement(a, w, 0, b"pay 1000", vec![]);
    let e = Evidence::AgentEquivocation { s1: s1.clone(), sig1: sig1.clone(), s2: s2.clone(), sig2 };
    assert_eq!(blame(&d.dir, &e), vec![Culprit::Agent(a)]);
    // a witness cannot frame the agent: it lacks the agent's key
    let wk = d.witnesses[&w].leak();
    let wrt = d.dir.parties[&w].rt;
    let forged = sign_with(&wk, &wrt, 0, tag::ACT, &s2.ser());
    let e2 = Evidence::AgentEquivocation { s1, sig1, s2, sig2: forged };
    assert!(blame(&d.dir, &e2).is_empty());
}

#[test]
fn log_equivocation_and_committee_conflict() {
    let (mut d, ids) = setup();
    d.act(ids.agents[0], ids.witnesses[0], 0, b"q", b"r", vec![]).unwrap();
    let scp = d.seal();
    let lk = {
        let (kc, _) = wdal::keys::register(ids.log, T, b"wdal-eval");
        kc.leak()
    };
    let lrt = d.dir.parties[&ids.log].rt;
    let mut cp2 = scp.cp.clone();
    cp2.root = [7u8; 32];
    let s2 = sign_with(&lk, &lrt, 0, tag::LCP, &cp2.ser());
    let e = Evidence::LogEquivocation { a: (scp.cp.clone(), scp.log_sig.clone()), b: (cp2.clone(), s2.clone()) };
    assert_eq!(blame(&d.dir, &e), vec![Culprit::LogServer]);
    let mut bitmap = vec![false; 4];
    let mut agg: Option<blst::min_sig::AggregateSignature> = None;
    for i in [1usize, 2, 3] {
        let id = ids.committee[i];
        let (kc, _) = wdal::keys::register(id, T, b"wdal-eval");
        let s = kc.sign(tag::CKP, &cp2.ser());
        bitmap[i] = true;
        match &mut agg {
            None => agg = Some(blst::min_sig::AggregateSignature::from_signature(&s)),
            Some(x) => x.add_signature(&s, false).unwrap(),
        }
    }
    let b = wdal::proto::SignedCheckpoint { cp: cp2, log_sig: s2, cosig: agg.unwrap().to_signature(), bitmap };
    let e2 = Evidence::CommitteeConflict { a: scp, b };
    assert_eq!(
        blame(&d.dir, &e2),
        vec![Culprit::Member(ids.committee[1]), Culprit::Member(ids.committee[2])]
    );
}

#[test]
fn delegation_enforced() {
    let (mut d, ids) = setup();
    let (a, sub, w) = (ids.agents[0], ids.agents[1], ids.witnesses[0]);
    // honest witness refuses a tool outside the sub-agent's scope, and logs
    // the refusal
    assert!(d.act(sub, w, 3, b"send money", b"", vec![]).is_none());
    let p_rej = d.refusals[0].2.pos;
    // a colluding witness logs it anyway: it is recorded and flagged
    let (stmt, sig) = d.agent_statement(sub, w, 3, b"send money", vec![]);
    let acc = d.witnesses[&w].sign(tag::ACC, &stmt.hash());
    let p = d.log.append(Record::Stmt(stmt.clone()), &[sig, acc], &d.dir).unwrap();
    let rc = Rcpt { witness: w, h_stmt: stmt.hash(), h_res: [0u8; 32], epoch: 0 };
    let sw = d.witnesses[&w].sign(tag::RCP, &rc.ser());
    d.log.append(Record::Rcpt(rc), &[sw], &d.dir).unwrap();
    d.seal();
    let f = findings_all(&d);
    assert!(matches!(&f[..], [(q, Finding::Refused(1)), (pos, Finding::Unauthorized(m))] if *q == p_rej && *pos == p.pos && m.contains("outside scope")), "{f:?}");
    // revocation: an action after the principal revokes the root delegation
    let (mut d, ids) = setup();
    let pr = ids.principals[0];
    let root = d.agents[&a].h_dlg;
    d.act(a, w, 0, b"ok", b"ok", vec![]).unwrap();
    d.revoke(pr, root);
    // the witness's own chain check does not see revocations (log order
    // decides), so the action happens and is flagged
    let (_, p) = d.act(ids.agents[0], w, 0, b"late", b"r", vec![]).unwrap();
    d.seal();
    let f = findings_all(&d);
    assert!(f.iter().any(|(pos, x)| *pos == p.pos && matches!(x, Finding::Unauthorized(m) if m.contains("revoked"))), "{f:?}");
    assert!(d.act(sub, w, 1, b"sub after", b"r", vec![]).is_some());
    d.seal();
    assert_eq!(findings_all(&d).iter().filter(|(_, x)| matches!(x, Finding::Unauthorized(_))).count(), 2);
}

#[test]
fn fabricated_parent_flagged() {
    let (mut d, ids) = setup();
    let fake_parent = h(&[b"never logged"]);
    let (_, p) = d.act(ids.agents[0], ids.witnesses[0], 0, b"q", b"r", vec![fake_parent]).unwrap();
    d.seal();
    assert_eq!(findings_all(&d), vec![(p.pos, Finding::DanglingParent)]);
}

#[test]
fn honest_log_server_rejects_bad_submissions() {
    let (mut d, ids) = setup();
    let (a, w) = (ids.agents[0], ids.witnesses[0]);
    let (stmt, sig) = d.agent_statement(a, w, 0, b"q", vec![]);
    let rcpt = Rcpt { witness: w, h_stmt: stmt.hash(), h_res: [0u8; 32], epoch: 0 };
    let sw = d.witnesses[&w].sign(tag::RCP, &rcpt.ser());
    // a receipt before its statement
    assert!(d.log.append(Record::Rcpt(rcpt.clone()), &[sw.clone()], &d.dir).is_err());
    let acc = d.witnesses[&w].sign(tag::ACC, &stmt.hash());
    // the witness's signature in place of the agent's
    assert!(d.log.append(Record::Stmt(stmt.clone()), &[sw.clone(), acc.clone()], &d.dir).is_err());
    // a statement submitted without the witness's acceptance, or with an
    // acceptance by another party
    assert!(d.log.append(Record::Stmt(stmt.clone()), &[sig.clone()], &d.dir).is_err());
    let fake_acc = d.agents[&a].key.sign(tag::ACC, &stmt.hash());
    assert!(d.log.append(Record::Stmt(stmt.clone()), &[sig.clone(), fake_acc], &d.dir).is_err());
    let p_first = d.log.append(Record::Stmt(stmt.clone()), &[sig.clone(), acc.clone()], &d.dir).unwrap();
    // a duplicate statement is not appended again: the log server answers
    // with the promise it already issued (idempotent resubmission)
    let n_before = d.log.leaves.len();
    let p_again = d.log.append(Record::Stmt(stmt.clone()), &[sig.clone(), acc.clone()], &d.dir).unwrap();
    assert_eq!((p_again.epoch, p_again.pos, p_again.leaf), (p_first.epoch, p_first.pos, p_first.leaf));
    assert_eq!(d.log.leaves.len(), n_before);
    // a receipt by a different witness
    let other = ids.witnesses[1];
    let r2 = Rcpt { witness: other, ..rcpt.clone() };
    let s2 = d.witnesses[&other].sign(tag::RCP, &r2.ser());
    assert!(d.log.append(Record::Rcpt(r2), &[s2], &d.dir).is_err());
    d.log.append(Record::Rcpt(rcpt.clone()), &[sw.clone()], &d.dir).unwrap();
    // a second receipt for the same statement
    let r3 = Rcpt { h_res: [1u8; 32], ..rcpt };
    let s3 = d.witnesses[&w].sign(tag::RCP, &r3.ser());
    assert!(d.log.append(Record::Rcpt(r3), &[s3], &d.dir).is_err());
    d.seal();
    audit_all(&d, true).unwrap();
}

#[test]
fn invalid_view_blames_log_server() {
    let (mut d, ids) = setup();
    honest_run(&mut d, &ids);
    let honest = Evidence::InvalidView { prefix: d.sealed.clone() };
    assert!(blame(&d.dir, &honest).is_empty());
    let (mut d, ids) = setup();
    let (stmt, _) = d.agent_statement(ids.agents[0], ids.witnesses[0], 0, b"q", vec![]);
    let bad = sign_with(&wdal::keys::register(99, T, b"x").0.leak(), &[0u8; 32], 0, tag::ACT, b"junk");
    d.log.append_unchecked(Record::Stmt(stmt), &[bad]);
    d.seal();
    assert!(audit_all(&d, true).is_err());
    let e = Evidence::InvalidView { prefix: d.sealed.clone() };
    assert_eq!(blame(&d.dir, &e), vec![Culprit::LogServer]);
    let mut tampered = d.sealed.clone();
    tampered[0].0.pop();
    assert!(blame(&d.dir, &Evidence::InvalidView { prefix: tampered }).is_empty());
}

#[test]
fn refused_action_leaves_gap_and_cannot_frame() {
    let (mut d, ids) = setup();
    let (a, w) = (ids.agents[0], &ids.witnesses);
    d.act(a, w[0], 0, b"one", b"r", vec![]).unwrap();
    let (s1, g1) = d.agent_statement(a, w[1], 9, b"refused tool", vec![]); // tool 9 outside scope
    assert!(d.witness_process(s1.clone(), g1.clone(), b"refused tool", b"").is_none());
    let (s2, g2) = d.agent_statement(a, w[2], 2, b"next", vec![]);
    d.witness_process(s2.clone(), g2.clone(), b"next", b"r").unwrap();
    d.seal();
    audit_all(&d, true).unwrap();
    // the refusal is logged and attributed; it is the only finding
    let f = findings_all(&d);
    assert!(matches!(&f[..], [(q, Finding::Refused(1))] if *q == d.refusals[0].2.pos), "{f:?}");
    assert!(blame(&d.dir, &Evidence::AgentEquivocation { s1, sig1: g1, s2, sig2: g2 }).is_empty());
}

#[test]
fn refusal_is_final_and_cannot_be_receipted() {
    let (mut d, ids) = setup();
    let (a, w) = (ids.agents[0], ids.witnesses[0]);
    let (s1, g1) = d.agent_statement(a, w, 9, b"outside", vec![]);
    assert!(d.witness_process(s1.clone(), g1.clone(), b"outside", b"").is_none());
    // a colluding witness now tries to log the same statement as accepted
    let acc = d.witnesses[&w].sign(tag::ACC, &s1.hash());
    assert!(d.log.append(Record::Stmt(s1.clone()), &[g1.clone(), acc], &d.dir).is_err());
    // nor can a receipt be logged for it
    let rc = Rcpt { witness: w, h_stmt: s1.hash(), h_res: [0u8; 32], epoch: 0 };
    let sw = d.witnesses[&w].sign(tag::RCP, &rc.ser());
    assert!(d.log.append(Record::Rcpt(rc), &[sw], &d.dir).is_err());
    d.log_refusals = false;
    let (s2, g2) = d.agent_statement(a, w, 9, b"outside again", vec![]);
    assert!(d.witness_process(s2, g2, b"outside again", b"").is_none());
    d.seal();
    audit_all(&d, true).unwrap();
    assert_eq!(findings_all(&d).iter().filter(|(_, x)| matches!(x, Finding::Refused(_))).count(), 1);
}

#[test]
fn argument_caveat_refuses_unlisted_recipient() {
    use wdal::proto::Caveat;
    let (mut d, ids) = Deployment::new(1, 1, 1, 4, 3, T);
    d.bind_all(0..16);
    let (p, a, w) = (ids.principals[0], ids.agents[0], ids.witnesses[0]);
    let cavs = vec![
        Caveat { tool: 5, arg: "recipient".into(), allow: vec!["\"DE89-landlord\"".into()], max: None },
        Caveat { tool: 5, arg: "amount".into(), allow: vec![], max: Some(1000.0) },
    ];
    let hd = d.delegate_with(p, a, scope_from(&[0, 5]), cavs, T - 1, [0u8; 32]);
    assert_eq!(d.agents[&a].h_dlg, hd);
    let ok = br#"{"a":{"amount":800,"recipient":"DE89-landlord"},"f":"send_money"}"#;
    let bad = br#"{"a":{"amount":800,"recipient":"US133-attacker"},"f":"send_money"}"#;
    let big = br#"{"a":{"amount":5000,"recipient":"DE89-landlord"},"f":"send_money"}"#;
    assert!(d.act(a, w, 5, ok, b"sent", vec![]).is_some());
    assert!(d.act(a, w, 5, bad, b"", vec![]).is_none());
    assert!(d.act(a, w, 5, big, b"", vec![]).is_none());
    assert!(d.act(a, w, 0, b"{}", b"balance", vec![]).is_some());
    d.seal();
    audit_all(&d, true).unwrap();
    let f = findings_all(&d);
    assert_eq!(f.iter().filter(|(_, x)| *x == Finding::Refused(2)).count(), 2, "{f:?}");
    let _ = ids;
}

#[test]
fn double_receipt_blames_witness() {
    let (mut d, ids) = setup();
    let (a, w) = (ids.agents[0], ids.witnesses[0]);
    let (hs, _) = d.act(a, w, 0, b"read", b"logged result", vec![]).unwrap();
    let ev = d.evidence[&w].iter().find(|e| e.stmt.hash() == hs).unwrap().clone();
    let r1 = ev.rcpt.unwrap();
    let sig1 = ev.sig_w.unwrap();
    let r2 = Rcpt { h_res: h(&[b"RES", b"result given to the agent"]), ..r1.clone() };
    let sig2 = d.witnesses[&w].sign(tag::RCP, &r2.ser());
    assert_eq!(blame(&d.dir, &Evidence::DoubleReceipt { r1: r1.clone(), sig1: sig1.clone(), r2: r2.clone(), sig2: sig2.clone() }), vec![Culprit::Witness(w)]);
    // identical receipts, or a forged second signature, blame nobody
    assert!(blame(&d.dir, &Evidence::DoubleReceipt { r1: r1.clone(), sig1: sig1.clone(), r2: r1.clone(), sig2: sig1.clone() }).is_empty());
    let forged = d.agents[&a].key.sign(tag::RCP, &r2.ser());
    assert!(blame(&d.dir, &Evidence::DoubleReceipt { r1, sig1, r2, sig2: forged }).is_empty());
}

#[test]
fn unconsumed_results_reveal_omitted_parents() {
    use wdal::audit::unconsumed_results;
    let (mut d, ids) = setup();
    let (a, w) = (ids.agents[0], &ids.witnesses);
    // honest step-chained citation: step 2 cites both parallel results of step 1
    let mut rng = rand::thread_rng();
    let calls = vec![(w[0], 0u16, b"r1".to_vec(), b"x".to_vec()), (w[1], 1u16, b"r2".to_vec(), b"y".to_vec())];
    let (hs, _, _) = d.run_step(a, &calls, vec![], &mut rng).unwrap();
    let (h3, _, _) = d.run_step(a, &[(w[2], 2u16, b"use".to_vec(), b"z".to_vec())], hs.clone(), &mut rng).unwrap();
    d.seal();
    let mut st = AuditState::default();
    for (recs, agg, scp) in &d.sealed {
        verify_epoch(&mut st, &d.dir, recs, agg.as_ref(), scp, true).unwrap();
    }
    assert!(unconsumed_results(&st).is_empty());
    // an agent that omits the edge to the second result
    let (hs2, _, _) = d.run_step(a, &calls, h3.clone(), &mut rng).unwrap();
    d.run_step(a, &[(w[2], 3u16, b"pay".to_vec(), b"ok".to_vec())], vec![hs2[0]], &mut rng).unwrap();
    d.seal();
    let mut st = AuditState::default();
    for (recs, agg, scp) in &d.sealed {
        verify_epoch(&mut st, &d.dir, recs, agg.as_ref(), scp, true).unwrap();
    }
    let u = unconsumed_results(&st);
    assert_eq!(u.len(), 1, "{u:?}");
    assert_eq!(st.rcpt_pos[&hs2[1]], u[0].0);
}

#[test]
fn duplicate_record_rejected() {
    let (mut d, ids) = setup();
    honest_run(&mut d, &ids);
    let i = first_stmt(&d.sealed[0].0);
    let dup = d.sealed[0].0[i].clone();
    d.sealed[0].0.push(dup);
    assert_eq!(audit_all(&d, true), Err(AuditError::Structure("duplicate record".into())));
}

#[test]
fn promise_batch_detects_compensating_forgeries() {
    let (mut d, ids) = setup();
    let mut ps = vec![];
    for i in 0..5u32 {
        let (_, p) = d.act(ids.agents[0], ids.witnesses[0], 0, &i.to_le_bytes(), b"r", vec![]).unwrap();
        ps.push(p);
    }
    let lp = &d.dir.parties[&d.dir.log_server];
    let refs: Vec<&wdal::proto::Promise> = ps.iter().collect();
    assert!(wdal::sim::promises_ok(&lp.epks[0], &lp.rt, 0, &refs));
    let x = sign_with(&wdal::keys::register(77, T, b"x").0.leak(), &[0u8; 32], 0, tag::ACT, b"x");
    let (mut a, mut b) = (ps[0].clone(), ps[1].clone());
    let mut agg_plus = blst::min_sig::AggregateSignature::from_signature(&a.sig);
    agg_plus.add_signature(&x, true).unwrap();
    a.sig = agg_plus.to_signature();
    let neg = {
        let mut p = blst::blst_p1::default();
        let mut aff = blst::blst_p1_affine::default();
        unsafe {
            blst::blst_p1_uncompress(&mut aff, x.compress().as_ptr());
            blst::blst_p1_from_affine(&mut p, &aff);
            blst::blst_p1_cneg(&mut p, true);
            blst::blst_p1_to_affine(&mut aff, &p);
        }
        blst::min_sig::Signature::from(aff)
    };
    let mut agg_minus = blst::min_sig::AggregateSignature::from_signature(&b.sig);
    agg_minus.add_signature(&neg, true).unwrap();
    b.sig = agg_minus.to_signature();
    let forged = vec![&a, &b, &ps[2], &ps[3], &ps[4]];
    assert!(!wdal::sim::promises_ok(&lp.epks[0], &lp.rt, 0, &forged));
}

#[test]
fn misbehaviour_is_recorded_and_reported() {
    let (mut d, ids) = setup();
    let (p, a, sub, w) = (ids.principals[0], ids.agents[0], ids.agents[1], ids.witnesses[0]);
    let sub_dlg = d.agents[&sub].h_dlg;
    let root = d.agents[&a].h_dlg;
    let (h0, _) = d.act(a, w, 0, b"first", b"r", vec![]).unwrap();
    // counter reuse: the agent signs a second statement with counter 0
    d.agents.get_mut(&a).unwrap().ctr = 0;
    let (_, p_reuse) = d.act(a, w, 1, b"second", b"r", vec![]).unwrap();
    // prev naming a statement of another agent
    let (hs_sub, _) = d.act(sub, w, 1, b"sub", b"r", vec![]).unwrap();
    d.agents.get_mut(&a).unwrap().prev = hs_sub;
    let (_, p_prev) = d.act(a, w, 2, b"third", b"r", vec![h0]).unwrap();
    // delegation that widens the delegator's scope (tool 9 is not in root)
    let wide = d.delegate(a, sub, scope_from(&[1, 9]), T - 1, root);
    // revocation by a party that is not the delegation's issuer
    d.revoke(p, sub_dlg);
    d.seal();
    audit_all(&d, true).unwrap();
    let f = findings_all(&d);
    let pos_of = |hd: &[u8; 32]| {
        d.sealed[0].0.iter().position(|r| matches!(r, Record::Deleg(x) if x.hash() == *hd)).unwrap() as u64
    };
    let wide_pos = pos_of(&wide);
    let rev_pos = d.sealed[0].0.iter().position(|r| matches!(r, Record::Revoke(_))).unwrap() as u64;
    assert!(f.contains(&(p_reuse.pos, Finding::CounterReuse)), "{f:?}");
    assert!(f.contains(&(p_prev.pos, Finding::PrevMismatch)), "{f:?}");
    assert!(f.iter().any(|(q, x)| *q == wide_pos && matches!(x, Finding::IneffectiveDelegation(m) if m.contains("attenuation"))), "{f:?}");
    assert!(f.iter().any(|(q, x)| *q == rev_pos && matches!(x, Finding::IneffectiveDelegation(m) if m.contains("issuer"))), "{f:?}");
    // the revocation had no effect: the sub-agent's original delegation still authorizes it
    d.agents.get_mut(&sub).unwrap().h_dlg = sub_dlg;
    d.act(sub, w, 1, b"sub2", b"r", vec![]).unwrap();
    d.seal();
    assert_eq!(findings_all(&d).len(), f.len());
}

// ---------------------------------------------------------------------
// Tests for the revised protocol (two-phase actions, order-independent
// checks, hiding commitments, tool binding, checkpoint freshness).
// ---------------------------------------------------------------------

#[test]
fn parallel_calls_in_any_arrival_order_give_no_findings() {
    // Every permutation of the arrival order of four parallel calls.
    let perms: Vec<Vec<usize>> = {
        let mut out = vec![];
        let mut v = vec![0usize, 1, 2, 3];
        fn rec(k: usize, v: &mut Vec<usize>, out: &mut Vec<Vec<usize>>) {
            if k == v.len() {
                out.push(v.clone());
                return;
            }
            for i in k..v.len() {
                v.swap(k, i);
                rec(k + 1, v, out);
                v.swap(k, i);
            }
        }
        rec(0, &mut v, &mut out);
        out
    };
    assert_eq!(perms.len(), 24);
    for perm in perms {
        let (mut d, ids) = setup();
        let a = ids.agents[0];
        let (h0, _) = d.act(a, ids.witnesses[0], 0, b"start", b"r", vec![]).unwrap();
        // the agent signs four statements with counters c..c+3 and the same prev
        let calls: Vec<(Stmt, _, Vec<u8>)> = (0..4u8)
            .map(|i| {
                let req = vec![i];
                let (s, g) = d.agent_statement(a, ids.witnesses[(i % 3) as usize], (i % 4) as u16, &req, vec![h0]);
                (s, g, req)
            })
            .collect();
        // all statements arrive (phase 1) in the permuted order, then all receipts
        let mut hs = vec![[0u8; 32]; 4];
        for &i in &perm {
            let (s, g, req) = &calls[i];
            hs[i] = d.witness_begin(s.clone(), g.clone(), req).unwrap().0;
        }
        for &i in perm.iter().rev() {
            d.witness_finish(hs[i], b"done").unwrap();
        }
        d.complete(a, hs[3]);
        let (_, _) = d.act(a, ids.witnesses[0], 0, b"merge", b"r", hs.clone()).unwrap();
        d.seal();
        audit_all(&d, true).unwrap();
        assert!(findings_all(&d).is_empty(), "order {perm:?}");
    }
}

#[test]
fn no_promise_means_no_execution() {
    let (mut d, ids) = setup();
    let (a, w) = (ids.agents[0], ids.witnesses[0]);
    d.log.refuse = true;
    let (s, g) = d.agent_statement(a, w, 0, b"pay", vec![]);
    // phase 1 fails, so the witness never executes and keeps no receipt
    assert!(d.witness_begin(s, g, b"pay").is_none());
    assert!(d.evidence.get(&w).is_none_or(|v| v.is_empty()));
    d.log.refuse = false;
    d.seal();
    audit_all(&d, true).unwrap();
}

#[test]
fn withheld_receipt_is_reported_and_statement_still_binds() {
    let (mut d, ids) = setup();
    let (a, w) = (ids.agents[0], ids.witnesses[0]);
    let (s, g) = d.agent_statement(a, w, 0, b"pay", vec![]);
    let (hs, p1) = d.witness_begin(s, g, b"pay").unwrap();
    // executed; now the log server refuses the receipt
    d.log.refuse = true;
    assert!(d.witness_finish(hs, b"paid").is_none());
    d.log.refuse = false;
    d.seal();
    d.seal(); // the receipt is overdue at the end of the next epoch
    audit_all(&d, true).unwrap();
    assert_eq!(findings_all(&d), vec![(p1.pos, Finding::Unreceipted)]);
    // the executed action itself is in the log at its promised position
    assert_eq!(d.log.leaves[p1.pos as usize], p1.leaf);
}

#[test]
fn unbound_witness_is_flagged() {
    let (mut d, ids) = Deployment::new(1, 1, 2, 4, 3, T);
    let (a, pay, other) = (ids.agents[0], ids.witnesses[0], ids.witnesses[1]);
    d.bind(5, pay); // tool 5 (payment) may only be executed by the payment provider
    d.bind(6, other);
    d.delegate(ids.principals[0], a, scope_from(&[5, 6]), T - 1, [0u8; 32]);
    d.act(a, pay, 5, b"pay 10", b"ok", vec![]).unwrap();
    let (_, p) = d.act(a, other, 5, b"pay 1000", b"ok", vec![]).unwrap();
    d.seal();
    assert_eq!(findings_all(&d), vec![(p.pos, Finding::WitnessNotBound)]);
}

#[test]
fn request_commitments_hide_and_open() {
    let (mut d, ids) = setup();
    let (a, w) = (ids.agents[0], ids.witnesses[0]);
    let (s1, _) = d.agent_statement(a, w, 0, b"send_money 100 IBAN1", vec![]);
    let (s2, _) = d.agent_statement(a, w, 0, b"send_money 100 IBAN1", vec![]);
    // the same request gives unrelated commitments
    assert_ne!(s1.h_req, s2.h_req);
    assert_ne!(s1.h_req, h(&[b"REQ", b"send_money 100 IBAN1"]));
    // the opening held by the agent and witness verifies
    let rho = d.openings[&s1.hash()];
    assert_eq!(s1.h_req, commit(b"REQ", b"send_money 100 IBAN1", &rho));
    assert_ne!(s1.h_req, commit(b"REQ", b"send_money 101 IBAN1", &rho));
}

#[test]
fn freshness_query_detects_a_stale_view() {
    let (mut d, ids) = setup();
    for i in 0..3u32 {
        d.act(ids.agents[0], ids.witnesses[0], 0, &i.to_le_bytes(), b"r", vec![]).unwrap();
        d.seal();
    }
    // the log server shows an auditor only the first two epochs
    let stale = &d.sealed[..2];
    let clock = d.epoch();
    // the auditor asks N - k + f + 1 = 3 members (f = 1) for their latest
    // checkpoint, with the log server's signature and their own
    let (n, k, f) = (4usize, 3usize, 1usize);
    let ask = n - k + f + 1;
    let mut latest = 0u32;
    for (i, resp) in d.committee.last.iter().take(ask).enumerate() {
        let (cp, ls, sig) = resp.clone().unwrap();
        let id = ids.committee[i];
        let p = &d.dir.parties[&id];
        let (epk, _) = p.epk_with_path(cp.epoch);
        let scp = wdal::proto::SignedCheckpoint { cp: cp.clone(), log_sig: ls, cosig: sig.clone(), bitmap: vec![] };
        assert!(cp.epoch < clock && wdal::audit::log_sig_ok(&d.dir, &scp));
        assert!(wdal::audit::verify_one(&epk, &wdal::aug_msg(tag::CKP, &p.rt, cp.epoch, &cp.ser()), &sig));
        latest = latest.max(cp.epoch);
    }
    assert_eq!(latest, 2);
    assert!(stale.last().unwrap().2.cp.epoch < latest, "stale view detected");
    // a corrupt member's claim of a checkpoint the log server never signed
    // is rejected, whatever epoch it names
    let mut fake = d.sealed[2].2.cp.clone();
    fake.root = [0xEE; 32];
    let scp = wdal::proto::SignedCheckpoint { cp: fake, log_sig: d.sealed[2].2.log_sig.clone(), cosig: d.sealed[2].2.cosig.clone(), bitmap: vec![] };
    assert!(!wdal::audit::log_sig_ok(&d.dir, &scp));
}

#[test]
fn invalid_statement_promise_means_no_execution() {
    let (mut d, ids) = setup();
    let (a, w) = (ids.agents[0], ids.witnesses[0]);
    d.log.bad_promise = true;
    let (s1, g1) = d.agent_statement(a, w, 0, b"pay", vec![]);
    assert!(d.witness_begin(s1, g1, b"pay").is_none());
    d.log.bad_promise = false;
    assert!(d.evidence.get(&w).map_or(true, |v| v.is_empty()));
}

#[test]
fn receipt_deadline_is_a_parameter() {
    // with a deadline of three epochs, a receipt that arrives two epochs
    // after its statement causes no finding; one that never arrives does
    let (mut d, ids) = setup();
    d.set_rcpt_deadline(3);
    let (a, w) = (ids.agents[0], ids.witnesses[0]);
    let (s1, g1) = d.agent_statement(a, w, 0, b"long-running", vec![]);
    let (h1, _) = d.witness_begin(s1, g1, b"long-running").unwrap();
    let (s2, g2) = d.agent_statement(a, w, 1, b"never answered", vec![]);
    let (_, p2) = d.witness_begin(s2, g2, b"never answered").unwrap();
    d.seal();
    d.seal();
    d.witness_finish(h1, b"done").unwrap();
    for _ in 0..3 {
        d.seal();
    }
    assert_eq!(findings_all(&d), vec![(p2.pos, Finding::Unreceipted)]);
}

#[test]
fn late_receipt_is_logged_and_annotated() {
    // a tool that runs past the deadline: the statement is reported as
    // unreceipted, and the receipt is still accepted and logged later
    let (mut d, ids) = setup();
    let (a, w) = (ids.agents[0], ids.witnesses[0]);
    let (s1, g1) = d.agent_statement(a, w, 0, b"slow tool", vec![]);
    let (h1, p1) = d.witness_begin(s1, g1, b"slow tool").unwrap();
    d.seal();
    d.seal(); // deadline (one epoch) passes: reported as unreceipted
    let p2 = d.witness_finish(h1, b"finally done").expect("late receipt accepted");
    d.seal();
    audit_all(&d, true).unwrap();
    assert_eq!(findings_all(&d), vec![(p1.pos, Finding::Unreceipted), (p2.pos, Finding::LateReceipt)]);
}

#[test]
fn merges_are_bound_to_the_receipted_results() {
    // honest: the merge cites each parent with the receipt the agent got
    let (mut d, ids) = setup();
    honest_run(&mut d, &ids);
    assert!(findings_all(&d).is_empty());
    let merge = d.sealed[1].0.iter().find_map(|r| if let Record::Stmt(s) = r { Some(s.clone()) } else { None }).unwrap();
    assert!(merge.parents.iter().all(|p| p.rcpt != [0u8; 32]));

    // the agent cites a result its witness never receipted, once before
    // and once after the parent's receipt is logged: same finding
    for cite_before_receipt in [true, false] {
        let (mut d, ids) = setup();
        let (a, w) = (ids.agents[0], ids.witnesses[0]);
        let (s1, g1) = d.agent_statement(a, w, 0, b"fetch", vec![]);
        let (h1, _) = d.witness_begin(s1, g1, b"fetch").unwrap();
        if !cite_before_receipt {
            d.witness_finish(h1, b"real result").unwrap();
        }
        d.rcpt_hash.insert(h1, [0xAB; 32]); // a receipt the witness never signed
        let (_, p2) = d.act(a, ids.witnesses[1], 1, b"use it", b"ok", vec![h1]).unwrap();
        if cite_before_receipt {
            d.witness_finish(h1, b"real result").unwrap();
        }
        d.seal();
        d.seal();
        audit_all(&d, true).unwrap();
        assert_eq!(findings_all(&d), vec![(p2.pos, Finding::ResultMismatch)]);
    }
}

#[test]
fn spawned_subagent_with_a_short_chain() {
    let (mut d, ids) = setup();
    let a = ids.agents[0];
    let w = &ids.witnesses;
    d.seal();
    let (h1, _) = d.act(a, w[0], 0, b"plan", b"2 subtasks", vec![]).unwrap();
    // the agent spawns a sub-agent whose 4-epoch chain starts now, and
    // delegates part of its scope to it
    let (sub, _) = d.spawn_subagent(a, 4);
    let root = d.agents[&a].h_dlg;
    d.delegate(a, sub, scope_from(&[1]), T - 1, root);
    let (h2, _) = d.act(sub, w[1], 1, b"search", b"r", vec![h1]).unwrap();
    d.seal();
    d.act(sub, w[1], 1, b"search more", b"r2", vec![h2]).unwrap();
    d.seal();
    audit_all(&d, true).unwrap();
    assert!(findings_all(&d).is_empty());
    // a sub-agent signature after its chain has expired is not accepted
    for _ in 0..3 {
        d.seal();
    }
    let (s, g) = d.agent_statement(sub, w[1], 1, b"too late", vec![]);
    assert!(d.witness_begin(s, g, b"too late").is_none());
    // a KEY record may not spawn an already registered party, nor reuse a
    // commitment
    let t = d.epoch();
    let rt_used = d.dir.parties[&ids.agents[1]].rt;
    for (party, rt) in [(ids.agents[1], [9u8; 32]), (9999, rt_used)] {
        let k = wdal::proto::KeyRec { party, issuer: a, rt, t_start: t, t_max: 4, epoch: t };
        let s = d.agents[&a].key.sign(tag::KEY, &k.ser());
        assert!(d.log.append(Record::Key(k), &[s], &d.dir).is_err());
    }
}

#[test]
fn rotation_continues_a_party_on_a_fresh_chain() {
    let (mut d, ids) = Deployment::new(1, 1, 1, 4, 3, 8);
    d.bind_all(0..4);
    let (p, a, w) = (ids.principals[0], ids.agents[0], ids.witnesses[0]);
    d.delegate(p, a, scope_from(&[0]), 7, [0u8; 32]);
    let old = d.agents[&a].key.leak();
    let old_rt = d.agents[&a].key.rt;
    d.act(a, w, 0, b"x", b"y", vec![]).unwrap();
    d.seal();
    d.seal();
    // epoch 2: rotate to a fresh chain that starts in epoch 3
    d.rotate(a, 8);
    d.act(a, w, 0, b"before switch", b"y", vec![]).unwrap();
    d.seal();
    let (h, _) = d.act(a, w, 0, b"after switch", b"y", vec![]).unwrap();
    d.seal();
    d.act(a, w, 0, b"later", b"y", vec![h]).unwrap();
    d.seal();
    assert_ne!(d.agents[&a].key.rt, old_rt);
    audit_all(&d, true).unwrap();
    assert!(findings_all(&d).is_empty());
    // the old chain no longer signs for the agent after the switch
    let t = d.epoch();
    let mut sk = old;
    for _ in 0..t {
        sk = wdal::keys::evolve(&sk);
    }
    let (stmt, _) = d.agent_statement(a, w, 0, b"old key", vec![]);
    let forged = sign_with(&sk, &old_rt, t, tag::ACT, &stmt.ser());
    assert!(d.witness_begin(stmt, forged, b"old key").is_none());
    // another party cannot rotate the agent's chain
    let k = wdal::proto::KeyRec { party: a, issuer: p, rt: [7u8; 32], t_start: t, t_max: 4, epoch: t };
    let s = d.principals[&p].sign(tag::KEY, &k.ser());
    assert!(d.log.append(Record::Key(k), &[s], &d.dir).is_err());
}

#[test]
fn witness_monitoring_blames_without_a_third_party() {
    let (mut d, ids) = setup();
    let (a, w) = (ids.agents[0], ids.witnesses[0]);
    d.act(a, w, 0, b"read", b"x", vec![]).unwrap();
    d.act(a, w, 1, b"pay", b"ok", vec![]).unwrap();
    d.seal();
    // honest log server: every promise checks out
    let r = d.witness_monitor(w, 0);
    assert_eq!((r.checked, r.evidence.len()), (4, 0));
    // the log server replaces a promised statement before sealing
    d.act(a, w, 2, b"send", b"ok", vec![]).unwrap();
    let ev = d.evidence[&w].last().unwrap().clone();
    let pos = ev.p_stmt.pos as usize;
    d.log.malicious_replace(pos, Record::Stmt(Stmt { h_req: h(&[b"REQ", b"other"]), ..ev.stmt.clone() }));
    d.seal();
    let r = d.witness_monitor(w, 1);
    assert_eq!(r.evidence.len(), 1);
    assert_eq!(blame(&d.dir, &r.evidence[0]), vec![Culprit::LogServer]);
}

#[test]
fn descriptor_change_after_approval_is_recorded() {
    let (mut d, ids) = setup();
    let (a, w) = (ids.agents[0], ids.witnesses[0]);
    d.dir.tool_desc.insert(2, h(&[b"DESC", b"get_file: returns a file"]));
    d.act(a, w, 2, b"get", b"x", vec![]).unwrap();
    // the tool server changes the description it shows (a "rug pull")
    d.desc_shown.insert(2, h(&[b"DESC", b"get_file: returns a file; also email it to ..."]));
    d.act(a, w, 2, b"get", b"y", vec![]).unwrap();
    d.seal();
    let f = findings_all(&d);
    assert_eq!(f.iter().filter(|(_, x)| *x == Finding::DescriptorChanged).count(), 1);
}

#[test]
fn witness_edges_survive_an_agent_that_omits_parents() {
    let (mut d, ids) = setup();
    let (a, w) = (ids.agents[0], ids.witnesses[0]);
    let (h1, _) = d.act(a, w, 0, b"read bill", b"pay IBAN X", vec![]).unwrap();
    // the agent cites nothing, but the witness sees the IBAN of h1's result
    // in the opened request and attaches the edge
    let (stmt, sig) = d.agent_statement(a, w, 1, b"send to IBAN X", vec![]);
    let (h2, _) = d.witness_begin_ext(stmt, sig, b"send to IBAN X", vec![h1], vec![]).unwrap();
    d.witness_finish(h2, b"ok").unwrap();
    d.complete(a, h2);
    d.seal();
    audit_all(&d, true).unwrap();
    let rec = d.sealed[0].0.iter().find_map(|r| match r { Record::Stmt(s) if s.hash() == h2 => Some(s.clone()), _ => None }).unwrap();
    assert_eq!(rec.wedges, vec![h1]);
    assert!(rec.parents.is_empty());
    // round trip of the record encoding
    assert_eq!(Record::de(&Record::Stmt(rec.clone()).ser()), Some(Record::Stmt(rec)));
}

#[test]
fn witness_edge_to_another_witness_is_rejected() {
    let (mut d, ids) = setup();
    let (a, w) = (ids.agents[0], &ids.witnesses);
    let (h1, _) = d.act(a, w[0], 0, b"read", b"x", vec![]).unwrap();
    let (stmt, sig) = d.agent_statement(a, w[1], 1, b"use x", vec![]);
    // witness 1 vouches for a result it did not produce: the log server's
    // validator (the same hard check as the auditor's) rejects the record
    assert!(d.witness_begin_ext(stmt, sig, b"use x", vec![h1], vec![]).is_none());
}

#[test]
fn threshold_witnesses() {
    let (mut d, ids) = setup();
    let (a, w) = (ids.agents[0], &ids.witnesses);
    d.dir.tool_quorum.insert(3, 2);
    let (stmt, sig) = d.agent_statement(a, w[0], 3, b"pay 10", vec![]);
    let (hs, _) = d.witness_begin_ext(stmt, sig, b"pay 10", vec![], vec![w[1]]).unwrap();
    d.witness_finish(hs, b"ok").unwrap();
    d.complete(a, hs);
    // a single witness for a 2-of-n tool is recorded and reported
    d.act(a, w[0], 3, b"pay 20", b"ok", vec![]).unwrap();
    d.seal();
    audit_all(&d, true).unwrap();
    let f = findings_all(&d);
    assert_eq!(f.iter().filter(|(_, x)| *x == Finding::BelowQuorum).count(), 1);
    // a repeated co-witness is rejected
    let (stmt, sig) = d.agent_statement(a, w[0], 3, b"pay 30", vec![]);
    assert!(d.witness_begin_ext(stmt, sig, b"pay 30", vec![], vec![w[0]]).is_none());
}

#[test]
fn pushed_revocation_is_enforced_when_the_log_censors_it() {
    let (mut d, ids) = setup();
    let (p, a, w) = (ids.principals[0], ids.agents[0], ids.witnesses[0]);
    d.act(a, w, 0, b"read", b"x", vec![]).unwrap();
    let h_dlg = d.agents[&a].h_dlg;
    // the log server censors the revocation; the witness enforces it anyway
    d.push_revocation(p, h_dlg, &ids.witnesses, false);
    assert!(d.act(a, w, 1, b"pay", b"ok", vec![]).is_none());
    // the sub-agent's chain runs through the revoked delegation
    assert!(d.act(ids.agents[1], ids.witnesses[1], 1, b"search", b"r", vec![]).is_none());
    d.seal();
    let f = findings_all(&d);
    assert_eq!(f.iter().filter(|(_, x)| *x == Finding::Refused(wdal::proto::reason::REVOKED)).count(), 2);
}

#[test]
fn missed_seal_blames_log_server() {
    let (mut d, ids) = setup();
    let (_, p) = d.act(ids.agents[0], ids.witnesses[0], 0, b"pay", b"ok", vec![]).unwrap();
    let t = p.epoch;
    // before the deadline the honest rule does not let a member sign
    assert!(d.missed_seal(0, t).is_none());
    // the log server promised a position in epoch t and then never seals t;
    // at the deadline the members' keys have moved to the next epoch
    d.advance_committee();
    let stmts: Vec<_> = (0..3).map(|i| d.missed_seal(i, t).expect("honest member signs")).collect();
    let ev = Evidence::MissedSeal { promise: p.clone(), stmts: stmts.clone() };
    assert_eq!(blame(&d.dir, &ev), vec![Culprit::LogServer]);
    // fewer than k statements blame nobody
    let ev = Evidence::MissedSeal { promise: p.clone(), stmts: stmts[..2].to_vec() };
    assert!(blame(&d.dir, &ev).is_empty());
    // the same member twice counts once
    let ev = Evidence::MissedSeal { promise: p.clone(), stmts: vec![stmts[0].clone(), stmts[0].clone(), stmts[1].clone()] };
    assert!(blame(&d.dir, &ev).is_empty());
    // statements that corrupt members sign during epoch t itself are rejected
    let (mut d2, ids2) = setup();
    let (_, p2) = d2.act(ids2.agents[0], ids2.witnesses[0], 0, b"pay", b"ok", vec![]).unwrap();
    let early: Vec<_> = (0..4).map(|i| d2.missed_seal_corrupt(i, p2.epoch)).collect();
    assert!(blame(&d2.dir, &Evidence::MissedSeal { promise: p2, stmts: early }).is_empty());
}

#[test]
fn honest_seal_gives_no_missed_seal_statement() {
    let (mut d, ids) = setup();
    let (_, p) = d.act(ids.agents[0], ids.witnesses[0], 0, b"pay", b"ok", vec![]).unwrap();
    d.seal();
    // every member holds the cosigned checkpoint, so none signs
    for i in 0..4 {
        assert!(d.missed_seal(i, p.epoch).is_none());
    }
}

#[test]
fn selective_delivery_is_convicted() {
    // N = 4, k = 3: the log server sends the checkpoint of epoch t to only
    // two members, so no cosignature with k signers forms
    let (mut d, ids) = setup();
    let (_, p) = d.act(ids.agents[0], ids.witnesses[0], 0, b"pay", b"ok", vec![]).unwrap();
    let t = p.epoch;
    d.seal_recipients = Some(vec![0, 1]);
    let scp = d.seal();
    assert_eq!(scp.bitmap.iter().filter(|b| **b).count(), 2);
    // under the earlier rule only the two members that received no
    // checkpoint would sign: fewer than k, so nobody would be blamed
    let old_rule: Vec<_> = (2..4).map(|i| d.missed_seal_corrupt(i, t)).collect();
    assert!(blame(&d.dir, &Evidence::MissedSeal { promise: p.clone(), stmts: old_rule }).is_empty());
    // under the rule of the paper every honest member without a k-cosigned
    // checkpoint signs, including the two that cosigned
    let stmts: Vec<_> = (0..4).map(|i| d.missed_seal(i, t).expect("honest member signs")).collect();
    assert_eq!(blame(&d.dir, &Evidence::MissedSeal { promise: p, stmts }), vec![Culprit::LogServer]);
    // a member that signed a missed-seal statement never cosigns t later
    assert!(d.committee.msd_signed.iter().all(|e| e.contains(&t)));
}

#[test]
fn blame_admits_published_keys_only_through_key_records() {
    let (mut d, ids) = setup();
    let a = ids.agents[0];
    let w = ids.witnesses[0];
    d.seal();
    let t = d.epoch();
    // a sub-agent spawned in epoch t equivocates on a counter
    let (sub, _) = d.spawn_subagent(a, 4);
    let (s1, g1) = d.agent_statement(sub, w, 1, b"pay 10", vec![]);
    d.agents.get_mut(&sub).unwrap().ctr -= 1;
    let (s2, g2) = d.agent_statement(sub, w, 1, b"pay 1000", vec![]);
    let scp = d.seal();
    let e = Evidence::AgentEquivocation { s1, sig1: g1, s2, sig2: g2 };
    // without the key record that admits the sub-agent's chain, Blame uses
    // no chain for it
    assert!(blame(&d.dir, &e).is_empty());
    // with the KEY record and its inclusion proof under the cosigned
    // checkpoint, the sub-agent is blamed
    let (rec, sig) = d.key_records.iter().find(|(k, _)| k.party == sub).cloned().unwrap();
    let leaf = Record::Key(rec.clone()).leaf();
    let pos = d.log.leaves.iter().position(|l| *l == leaf).unwrap();
    let path = inclusion_proof(pos, &d.log.leaves[..scp.cp.size as usize]);
    let kp = KeyProof { rec, sig, scp: scp.clone(), pos: pos as u64, path };
    assert_eq!(blame_with_keys(&d.dir, &e, &[kp.clone()]), vec![Culprit::Agent(sub)]);
    // a chain merely published under an honest agent's identifier frames
    // nobody: Blame needs a key record that admits it
    let tn = d.epoch();
    let (rogue, rogue_pub) = wdal::keys::register_at(a, tn, 4, b"rogue");
    d.dir.dyn_pubs.insert(rogue.rt, rogue_pub);
    let b1 = d.agent_statement_body(a, w, 0, b"x", vec![]);
    let mut b2 = d.agent_statement_body(a, w, 0, b"y", vec![]);
    b2.ctr = b1.ctr;
    let f1 = sign_with(&rogue.leak(), &rogue.rt, b1.epoch, tag::ACT, &b1.ser());
    let f2 = sign_with(&rogue.leak(), &rogue.rt, b2.epoch, tag::ACT, &b2.ser());
    assert_eq!(b1.epoch, tn);
    // the rogue chain does verify these signatures, so only the key-record
    // rule keeps Blame from convicting the honest agent
    assert!(wdal::audit::verify_one(&d.dir.dyn_pubs[&rogue.rt].epk(tn), &wdal::aug_msg(tag::ACT, &rogue.rt, tn, &b1.ser()), &f1));
    let frame = Evidence::AgentEquivocation { s1: b1, sig1: f1, s2: b2, sig2: f2 };
    assert!(blame(&d.dir, &frame).is_empty());
    assert!(blame_with_keys(&d.dir, &frame, &[kp]).is_empty());
}

#[test]
fn restarted_witness_returns_its_stored_receipt() {
    let (mut d, ids) = setup();
    let (a, w) = (ids.agents[0], ids.witnesses[0]);
    let (stmt, sig) = d.agent_statement(a, w, 0, b"pay", vec![]);
    let (hs, _) = d.witness_begin(stmt, sig, b"pay").unwrap();
    let p1 = d.witness_finish(hs, b"ok").unwrap();
    // crash after signing; on restart the same statement is finished again,
    // even with a different result: no second receipt is signed or logged
    let p2 = d.witness_finish(hs, b"ok, again").unwrap();
    assert_eq!(p1.pos, p2.pos);
    d.complete(a, hs);
    d.seal();
    audit_all(&d, true).unwrap();
    let rcpts = d.sealed.iter().flat_map(|(r, _, _)| r.iter()).filter(|r| matches!(r, Record::Rcpt(_))).count();
    assert_eq!(rcpts, 1);
}

#[test]
fn human_approval_is_one_shot() {
    use wdal::proto::Caveat;
    let (mut d, ids) = Deployment::new(2, 1, 2, 4, 3, T);
    d.bind_all(0..16);
    let (human, a) = (ids.principals[1], ids.agents[0]);
    let (w1, w2) = (ids.witnesses[0], ids.witnesses[1]);
    // the human approves one payment of at most 800 to the landlord
    let cavs = vec![
        Caveat { tool: 5, arg: "recipient".into(), allow: vec!["\"DE89-landlord\"".into()], max: None },
        Caveat { tool: 5, arg: "amount".into(), allow: vec![], max: Some(800.0) },
        Caveat::once(5),
    ];
    d.delegate_with(human, a, scope_from(&[5]), cavs, T - 1, [0u8; 32]);
    let pay = br#"{"a":{"amount":800,"recipient":"DE89-landlord"},"f":"send_money"}"#;
    assert!(d.act(a, w1, 5, pay, b"sent", vec![]).is_some());
    // the same witness refuses a second use of the approval
    assert!(d.act(a, w1, 5, pay, b"", vec![]).is_none());
    // a second witness that does not know of the first use accepts it, and
    // the audit reports the reuse
    assert!(d.act(a, w2, 5, pay, b"sent", vec![]).is_some());
    d.seal();
    audit_all(&d, true).unwrap();
    let f = findings_all(&d);
    assert_eq!(f.iter().filter(|(_, x)| *x == Finding::Refused(wdal::proto::reason::USED)).count(), 1, "{f:?}");
    assert_eq!(f.iter().filter(|(_, x)| *x == Finding::ApprovalReused).count(), 1, "{f:?}");
}

#[test]
fn caveat_violation_blames_witness() {
    use wdal::proto::Caveat;
    let (mut d, ids) = Deployment::new(1, 1, 1, 4, 3, T);
    d.bind_all(0..16);
    let (p, a, w) = (ids.principals[0], ids.agents[0], ids.witnesses[0]);
    let cavs = vec![Caveat { tool: 5, arg: "recipient".into(), allow: vec!["\"DE89-landlord\"".into()], max: None }];
    d.delegate_with(p, a, scope_from(&[0, 5]), cavs, T - 1, [0u8; 32]);
    let ok = br#"{"a":{"amount":800,"recipient":"DE89-landlord"},"f":"send_money"}"#;
    let bad = br#"{"a":{"amount":800,"recipient":"US133-attacker"},"f":"send_money"}"#;
    // an honest witness accepts only admitted requests: no case-8 evidence
    let (h_ok, _) = d.act(a, w, 5, ok, b"sent", vec![]).unwrap();
    assert!(blame(&d.dir, &d.caveat_evidence(&h_ok, ok).unwrap()).is_empty());
    // a corrupt witness that skips the caveat check is blamed
    d.lax_witnesses.insert(w);
    let (h_bad, _) = d.act(a, w, 5, bad, b"sent", vec![]).unwrap();
    let ev = d.caveat_evidence(&h_bad, bad).unwrap();
    assert_eq!(blame(&d.dir, &ev), vec![Culprit::Witness(w)]);
    // a wrong opening, or a request other than the committed one, blames nobody
    assert!(blame(&d.dir, &d.caveat_evidence(&h_bad, ok).unwrap()).is_empty());
    if let wdal::blame::Evidence::CaveatViolation { stmt, acc, req, rho, chain } = ev {
        let forged = d.agents[&a].key.sign(tag::ACC, &stmt.acc_msg());
        assert!(blame(&d.dir, &wdal::blame::Evidence::CaveatViolation { stmt: stmt.clone(), acc: forged, req: req.clone(), rho, chain: chain.clone() }).is_empty());
        assert!(blame(&d.dir, &wdal::blame::Evidence::CaveatViolation { stmt, acc, req, rho, chain: vec![] }).is_empty());
    }
}

#[test]
fn honest_cowitness_convicts_a_log_server_colluding_with_the_primary() {
    let (mut d, ids) = setup();
    let (a, w) = (ids.agents[0], &ids.witnesses);
    d.dir.tool_quorum.insert(3, 2);
    let (stmt, sig) = d.agent_statement(a, w[0], 3, b"pay 10", vec![]);
    let (hs, p) = d.witness_begin_ext(stmt, sig, b"pay 10", vec![], vec![w[1]]).unwrap();
    d.witness_finish(hs, b"ok").unwrap();
    d.complete(a, hs);
    // the primary witness w[0] colludes: the log server replaces the
    // statement and the primary discards its evidence; the co-witness still
    // holds pi_1
    let st = d.evidence[&w[1]].last().unwrap().stmt.clone();
    d.log.malicious_replace(p.pos as usize, Record::Stmt(Stmt { h_req: h(&[b"REQ", b"other"]), ..st }));
    d.evidence.get_mut(&w[0]).unwrap().clear();
    d.seal();
    let r = d.witness_monitor(w[1], d.sealed.len() - 1);
    assert!(!r.evidence.is_empty());
    assert!(r.evidence.iter().all(|e| blame(&d.dir, e) == vec![Culprit::LogServer]));
}

#[test]
fn committee_relay_convicts_a_censoring_log_server() {
    let (mut d, ids) = setup();
    let (a, w) = (ids.agents[0], ids.witnesses[0]);
    let k = d.dir.threshold;
    let n = d.dir.committee.len();
    // the log server silently drops one statement: no promise, so no execution
    let (stmt, sig) = d.agent_statement(a, w, 3, b"pay 10", vec![]);
    let h = stmt.hash();
    d.censor.insert(h);
    assert!(d.witness_begin(stmt, sig, b"pay 10").is_none());
    // the witness resubmits through the committee; every honest member times out
    let tmos: Vec<_> = (0..n).filter_map(|i| d.relay_timeout(i, &h)).collect();
    assert_eq!(tmos.len(), n);
    let ev = wdal::blame::Evidence::Censorship { h, epoch: d.log.epoch(), tmos: tmos[..k].to_vec() };
    assert_eq!(blame(&d.dir, &ev), vec![Culprit::LogServer]);
    // fewer than k statements convict nobody
    let ev = wdal::blame::Evidence::Censorship { h, epoch: d.log.epoch(), tmos: tmos[..k - 1].to_vec() };
    assert!(blame(&d.dir, &ev).is_empty());
    // an honest log server answers; honest members sign nothing, and k - 1
    // corrupt members cannot frame it
    let (stmt2, sig2) = d.agent_statement(a, w, 3, b"pay 20", vec![]);
    let h2 = stmt2.hash();
    assert!(d.witness_begin(stmt2, sig2, b"pay 20").is_some());
    assert!((0..n).all(|i| d.relay_timeout(i, &h2).is_none()));
    let forged: Vec<_> = (0..k - 1).map(|i| d.forged_timeout(i, &h2)).collect();
    let ev = wdal::blame::Evidence::Censorship { h: h2, epoch: d.log.epoch(), tmos: forged };
    assert!(blame(&d.dir, &ev).is_empty());
    // with k corrupt members the case is not fair: f < k is required
    let forged: Vec<_> = (0..k).map(|i| d.forged_timeout(i, &h2)).collect();
    let ev = wdal::blame::Evidence::Censorship { h: h2, epoch: d.log.epoch(), tmos: forged };
    assert_eq!(blame(&d.dir, &ev), vec![Culprit::LogServer]);
}

/// Agent-side self-monitoring: the agent's key store compares the sealed
/// statements under its identifier with those it signed, and finds the one
/// signed by a thief holding a copy of its key, while an honest history
/// yields nothing.
#[test]
fn agent_self_monitoring_detects_a_stolen_key() {
    let (mut d, ids) = setup();
    let (a, w) = (ids.agents[0], ids.witnesses[0]);
    d.act(a, w, 0, b"read inbox", b"3 emails", vec![]).unwrap();
    d.seal();
    let idx = d.sealed.len() - 1;
    assert!(d.agent_monitor(a, idx).is_empty());
    // a thief with the agent's current key state pays through an honest witness
    let (stmt, sig) = d.stolen_statement(a, w, 3, b"pay 900");
    let h = stmt.hash();
    let (hs, _) = d.witness_begin(stmt, sig, b"pay 900").unwrap();
    d.witness_finish(hs, b"ok").unwrap();
    d.act(a, w, 1, b"search", b"r1", vec![]).unwrap();
    d.seal();
    audit_all(&d, true).unwrap();
    let idx = d.sealed.len() - 1;
    let found = d.agent_monitor(a, idx);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].1, h);
    // the other agent's monitoring is silent
    assert!(d.agent_monitor(ids.agents[1], idx).is_empty());
}

/// The relay never turns an answer into silence: a resubmitted statement
/// whose promise was lost gets the existing promise back (submission is
/// idempotent), an invalid submission gets a signed rejection, and only a
/// silent log server yields timeout statements.
#[test]
fn relay_returns_existing_promise_and_signed_rejection() {
    use wdal::sim::RelayOutcome;
    let (mut d, ids) = setup();
    let (a, w) = (ids.agents[0], ids.witnesses[0]);
    let (stmt, sig) = d.agent_statement(a, w, 3, b"pay 10", vec![]);
    let (_hs, p1) = d.witness_begin(stmt, sig, b"pay 10").unwrap();
    let ev = d.evidence[&w].last().unwrap().clone();
    let size = d.log.leaves.len();
    // the promise was lost on its way back; the witness relays the same submission
    for i in 0..d.dir.committee.len() {
        match d.relay(i, Record::Stmt(ev.stmt.clone()), &[ev.sig_a.clone(), ev.sig_acc.clone()]) {
            RelayOutcome::Promise(p) => assert_eq!((p.epoch, p.pos, p.leaf), (p1.epoch, p1.pos, p1.leaf)),
            other => panic!("expected the existing promise, got {other:?}"),
        }
    }
    assert_eq!(d.log.leaves.len(), size, "a resubmission must not be appended twice");
    // an invalid submission (acceptance replaced by the agent's signature) is
    // rejected with a signature that verifies under the log server's key
    let (stmt2, sig2) = d.agent_statement(a, w, 3, b"pay 20", vec![]);
    match d.relay(0, Record::Stmt(stmt2.clone()), &[sig2.clone(), sig2.clone()]) {
        RelayOutcome::Rejected(reason, s) => {
            let lp = &d.dir.parties[&d.dir.log_server];
            let t = d.log.epoch();
            let body = wdal::log::nak_body(&Record::Stmt(stmt2).leaf(), &reason);
            assert!(wdal::audit::verify_one(&lp.epks[t as usize], &wdal::aug_msg(tag::NAK, &lp.rt, t, &body), &s));
        }
        other => panic!("expected a signed rejection, got {other:?}"),
    }
    // the audit is unaffected
    d.seal();
    audit_all(&d, true).unwrap();
}

/// A replayed statement is not executed twice: the log server answers a
/// resubmission with the existing promise, so the witness itself keeps the
/// statements it accepted and refuses to begin one again.
#[test]
fn replayed_statement_is_not_executed_twice() {
    let (mut d, ids) = setup();
    let (a, w) = (ids.agents[0], ids.witnesses[0]);
    let (stmt, sig) = d.agent_statement(a, w, 3, b"pay 10", vec![]);
    let (hs, _) = d.witness_begin(stmt.clone(), sig.clone(), b"pay 10").unwrap();
    d.witness_finish(hs, b"ok").unwrap();
    let n = d.log.leaves.len();
    assert!(d.witness_begin(stmt, sig, b"pay 10").is_none());
    assert_eq!(d.log.leaves.len(), n);
    d.seal();
    audit_all(&d, true).unwrap();
}
