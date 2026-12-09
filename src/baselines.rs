//! Baselines B1 to B4 used in the evaluation.

use crate::keys::evolve;
use crate::merkle::{leaf_hash, Frontier};
use crate::{h, DST};
use blst::min_sig::{AggregateSignature, PublicKey, SecretKey, Signature};
use blst::BLST_ERROR;
use ed25519_dalek::{Signer, SigningKey, Verifier, VerifyingKey};

/// B1: one Ed25519 signature per record by the writing agent, plus a
/// SHA-256 hash chain whose head is anchored once per epoch.
pub struct B1 {
    pub sk: SigningKey,
    pub head: [u8; 32],
}

impl B1 {
    pub fn new(seed: u8) -> Self {
        B1 { sk: SigningKey::from_bytes(&[seed; 32]), head: [0u8; 32] }
    }
    pub fn append(&mut self, rec: &[u8]) -> ed25519_dalek::Signature {
        self.head = h(&[&self.head, rec]);
        let mut m = self.head.to_vec();
        m.extend_from_slice(rec);
        self.sk.sign(&m)
    }
    pub fn vk(&self) -> VerifyingKey {
        self.sk.verifying_key()
    }
}

/// Auditor for B1: recompute the chain and verify every signature.
pub fn b1_verify(vk: &VerifyingKey, recs: &[Vec<u8>], sigs: &[ed25519_dalek::Signature], batch: bool) -> bool {
    let mut head = [0u8; 32];
    let mut msgs = Vec::with_capacity(recs.len());
    for r in recs {
        head = h(&[&head, r]);
        let mut m = head.to_vec();
        m.extend_from_slice(r);
        msgs.push(m);
    }
    if batch {
        let refs: Vec<&[u8]> = msgs.iter().map(|m| m.as_slice()).collect();
        let vks = vec![*vk; recs.len()];
        ed25519_dalek::verify_batch(&refs, sigs, &vks).is_ok()
    } else {
        msgs.iter().zip(sigs).all(|(m, s)| vk.verify(m, s).is_ok())
    }
}

/// B2: FssAgg-BLS (Ma and Tsudik): the logger evolves its key after
/// every record and keeps one sequential aggregate.
pub struct B2 {
    sk: SecretKey,
    pub agg: Option<AggregateSignature>,
}

pub fn b2_keys(n: usize, seed: &[u8]) -> (SecretKey, Vec<PublicKey>) {
    let sk0 = SecretKey::key_gen(&h(&[b"B2", seed]), &[]).unwrap();
    let mut sk = sk0.clone();
    let mut pks = Vec::with_capacity(n);
    for _ in 0..n {
        pks.push(sk.sk_to_pk());
        sk = evolve(&sk);
    }
    (sk0, pks)
}

impl B2 {
    pub fn new(sk0: SecretKey) -> Self {
        B2 { sk: sk0, agg: None }
    }
    pub fn append(&mut self, rec: &[u8]) {
        let s = self.sk.sign(rec, DST, &[]);
        match &mut self.agg {
            None => self.agg = Some(AggregateSignature::from_signature(&s)),
            Some(a) => a.add_signature(&s, false).unwrap(),
        }
        self.sk = evolve(&self.sk);
    }
}

pub fn b2_verify(pks: &[PublicKey], recs: &[Vec<u8>], agg: &Signature) -> bool {
    let msgs: Vec<&[u8]> = recs.iter().map(|r| r.as_slice()).collect();
    let pkr: Vec<&PublicKey> = pks[..recs.len()].iter().collect();
    agg.aggregate_verify(true, &msgs, DST, &pkr, false) == BLST_ERROR::BLST_SUCCESS
}

/// B3: CT-style log. Merkle tree over records and one log-server
/// signature per checkpoint; no receipts, no committee.
pub fn b3_seal(sk: &SecretKey, recs: &[Vec<u8>]) -> ([u8; 32], Signature) {
    let mut f = Frontier::default();
    for r in recs {
        f.push(leaf_hash(r));
    }
    let root = f.root();
    (root, sk.sign(&root, DST, &[]))
}

pub fn b3_verify(pk: &PublicKey, recs: &[Vec<u8>], root: &[u8; 32], sig: &Signature) -> bool {
    let mut f = Frontier::default();
    for r in recs {
        f.push(leaf_hash(r));
    }
    &f.root() == root && sig.verify(true, root, DST, &[], pk, false) == BLST_ERROR::BLST_SUCCESS
}

/// B4: the architecture of WDAL (two-phase records, witness receipts,
/// sequenced promises, committee) with records signed by forward-secure
/// *Ed25519* epoch keys and no aggregation. Seeds evolve by hashing, and
/// all epoch public keys are committed in a Merkle tree at registration,
/// exactly as for HC-BLS, so the theorems of the paper apply unchanged;
/// the log keeps one 64-byte signature per record instead of one 48-byte
/// aggregate per epoch.
pub struct HcEd {
    seed: [u8; 32],
    pub rt: [u8; 32],
    pub epoch: u32,
}

pub struct HcEdPub {
    pub rt: [u8; 32],
    pub t_max: u32,
    pub epks: Vec<VerifyingKey>,
    levels: Vec<Vec<[u8; 32]>>,
}

fn ed_evolve(seed: &[u8; 32]) -> [u8; 32] {
    h(&[b"WDAL-KEV-ED", seed])
}

pub fn hced_register(id: u32, t_max: u32) -> (HcEd, HcEdPub) {
    let seed0 = h(&[b"WDAL-ED-SEED", &id.to_le_bytes()]);
    let mut s = seed0;
    let mut epks = Vec::with_capacity(t_max as usize);
    let mut leaves = Vec::with_capacity(t_max as usize);
    for _ in 0..t_max {
        let vk = SigningKey::from_bytes(&s).verifying_key();
        leaves.push(leaf_hash(vk.as_bytes()));
        epks.push(vk);
        s = ed_evolve(&s);
    }
    let mut levels = vec![leaves];
    while levels.last().unwrap().len() > 1 {
        let l = levels.last().unwrap();
        levels.push(l.chunks(2).map(|c| crate::merkle::node(&c[0], &c[1])).collect());
    }
    let rt = levels.last().unwrap()[0];
    (HcEd { seed: seed0, rt, epoch: 0 }, HcEdPub { rt, t_max, epks, levels })
}

impl HcEd {
    pub fn sign(&self, tag: &[u8; 3], body: &[u8]) -> ed25519_dalek::Signature {
        SigningKey::from_bytes(&self.seed).sign(&crate::aug_msg(tag, &self.rt, self.epoch, body))
    }
    pub fn update(&mut self) {
        self.seed = ed_evolve(&self.seed);
        self.epoch += 1;
    }
}

impl HcEdPub {
    pub fn epk_with_path(&self, t: u32) -> (VerifyingKey, Vec<[u8; 32]>) {
        let mut path = vec![];
        let mut i = t as usize;
        for lvl in &self.levels[..self.levels.len() - 1] {
            path.push(lvl[i ^ 1]);
            i >>= 1;
        }
        (self.epks[t as usize], path)
    }
}

/// Auditor for B4, signature phase: check each signer's epoch key against
/// its commitment, then batch-verify every record signature of the epoch.
pub fn b4_verify(
    signers: &[(&HcEdPub, u32)],
    msgs: &[Vec<u8>],
    who: &[usize],
    sigs: &[ed25519_dalek::Signature],
) -> bool {
    let mut keys = Vec::with_capacity(signers.len());
    for (p, t) in signers {
        let (vk, path) = p.epk_with_path(*t);
        if !crate::merkle::verify_inclusion(*t as u64, p.t_max as u64, &leaf_hash(vk.as_bytes()), &path, &p.rt) {
            return false;
        }
        keys.push(vk);
    }
    let refs: Vec<&[u8]> = msgs.iter().map(|m| m.as_slice()).collect();
    let vks: Vec<VerifyingKey> = who.iter().map(|i| keys[*i]).collect();
    ed25519_dalek::verify_batch(&refs, sigs, &vks).is_ok()
}

/// B5: the WDAL architecture with records signed by forward-secure
/// ML-DSA-44 (FIPS 204) epoch keys under the same hash-chain key structure
/// (seed_{t+1} = H(seed_t), epoch public keys committed in a Merkle tree).
/// A post-quantum instantiation of the records: no aggregation, one
/// 2,420-byte signature per signed message.
pub mod mldsa {
    use crate::merkle::leaf_hash;
    use crate::h;
    use ml_dsa::{EncodedVerifyingKey, ExpandedSigningKey, Keypair, MlDsa44, Signature, SigningKey, VerifyingKey, B32};

    pub type Sig = Signature<MlDsa44>;
    pub type Vk = VerifyingKey<MlDsa44>;

    pub struct HcMl {
        seed: [u8; 32],
        esk: ExpandedSigningKey<MlDsa44>,
        pub rt: [u8; 32],
        pub epoch: u32,
    }

    pub struct HcMlPub {
        pub rt: [u8; 32],
        pub t_max: u32,
        pub epks: Vec<Vk>,
        levels: Vec<Vec<[u8; 32]>>,
    }

    fn evolve(seed: &[u8; 32]) -> [u8; 32] {
        h(&[b"WDAL-KEV-ML", seed])
    }

    fn keys(seed: &[u8; 32]) -> SigningKey<MlDsa44> {
        let s: B32 = (*seed).into();
        SigningKey::<MlDsa44>::from_seed(&s)
    }

    pub fn vk_bytes(vk: &Vk) -> Vec<u8> {
        let e: EncodedVerifyingKey<MlDsa44> = vk.encode();
        e.to_vec()
    }

    pub fn register(id: u32, t_max: u32) -> (HcMl, HcMlPub) {
        let seed0 = h(&[b"WDAL-ML-SEED", &id.to_le_bytes()]);
        let mut s = seed0;
        let mut epks = Vec::with_capacity(t_max as usize);
        let mut leaves = Vec::with_capacity(t_max as usize);
        for _ in 0..t_max {
            let vk = keys(&s).verifying_key();
            leaves.push(leaf_hash(&vk_bytes(&vk)));
            epks.push(vk);
            s = evolve(&s);
        }
        let mut levels = vec![leaves];
        while levels.last().unwrap().len() > 1 {
            let l = levels.last().unwrap();
            levels.push(l.chunks(2).map(|c| crate::merkle::node(&c[0], &c[1])).collect());
        }
        let rt = levels.last().unwrap()[0];
        let esk = keys(&seed0).expanded_key().clone();
        (HcMl { seed: seed0, esk, rt, epoch: 0 }, HcMlPub { rt, t_max, epks, levels })
    }

    impl HcMl {
        pub fn sign(&self, tag: &[u8; 3], body: &[u8]) -> Sig {
            self.esk.sign_deterministic(&crate::aug_msg(tag, &self.rt, self.epoch, body), &[]).expect("sign")
        }
        pub fn update(&mut self) {
            self.seed = evolve(&self.seed);
            self.esk = keys(&self.seed).expanded_key().clone();
            self.epoch += 1;
        }
    }

    impl HcMlPub {
        pub fn epk_with_path(&self, t: u32) -> (Vk, Vec<[u8; 32]>) {
            let mut path = vec![];
            let mut i = t as usize;
            for lvl in &self.levels[..self.levels.len() - 1] {
                path.push(lvl[i ^ 1]);
                i >>= 1;
            }
            (self.epks[t as usize].clone(), path)
        }
    }

    pub fn verify(vk: &Vk, msg: &[u8], sig: &Sig) -> bool {
        vk.verify_with_context(msg, &[], sig)
    }

    /// Auditor for B5, signature phase: check each signer's epoch key
    /// against its commitment, then verify every signature individually
    /// (ML-DSA has no batch or aggregate verification).
    pub fn b5_verify(signers: &[(&HcMlPub, u32)], msgs: &[Vec<u8>], who: &[usize], sigs: &[Sig]) -> bool {
        let mut keys = Vec::with_capacity(signers.len());
        for (p, t) in signers {
            let (vk, path) = p.epk_with_path(*t);
            if !crate::merkle::verify_inclusion(*t as u64, p.t_max as u64, &leaf_hash(&vk_bytes(&vk)), &path, &p.rt) {
                return false;
            }
            keys.push(vk);
        }
        msgs.iter().zip(who).zip(sigs).all(|((m, i), s)| verify(&keys[*i], m, s))
    }

    pub const SIG_BYTES: usize = 2420;
    pub const VK_BYTES: usize = 1312;
}
