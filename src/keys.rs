//! Hash-chain epoch keys with a Merkle commitment to all epoch public keys.
//!
//! esk_{t+1} = KeyGen(H("WDAL-KEV", esk_t)). At registration the party
//! computes epk_t for t in [0, T) and publishes rt = MTH(leaf(epk_t)).
//! Only the current epoch secret key is kept; Update() overwrites it
//! (blst's SecretKey is zeroized on drop).

use crate::merkle::{inclusion_proof, leaf_hash, mth, verify_inclusion};
use crate::{aug_msg, h, H32, DST};
use blst::min_sig::{PublicKey, SecretKey, Signature};

pub fn evolve(sk: &SecretKey) -> SecretKey {
    let ikm = h(&[b"WDAL-KEV", &sk.to_bytes()]);
    SecretKey::key_gen(&ikm, &[]).expect("ikm length")
}

pub struct KeyChain {
    pub id: u32,
    pub rt: H32,
    pub epoch: u32,
    /// First epoch covered by this chain (0 for a chain registered in the
    /// directory; later for a sub-agent's chain or a rotated chain).
    pub t_start: u32,
    pub t_max: u32,
    sk: SecretKey,
}

/// Public registration record of a party.
#[derive(Clone)]
pub struct PartyPub {
    pub id: u32,
    pub rt: H32,
    /// First epoch covered by the chain; epoch t uses leaf t - t_start.
    pub t_start: u32,
    pub t_max: u32,
    pub epks: Vec<PublicKey>,
    pub leaves: Vec<H32>,
    /// Levels of the (perfect) Merkle tree, level 0 = leaves.
    pub levels: Vec<Vec<H32>>,
}

pub fn register(id: u32, t_max: u32, seed: &[u8]) -> (KeyChain, PartyPub) {
    register_at(id, 0, t_max, seed)
}

/// Register a chain of `t_max` epoch keys covering epochs
/// [t_start, t_start + t_max): used for sub-agents spawned during a run
/// (short chains admitted by a KEY record of the parent) and for rotation
/// to a fresh chain (admitted by a KEY record signed with the old chain).
pub fn register_at(id: u32, t_start: u32, t_max: u32, seed: &[u8]) -> (KeyChain, PartyPub) {
    let ikm = h(&[b"WDAL-SEED", seed, &id.to_le_bytes(), &t_start.to_le_bytes()]);
    let sk0 = SecretKey::key_gen(&ikm, &[]).unwrap();
    let mut sk = sk0.clone();
    let mut epks = Vec::with_capacity(t_max as usize);
    let mut leaves = Vec::with_capacity(t_max as usize);
    for _ in 0..t_max {
        let pk = sk.sk_to_pk();
        leaves.push(leaf_hash(&pk.compress()));
        epks.push(pk);
        sk = evolve(&sk);
    }
    assert!(t_max.is_power_of_two(), "T must be a power of two");
    let mut levels = vec![leaves.clone()];
    while levels.last().unwrap().len() > 1 {
        let l = levels.last().unwrap();
        levels.push(l.chunks(2).map(|c| crate::merkle::node(&c[0], &c[1])).collect());
    }
    let rt = levels.last().unwrap()[0];
    debug_assert_eq!(rt, mth(&leaves));
    (
        KeyChain { id, rt, epoch: t_start, t_start, t_max, sk: sk0 },
        PartyPub { id, rt, t_start, t_max, epks, leaves, levels },
    )
}

impl KeyChain {
    pub fn sign(&self, tag: &[u8; 3], body: &[u8]) -> Signature {
        let m = aug_msg(tag, &self.rt, self.epoch, body);
        self.sk.sign(&m, DST, &[])
    }
    /// Advance one epoch and erase the previous key.
    pub fn update(&mut self) {
        assert!(self.epoch + 1 < self.t_start + self.t_max, "key chain exhausted");
        self.sk = evolve(&self.sk);
        self.epoch += 1;
    }
    /// Corruption oracle: returns the current secret state.
    pub fn leak(&self) -> SecretKey {
        self.sk.clone()
    }
}

impl PartyPub {
    /// Whether the chain covers epoch t.
    pub fn covers(&self, t: u32) -> bool {
        t >= self.t_start && t - self.t_start < self.t_max
    }
    /// Epoch public key for epoch t (no path).
    pub fn epk(&self, t: u32) -> PublicKey {
        self.epks[(t - self.t_start) as usize]
    }
    /// Epoch public key with its Merkle path (what a party publishes per epoch).
    pub fn epk_with_path(&self, t: u32) -> (PublicKey, Vec<H32>) {
        let t = t - self.t_start;
        let mut path = Vec::with_capacity(self.levels.len());
        let mut i = t as usize;
        for lvl in &self.levels[..self.levels.len() - 1] {
            path.push(lvl[i ^ 1]);
            i >>= 1;
        }
        debug_assert_eq!(path, inclusion_proof(t as usize, &self.leaves));
        (self.epks[t as usize], path)
    }
}

/// Auditor-side check that epk is the t-th key committed under rt.
pub fn check_epk(rt: &H32, t_max: u32, t: u32, epk: &PublicKey, path: &[H32]) -> bool {
    check_epk_at(rt, 0, t_max, t, epk, path)
}

/// As `check_epk` for a chain that starts at epoch `t_start`.
pub fn check_epk_at(rt: &H32, t_start: u32, t_max: u32, t: u32, epk: &PublicKey, path: &[H32]) -> bool {
    t >= t_start && t - t_start < t_max && verify_inclusion((t - t_start) as u64, t_max as u64, &leaf_hash(&epk.compress()), path, rt)
}

/// Sign with an explicit secret key (used by attack simulations after corruption).
pub fn sign_with(sk: &SecretKey, rt: &H32, epoch: u32, tag: &[u8; 3], body: &[u8]) -> Signature {
    sk.sign(&aug_msg(tag, rt, epoch, body), DST, &[])
}

#[cfg(test)]
mod tests {
    use super::*;
    use blst::BLST_ERROR;
    #[test]
    fn chain_and_paths() {
        let (mut kc, pubrec) = register(7, 16, b"t");
        for t in 0..10u32 {
            let s = kc.sign(crate::tag::ACT, b"hello");
            let (epk, path) = pubrec.epk_with_path(t);
            assert!(check_epk(&pubrec.rt, 16, t, &epk, &path));
            let m = aug_msg(crate::tag::ACT, &pubrec.rt, t, b"hello");
            assert_eq!(s.verify(true, &m, DST, &[], &epk, true), BLST_ERROR::BLST_SUCCESS);
            // a signature under epoch t does not verify under epoch t+1's key
            let (epk2, _) = pubrec.epk_with_path(t + 1);
            assert_ne!(s.verify(true, &m, DST, &[], &epk2, true), BLST_ERROR::BLST_SUCCESS);
            kc.update();
        }
    }
}
