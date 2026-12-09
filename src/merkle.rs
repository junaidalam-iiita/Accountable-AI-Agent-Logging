//! RFC 6962 / RFC 9162 Merkle trees: tree hash, inclusion and
//! consistency proofs, and an incremental frontier for appends.

use crate::H32;
use sha2::{Digest, Sha256};

pub fn leaf_hash(data: &[u8]) -> H32 {
    let mut s = Sha256::new();
    s.update([0u8]);
    s.update(data);
    s.finalize().into()
}

pub fn node(l: &H32, r: &H32) -> H32 {
    let mut s = Sha256::new();
    s.update([1u8]);
    s.update(l);
    s.update(r);
    s.finalize().into()
}

fn split(n: usize) -> usize {
    // largest power of two strictly smaller than n (n >= 2)
    let mut k = 1usize;
    while k << 1 < n {
        k <<= 1;
    }
    k
}

/// Merkle tree hash over already leaf-hashed values.
pub fn mth(leaves: &[H32]) -> H32 {
    match leaves.len() {
        0 => Sha256::digest([]).into(),
        1 => leaves[0],
        n => {
            let k = split(n);
            node(&mth(&leaves[..k]), &mth(&leaves[k..]))
        }
    }
}

/// Inclusion proof for leaf m in leaves.
pub fn inclusion_proof(m: usize, leaves: &[H32]) -> Vec<H32> {
    let n = leaves.len();
    if n <= 1 {
        return vec![];
    }
    let k = split(n);
    if m < k {
        let mut p = inclusion_proof(m, &leaves[..k]);
        p.push(mth(&leaves[k..]));
        p
    } else {
        let mut p = inclusion_proof(m - k, &leaves[k..]);
        p.push(mth(&leaves[..k]));
        p
    }
}

/// RFC 9162, Section 2.1.3.2.
pub fn verify_inclusion(index: u64, size: u64, leaf: &H32, path: &[H32], root: &H32) -> bool {
    if index >= size {
        return false;
    }
    let (mut f, mut s) = (index, size - 1);
    let mut r = *leaf;
    for p in path {
        if s == 0 {
            return false;
        }
        if f & 1 == 1 || f == s {
            r = node(p, &r);
            if f & 1 == 0 {
                while f & 1 == 0 && f != 0 {
                    f >>= 1;
                    s >>= 1;
                }
            }
        } else {
            r = node(&r, p);
        }
        f >>= 1;
        s >>= 1;
    }
    s == 0 && &r == root
}

fn subproof(m: usize, leaves: &[H32], b: bool) -> Vec<H32> {
    let n = leaves.len();
    if m == n {
        return if b { vec![] } else { vec![mth(leaves)] };
    }
    let k = split(n);
    if m <= k {
        let mut p = subproof(m, &leaves[..k], b);
        p.push(mth(&leaves[k..]));
        p
    } else {
        let mut p = subproof(m - k, &leaves[k..], false);
        p.push(mth(&leaves[..k]));
        p
    }
}

/// Consistency proof between the first m leaves and all leaves.
pub fn consistency_proof(m: usize, leaves: &[H32]) -> Vec<H32> {
    if m == 0 || m == leaves.len() {
        return vec![];
    }
    subproof(m, leaves, true)
}

/// RFC 9162, Section 2.1.4.2.
pub fn verify_consistency(first: u64, second: u64, h1: &H32, h2: &H32, proof: &[H32]) -> bool {
    if first == second {
        return proof.is_empty() && h1 == h2;
    }
    if first == 0 || first > second {
        return false;
    }
    if proof.is_empty() {
        return false;
    }
    let mut path: Vec<H32> = proof.to_vec();
    if first.is_power_of_two() {
        path.insert(0, *h1);
    }
    let (mut f, mut s) = (first - 1, second - 1);
    while f & 1 == 1 {
        f >>= 1;
        s >>= 1;
    }
    let (mut fr, mut sr) = (path[0], path[0]);
    for c in &path[1..] {
        if s == 0 {
            return false;
        }
        if f & 1 == 1 || f == s {
            fr = node(c, &fr);
            sr = node(c, &sr);
            if f & 1 == 0 {
                while f & 1 == 0 && f != 0 {
                    f >>= 1;
                    s >>= 1;
                }
            }
        } else {
            sr = node(&sr, c);
        }
        f >>= 1;
        s >>= 1;
    }
    &fr == h1 && &sr == h2 && s == 0
}

/// Incremental frontier: O(log n) amortised append, root equal to mth().
#[derive(Default, Clone)]
pub struct Frontier {
    nodes: Vec<(u64, H32)>, // (subtree size, root), sizes strictly decreasing
    pub size: u64,
}

impl Frontier {
    pub fn push(&mut self, leaf: H32) {
        self.nodes.push((1, leaf));
        self.size += 1;
        while self.nodes.len() >= 2 {
            let l = self.nodes.len();
            if self.nodes[l - 1].0 == self.nodes[l - 2].0 {
                let (sz, r) = self.nodes.pop().unwrap();
                let (_, lft) = self.nodes.pop().unwrap();
                self.nodes.push((sz * 2, node(&lft, &r)));
            } else {
                break;
            }
        }
    }
    pub fn root(&self) -> H32 {
        if self.nodes.is_empty() {
            return mth(&[]);
        }
        let mut r = self.nodes.last().unwrap().1;
        for (_, f) in self.nodes.iter().rev().skip(1) {
            r = node(f, &r);
        }
        r
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn leaves(n: usize) -> Vec<H32> {
        (0..n).map(|i| leaf_hash(&(i as u64).to_le_bytes())).collect()
    }
    #[test]
    fn frontier_matches_mth() {
        for n in 0..300 {
            let l = leaves(n);
            let mut f = Frontier::default();
            for x in &l {
                f.push(*x);
            }
            assert_eq!(f.root(), mth(&l), "n={n}");
        }
    }
    #[test]
    fn inclusion_all() {
        for n in 1..130 {
            let l = leaves(n);
            let r = mth(&l);
            for m in 0..n {
                let p = inclusion_proof(m, &l);
                assert!(verify_inclusion(m as u64, n as u64, &l[m], &p, &r));
                let bad = leaf_hash(b"x");
                assert!(!verify_inclusion(m as u64, n as u64, &bad, &p, &r));
            }
        }
    }
    #[test]
    fn consistency_all() {
        for n in 1..90 {
            let l = leaves(n);
            let r2 = mth(&l);
            for m in 1..=n {
                let r1 = mth(&l[..m]);
                let p = consistency_proof(m, &l);
                assert!(verify_consistency(m as u64, n as u64, &r1, &r2, &p), "m={m} n={n}");
                if m < n {
                    let bad = leaf_hash(b"x");
                    assert!(!verify_consistency(m as u64, n as u64, &bad, &r2, &p));
                }
            }
        }
    }
}
