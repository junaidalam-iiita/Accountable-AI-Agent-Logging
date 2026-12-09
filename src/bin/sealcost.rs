//! Cost of the log server's consistency proof at the log sizes reached in
//! the replays. The prototype recomputes the proof from all leaves (time
//! linear in the log size); a log server that stores interior nodes needs
//! O(log n) hashes. Reported in the epoch-length discussion of RQ3.
//!
//! usage: sealcost [n1,n2,...]   (default: the replays' final log sizes)

use serde_json::json;
use wdal::merkle::{consistency_proof, leaf_hash};
use wdal::stats::bench;

fn main() {
    // default: the final log sizes of the two replays
    let from = |p: &str| -> Option<usize> {
        let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(p).ok()?).ok()?;
        v["records"].as_u64().map(|x| x as usize)
    };
    let sizes: Vec<usize> = std::env::args()
        .nth(1)
        .map(|s| s.split(',').map(|x| x.parse().unwrap()).collect())
        .unwrap_or_else(|| {
            [from("results/replay_E10.json"), from("results/replay_all_E60.json")].into_iter().flatten().collect()
        });
    let mut out = vec![];
    for n in sizes {
        let leaves: Vec<_> = (0..n as u64).map(|i| leaf_hash(&i.to_le_bytes())).collect();
        // previous checkpoint 30 records back, as at the end of a typical epoch
        let m = n.saturating_sub(30).max(1);
        let s = bench(3, 21, || {
            std::hint::black_box(consistency_proof(m, &leaves));
        });
        out.push(json!({"n": n, "consistency_proof": s}));
    }
    let s = serde_json::to_string_pretty(&out).unwrap();
    std::fs::create_dir_all("results").unwrap();
    std::fs::write("results/sealcost.json", &s).unwrap();
    println!("{s}");
}
