//! Timing helpers: median and interquartile range over repeated runs.

use std::time::Instant;

#[derive(Debug, Clone, serde::Serialize)]
pub struct Summary {
    pub median_us: f64,
    pub q1_us: f64,
    pub q3_us: f64,
    pub p95_us: f64,
    pub p99_us: f64,
    pub runs: usize,
}

pub fn summarize(mut xs: Vec<f64>) -> Summary {
    xs.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let q = |p: f64| {
        let idx = p * (xs.len() - 1) as f64;
        let (lo, hi) = (idx.floor() as usize, idx.ceil() as usize);
        xs[lo] + (xs[hi] - xs[lo]) * (idx - lo as f64)
    };
    Summary { median_us: q(0.5), q1_us: q(0.25), q3_us: q(0.75), p95_us: q(0.95), p99_us: q(0.99), runs: xs.len() }
}

/// Run f `warm` times untimed, then `runs` times timed (microseconds).
pub fn bench<F: FnMut()>(warm: usize, runs: usize, mut f: F) -> Summary {
    for _ in 0..warm {
        f();
    }
    let mut xs = Vec::with_capacity(runs);
    for _ in 0..runs {
        let t = Instant::now();
        f();
        xs.push(t.elapsed().as_secs_f64() * 1e6);
    }
    summarize(xs)
}
