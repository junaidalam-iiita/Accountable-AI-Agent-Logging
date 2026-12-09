#!/usr/bin/env python3
"""False timeout statements (Blame case 9) as a function of the delay
bound Delta.

A committee member that relays a submission signs a timeout statement if no
promise or signed rejection arrives within 2*Delta of its forwarding. For an
honest log server, the time to an answer is one round trip plus the log
server's processing. We take the measured distribution of the witness's
added time per action across the emulated WAN (50 ms RTT, +-5 ms jitter, 1%
loss with a 200 ms retransmission timeout; results/network_tail.json) and a
pessimistic variant with 5% loss per direction and exponential back-off
(200, 400, 800 ms), and estimate by Monte Carlo
  p(Delta)  = probability that one honest member signs a false timeout,
  P(Delta)  = probability that a relayed submission yields false case-9
              evidence, i.e. that at least k - f honest members time out
              (N = 7, k = 5, f = 2 corrupt members that always sign),
assuming independent delays. Missed-seal statements (case 7) need a
checkpoint to be later than the end of the next epoch; with the measured
seal time (p99 219 ms) and 60 s epochs this needs a delay of tens of
seconds and is reported for completeness.

usage: delta_sweep.py <network_tail.json> <out.json>
"""
import json
import random
import sys
from math import comb

N, K, F = 7, 5, 2
DELTAS_MS = [25, 50, 75, 100, 150, 250, 500, 1000, 10000]
TRIALS = 200000


def p_conv(p):
    honest = N - F
    need = K - F
    return sum(comb(honest, i) * p**i * (1 - p)**(honest - i) for i in range(need, honest + 1))


def main(src, dst):
    random.seed(7)
    tail = {r["rtt_ms"]: r for r in json.load(open(src))}
    emu = tail[50.0]["samples_ms"]
    base = [x for x in emu if x < 150.0]          # samples without a retransmission

    def pessimistic():
        x = random.choice(base)
        for _ in range(2):                         # two directions
            rto = 200.0
            for _ in range(3):
                if random.random() < 0.05:
                    x += rto
                    rto *= 2
                else:
                    break
        return x
    models = {"emulated_wan": lambda: random.choice(emu), "pessimistic_5pct_loss": pessimistic}
    out = {"N": N, "k": K, "f": F, "trials": TRIALS, "models": {}}
    for name, draw in models.items():
        xs = [draw() for _ in range(TRIALS)]
        rows = []
        for d in DELTAS_MS:
            p = sum(1 for x in xs if x > 2 * d) / TRIALS
            rows.append({"delta_ms": d, "p_member_false_timeout": p, "p_false_case9": p_conv(p)})
        xs.sort()
        out["models"][name] = {"p50_ms": xs[TRIALS // 2], "p99_ms": xs[int(0.99 * TRIALS)], "p9999_ms": xs[int(0.9999 * TRIALS)], "max_ms": xs[-1], "sweep": rows}
    json.dump(out, open(dst, "w"), indent=1)
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
