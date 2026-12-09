#!/usr/bin/env python3
"""Evidence an executor keeps, per action and over a retention period.

With HC-BLS the log server keeps one aggregate per epoch and erases the
individual signatures, so the agent's signature, the executor's acceptance
and its receipt signature exist only in the executor's evidence; the
self-contained proof of one action and Blame case 3 depend on it. The
executor also keeps both promises and the two openings. Sizes are those of
the implementation's encodings (Table S5): statement 158 bytes, receipt 73,
BLS signature 48, Ed25519 signature 64, promise body 44, opening 32.
Plaintext requests and results are kept only for the witness-edge window
and are not counted.

usage: witness_storage.py <out.json>
"""
import json
import sys

STMT, RCPT, OPEN, PBODY = 158, 73, 32, 44
YEAR = 365 * 86400


def per_action(sig):
    signatures = 3 * sig                      # agent, acceptance, receipt
    promises = 2 * (PBODY + sig)
    return {"records": STMT + RCPT, "signatures": signatures, "promises": promises, "openings": 2 * OPEN,
            "total": STMT + RCPT + signatures + promises + 2 * OPEN, "custody_only": signatures}


def main(dst):
    out = {}
    for scheme, sig in (("hc_bls", 48), ("wdal_ed", 64)):
        a = per_action(sig)
        a["seven_years_gb"] = {str(r): a["total"] * r * 7 * YEAR / 1e9 for r in (0.1, 1, 10, 100)}
        a["seven_years_custody_gb"] = {str(r): a["custody_only"] * r * 7 * YEAR / 1e9 for r in (0.1, 1, 10, 100)}
        out[scheme] = a
    # with WDAL-Ed the log server keeps every individual signature itself
    out["wdal_ed"]["log_keeps_signatures"] = True
    out["hc_bls"]["log_keeps_signatures"] = False
    json.dump(out, open(dst, "w"), indent=1)
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main(sys.argv[1])
