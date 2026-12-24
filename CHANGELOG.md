# Changelog

## v1.0-tdsc (2026-12-24, updated)

Code changes after an internal pre-submission review:

- Committee members enforce their own rules: they check the log server's signature on a checkpoint, cosign at most once per epoch and only an extension of their last cosigned checkpoint, and apply the missed-seal rule of the paper (sign when no checkpoint with k valid cosignatures is held by the deadline, even after cosigning; never cosign that epoch afterwards). The log server delivers the cosigned checkpoint to every member (`src/log.rs`, `src/sim.rs`).
- Blame admits a key chain outside the directory only through a key record with an inclusion proof under a cosigned checkpoint and a valid issuer signature (`blame_with_keys`, `KeyProof` in `src/blame.rs`); `pub_at` is no longer used by Blame.
- New tests: missed-seal rule before and after an honest seal, the selective-delivery attack, and a framing attempt through a merely published key chain (63 tests in all).
- `results/` is unchanged; it was produced by the earlier code, whose measured paths are unaffected apart from the members' extra signature check at sealing.

### Documentation in the first v1.0-tdsc tag

Release that corresponds to the manuscript "Accountable Logging of AI Agent Actions via Counterparty-Held Log Promises", submitted to IEEE Transactions on Dependable and Secure Computing.

- Code, tests, experiment drivers and raw results exactly as used for every number, table and figure of the paper and its supplement.
- README: new sections on the release tag, the reproducibility environment (hardware, compiler, dependencies, configuration) and the differences between the prototype and the paper.
- README: Blame case 7 stated with the paper's missed-seal rule; gateway overhead stated for the default HC-BLS scheme and for the Ed25519 variant.
- No change to the source code or to `results/`.

## Initial release

- First public version of the artifact.
