# ZKP Showcase Notebook

A single-notebook test/demo suite for the real Circom/SnarkJS/Groth16
implementation. Everything needed to run it (compiled circuits, trusted
setup keys, Python bridge modules) is included in this folder - no need
to rebuild anything first.

## Running it

```bash
pip install jupyter jellyfish metaphone --break-system-packages
jupyter notebook showcase.ipynb
```

Run cells top to bottom. Takes roughly 15–20 seconds total (mostly Groth16
proof generation - each proof takes ~1–3 seconds depending on machine
speed).

## What it covers

1. Toolchain sanity check (confirms circom/snarkjs and all compiled
   artifacts are present)
2. Commitment circuit - generates and verifies a real Groth16 proof
3. Fuzzy matching correctness - including a worked example of a
   false-positive risk correctly avoided (different surnames don't match)
4. Equality circuit - proves two commitments share a phonetic_key without
   revealing it, closing the leak described in `ISSUE_phonetic_key_leak.md`
   in the main project folder
5. Full cross-silo pattern detection on a small synthetic dataset
6. Basic performance timing
7. A deliberately malformed input, to check the toolchain's behaviour on
   out-of-range values (see the note in that section - it's informative,
   not a vulnerability, but worth understanding)

## Data

All names, DOBs, and postcodes used in this notebook are fabricated for
demonstration purposes only.

## If a cell fails

Most likely cause: run from a different working directory. The notebook
assumes it's launched from *this* folder (`zkp_showcase/`), since paths in
`circuit_bridge.py`/`equality_bridge.py` resolve relative to it.
