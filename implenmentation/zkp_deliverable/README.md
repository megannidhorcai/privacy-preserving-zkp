# ZKP Cross-Silo Pattern Detection — Working Prototype

Real Groth16 zero-knowledge proof implementation for cross-silo perpetrator
pattern detection, built on top of the existing Python fuzzy-matching
pipeline. This replaces the earlier SHA-256/HMAC simulation with an actual
Circom + SnarkJS Groth16 circuit.

## What this is (and isn't)

**Real:**
- The `commitment.circom` circuit is a genuine Groth16 arithmetic circuit,
  compiled with Circom 2.2.3.
- The trusted setup (Powers of Tau + circuit-specific phase 2) actually ran.
- `circuit_bridge.py` calls real `snarkjs`/`node` processes to generate and
  verify real proofs — nothing is mocked.
- Verification (`snarkjs groth16 verify`) is a genuine cryptographic check,
  not a string comparison.

**Not yet real / known limitations:**
- **Fuzzy matching happens outside the circuit.** Double Metaphone and
  Levenshtein normalisation run in plain Python before commitment. The
  circuit only ever sees pre-normalised field elements. This matches the
  architecture described in the dissertation, but it's worth being explicit
  that "inside the circuit" and "before the circuit" are different claims.
- **Trusted setup was run solo, for this prototype only.** A production
  deployment needs a proper multi-party ceremony with contributions
  destroyed ("toxic waste"), not a single local contribution like this one.
- **The equality circuit's matching-service role is trusted, but not
  fully MPC.** `equality_bridge.py` closes the phonetic-key leak
  (see "Resolved" below) but still requires a single trusted process to
  briefly hold both silos' full witnesses in memory to generate the
  equality proof. The verifier never sees this data — only the final
  proof and boolean result — but the matching-service role itself is a
  trust assumption worth being explicit about. True multi-party
  computation, where no single party ever holds both witnesses, would
  remove this too, but is out of scope for this prototype.

**Resolved — phonetic-key leak (previously an open limitation):**
- The original prototype required the verifier to compare `phonetic_key`
  values in plaintext to group cross-silo matches — meaning the verifier
  learned more than a bare pattern-match count (see the archived
  `ISSUE_phonetic_key_leak.md` for the original writeup).
- This has been closed with a second circuit, `circuits/equality.circom`
  (`python/equality_bridge.py`), which proves two commitments share the
  same underlying `phonetic_key` WITHOUT revealing it, `dob`, `postcode`,
  or `salt` to the verifier — only a boolean `is_match` result crosses
  that boundary.
- Verified against a genuine cross-silo match ("Sean O'Neill" / PSNI vs
  "Sean Oneill" / Women's Aid — a punctuation-only name variant) and a
  genuine non-match (two unrelated people), both behaving correctly. See
  `python/run_equality_demo.py`.

## Requirements

- Node.js 18+
- Rust/Cargo (only needed once, to build Circom from source)
- Python 3.10+
- `jellyfish`, `metaphone` (Python packages — existing fuzzy-matching deps)

## Setup

```bash
# 1. Build Circom (skip if you already have a circom binary)
git clone https://github.com/iden3/circom.git
cd circom && cargo build --release
cp target/release/circom /usr/local/bin/circom

# 2. Install SnarkJS and circomlib
npm install -g snarkjs
npm install circomlib   # run inside the project root

# 3. Install Python deps
pip install -r requirements.txt --break-system-packages
```

See also `ETHICS.md` for the data/ethics scope of this project (synthetic
data only), and `ISSUE_phonetic_key_leak.md` for the known cross-silo
linkability limitation, which should be opened as a tracked GitLab Issue.

## Project structure

```
circuits/
  commitment.circom       — the Groth16 circuit (Poseidon commitment)
  equality.circom          — proves two commitments share a phonetic_key
                             without revealing it (closes the leak below)
build/
  commitment.r1cs         — compiled constraint system
  commitment.sym          — symbol table
  commitment_js/          — WASM witness calculator (from circom compile)
  equality.r1cs           — compiled equality-circuit constraint system
  equality.sym
  equality_js/
keys/
  commitment_final.zkey   — proving key (from trusted setup)
  verification_key.json   — verification key
  equality_final.zkey     — proving key for the equality circuit
  equality_verification_key.json
python/
  field_encoding.py        — converts fuzzy-matched output to field elements
  circuit_bridge.py        — calls snarkjs/node to prove + verify commitments
  equality_bridge.py       — calls snarkjs/node to prove + verify equality
  zkp_system_original.py   — original fuzzy-matching pipeline (unchanged)
  run_real_pipeline_demo.py — end-to-end commitment demo
  run_equality_demo.py      — end-to-end equality-circuit demo
```

## Rebuilding the circuit and keys from scratch

```bash
# Compile
circom circuits/commitment.circom --r1cs --wasm --sym -o build/

# Trusted setup — Powers of Tau (universal phase)
snarkjs powersoftau new bn128 12 keys/pot12_0000.ptau
snarkjs powersoftau contribute keys/pot12_0000.ptau keys/pot12_final.ptau --name="contribution"
snarkjs powersoftau prepare phase2 keys/pot12_final.ptau keys/pot12_prepared.ptau

# Trusted setup — circuit-specific (Groth16 only)
snarkjs groth16 setup build/commitment.r1cs keys/pot12_prepared.ptau keys/commitment_0000.zkey
snarkjs zkey contribute keys/commitment_0000.zkey keys/commitment_final.zkey --name="contribution"
snarkjs zkey export verificationkey keys/commitment_final.zkey keys/verification_key.json
```

## Running the demo

```bash
cd python
python3 run_real_pipeline_demo.py
```

This runs the sample PSNI/Women's Aid dataset through real proof generation
and verification, and prints:
- per-record witness/proof generation timing (useful for the Sprint 11
  benchmarking chapter)
- cross-silo pattern grouping by phonetic key
- which records get flagged as a corroborated pattern (≥2 independent proofs)

## Circuit stats

- **Constraints:** 736
- **Private inputs:** 4 (`phonetic_key`, `dob`, `postcode`, `salt`)
- **Public outputs:** 1 (`commitment_hash`)
- **Hash function:** Poseidon (SNARK-friendly — SHA-256 would be far more
  expensive to encode as circuit constraints)

Measured on this machine: witness generation ≈ 60–70ms/record, proof
generation ≈ 800–900ms/record. Both scale roughly linearly with record
count for this circuit size, though this hasn't been benchmarked at the
full 5,000+2,000 synthetic dataset scale yet — that's a Sprint 11 task.

## A note on fuzzy matching and name pairs

Fuzzy matching is designed to catch **spelling/formatting variants of the
same name** — e.g. "O'Neill" vs "Oneill" (punctuation), or "Doherty" vs
"Docherty" (one-character edit). It is not designed to, and should not,
match genuinely different names to each other — e.g. "O'Neill" and
"O'Neal" are different surnames, and "Sean" and "Shaun" are different first
names, not variants of one another. If you're picking example pairs for a
demo or talk, verify the Double Metaphone output first
(`python/field_encoding.py` has no phonetic logic itself — see
`zkp_system_original.normalise_name` for that) rather than assuming two
similar-sounding names should bucket together. In this system, a false
match linking two different people is a far more serious failure mode than
a missed match.

## Known next steps (not done here)

1. Build the "equality circuit" to remove the phonetic-key leak (Phase 6
   in the project plan).
2. Benchmark against the full synthetic dataset (5,000 PSNI + 2,000 NGO
   records).
3. Run a proper multi-party trusted setup ceremony rather than a single
   local contribution.
4. Security review: attempt malformed/adversarial inputs against the
   circuit and confirm proof generation fails safely rather than
   producing a silently invalid proof.
