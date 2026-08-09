# Privacy-Preserving Cross-Silo Intelligence

This repository hosts the code and technical documentation for **Megan D'Arcy's (40302488)** dissertation, completed as a component of the **MSc in Applied Cybersecurity**.

The project focuses on enabling secure data linkage between siloed organizations in Northern Ireland (PSNI and Women's Aid) using ZKPs to identify serial domestic abuse perpetrators while maintaining victim anonymity.

# Prerequisites
- All dependencies are listed in the `requirements.txt` file.
- Python 3.10 or higher is required for cryptographic library compatibility.
- Node.js 18+ and Rust/Cargo are also required- see **Setup** below.

# Branch and Documentation Conventions
Branching will follow the format:
- **Main Branch**: `main` (Stable, peer-reviewed code)
- **Feature Branches**: `feat/123/description-of-feature`
- **Bug Fixes**: `bug/123/description-of-bug`

# Ethics & Data Statement

## Data used in this repository

**This repository contains and uses only synthetic data.** No real PSNI
records, no real Women's Aid records, and no real survivor or perpetrator
data have been used at any point in the development of this prototype.

The synthetic dataset referenced in the demo scripts and dissertation
(1,000 "Police" records, 250 "NGO" records, with a deliberate 10% overlap
to model serial perpetrators across silos) was generated using:
- Historical NISRA baby name registry records (1997–2025)
- NI Census demographic distributions
- Post-stratification re-weighting to preserve realistic demographic
  dependencies without representing any real individual

No record in the synthetic dataset corresponds to, or was derived from,
any real person, case file, or incident report.

## Ethics clearance

Ethics clearance for this project was secured as part of Sprint 1
(Feb 26 – Mar 11), covering the research scope, the synthetic data
generation approach, and the intersection criteria (name, date of birth,
postcode) used throughout.

## Rules for anyone extending this repository

If this codebase is ever extended to work with real data (e.g. a future
pilot with actual PSNI/Women's Aid cooperation), the following must happen
before any real data touches this code:

1. A new, separate ethics review covering real-data use specifically-
   the original clearance covers synthetic data only and does not extend
   to real records.
2. Legal review against GDPR Article 9 (Special Category Data) and the UK
   Data Protection Act 2018, since domestic abuse case data engages both.
3. A proper multi-party trusted setup ceremony- the current keys in this
   repo come from a solo, local ceremony and must never be reused for any
   real deployment (see "Known limitations" below).

## Contact

Questions on the ethics scope of this project should go to the project
supervisor, Dr. Ciara Rafferty (c.m.rafferty@qub.ac.uk), or the student
researcher, Megan D'Arcy (mdarcy05@qub.ac.uk).

# ZKP Cross-Silo Pattern Detection- Working Prototype

Real Groth16 zero-knowledge proof implementation for cross-silo perpetrator
pattern detection, built on top of the existing Python fuzzy-matching
pipeline. This replaces the earlier SHA-256/HMAC simulation with an actual
Circom + SnarkJS Groth16 circuit.

## What this is (and isn't)

**Real:**
- The `commitment.circom` circuit is a genuine Groth16 arithmetic circuit,
  compiled with Circom 2.2.3.
- The `equality.circom` circuit is a second, genuine Groth16 circuit that
  proves two commitments share the same `phonetic_key` without revealing
  it (see "Resolved- phonetic-key leak" below).
- The trusted setup (Powers of Tau + circuit-specific phase 2) actually
  ran, for both circuits.
- `circuit_bridge.py` and `equality_bridge.py` call real `snarkjs`/`node`
  processes to generate and verify real proofs- nothing is mocked.
- Verification (`snarkjs groth16 verify`) is a genuine cryptographic check,
  not a string comparison.

**Known limitations :**
- **Fuzzy matching happens outside the circuit.** Double Metaphone and
  Levenshtein normalisation run in plain Python before commitment. The
  circuit only ever sees pre-normalised field elements. 
- **Trusted setup was run solo, for this prototype only.** A production
  deployment needs a proper multi-party ceremony with contributions
  destroyed ("toxic waste"), not a single local contribution like this
  one.
- **The equality circuit's matching-service role is trusted, but not
  fully MPC.** `equality_bridge.py` closes the phonetic-key leak (see
  below) but still requires a single trusted process to briefly hold
  both silos' full witnesses in memory to generate the equality proof.
  The verifier never sees this data- only the final proof and boolean
  result- but the matching-service role itself is a trust assumption. True multi-party computation, where no
  single party ever holds both witnesses, would remove this too, but is
  out of scope for this prototype.

## Resolved- phonetic-key leak

The original prototype required the verifier to compare `phonetic_key`
values in plaintext to group cross-silo matches- meaning the verifier
learned more than a bare pattern-match count 

This has been closed with a second circuit, `circuits/equality.circom`
(`python/equality_bridge.py`), which proves two commitments share the
same underlying `phonetic_key` **without** revealing it, `dob`,
`postcode`, or `salt` to the verifier- only a boolean `is_match` result
crosses that boundary.

Verified against a genuine cross-silo match ("Sean O'Neill" / PSNI vs
"Sean Oneill" / Women's Aid- a punctuation-only name variant) and a
genuine non-match (two unrelated people), both behaving correctly. See
`python/run_equality_demo.py`.

## Requirements

- Node.js 18+
- Rust/Cargo (only needed once, to build Circom from source)
- Python 3.10+
- `jellyfish`, `metaphone` (Python packages- existing fuzzy-matching deps)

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


## Project structure

```
├── README.md
├── basic_implementation
│   └── zkp-perpetrator-registry
│       └── zkp_system.py
├── data
│   ├── psni_database.csv
│   └── womens_aid_database.csv
├── fuzzy_investigation
│   ├── fuzzy_zkp_investigation.ipynb
│   └── realistic_ni_synthetic_data.csv
├── implementation
│   └── zkp_deliverable
│       ├── README.md
│       ├── build
│       ├── circuits
│       │   ├── commitment.circom
│       │   └── equality.circom
│       ├── inputs
│       ├── keys
│       ├── proofs
│       ├── python
│       │   ├── circuit_bridge.py
│       │   ├── equality_bridge.py
│       │   ├── field_encoding.py
│       │   ├── run_equality_demo.py
│       │   ├── run_real_pipeline_demo.py
│       │   └── zkp_system_original.py
│       └── requirements.txt
├── package-lock.json
├── package.json
└── showcase
    ├── README.md
    ├── build
    ├── circuits
    ├── inputs
    ├── keys
    ├── proofs
    ├── python
    └── showcase.ipynb
```



## Rebuilding the circuit and keys from scratch

```bash
# Compile both circuits
circom circuits/commitment.circom --r1cs --wasm --sym -o build/
circom circuits/equality.circom --r1cs --wasm --sym -o build/

# Trusted setup- Powers of Tau (universal phase, shared by both circuits)
snarkjs powersoftau new bn128 12 keys/pot12_0000.ptau
snarkjs powersoftau contribute keys/pot12_0000.ptau keys/pot12_final.ptau --name="contribution"
snarkjs powersoftau prepare phase2 keys/pot12_final.ptau keys/pot12_prepared.ptau

# Trusted setup- commitment circuit (Groth16 only)
snarkjs groth16 setup build/commitment.r1cs keys/pot12_prepared.ptau keys/commitment_0000.zkey
snarkjs zkey contribute keys/commitment_0000.zkey keys/commitment_final.zkey --name="contribution"
snarkjs zkey export verificationkey keys/commitment_final.zkey keys/verification_key.json

# Trusted setup- equality circuit (Groth16 only, reuses the same Powers of Tau)
snarkjs groth16 setup build/equality.r1cs keys/pot12_prepared.ptau keys/equality_0000.zkey
snarkjs zkey contribute keys/equality_0000.zkey keys/equality_final.zkey --name="contribution"
snarkjs zkey export verificationkey keys/equality_final.zkey keys/equality_verification_key.json
```

## Running the demo

```bash
cd implementation/zkp_deliverable

# Commitment circuit: per-record proof generation + verification
python3 python/run_real_pipeline_demo.py

# Equality circuit: cross-silo matching without revealing phonetic_key
python3 python/run_equality_demo.py
```

`run_real_pipeline_demo.py` runs the sample PSNI/Women's Aid dataset
through real proof generation and verification, and prints:
- per-record witness/proof generation timing for benchmarking
- cross-silo pattern grouping by phonetic key
- which records get flagged as a corroborated pattern (≥2 independent
  proofs)

`run_equality_demo.py` tests the equality circuit against a genuine
cross-silo match and a genuine non-match, confirming both are handled
correctly without the verifier ever seeing `phonetic_key`, `dob`,
`postcode`, or `salt`.

### Showcase notebook

A single self-contained notebook, `showcase/showcase.ipynb`, walks
through both circuits end-to-end- commitment proof generation, fuzzy
matching correctness (including a worked example of a false-positive
risk correctly avoided), the equality circuit, a full cross-silo pipeline
run, basic performance timing, and an adversarial/malformed-input test.
To run it:

```bash
cd showcase
pip install jupyter --break-system-packages
jupyter notebook showcase.ipynb
```
Run cells top to bottom; see `showcase/README.md` for more detail.

## Circuit stats

**Commitment circuit** (`commitment.circom`):
- **Constraints:** 736
- **Private inputs:** 4 (`phonetic_key`, `dob`, `postcode`, `salt`)
- **Public outputs:** 1 (`commitment_hash`)
- **Hash function:** Poseidon (SNARK-friendly- SHA-256 would be far more
  expensive to encode as circuit constraints)

**Equality circuit** (`equality.circom`):
- **Constraints:** 1,475
- **Private inputs:** 8 (full witness for both sides:
  `phonetic_key`/`dob`/`postcode`/`salt` × 2)
- **Public inputs:** 2 (`commitment_hash_a`, `commitment_hash_b`)
- **Public outputs:** 1 (`is_match`)

Measured on this machine: commitment-circuit witness generation ≈
60–70ms/record, proof generation ≈ 800–900ms/record. Both scale roughly
linearly with record count for this circuit size, though this hasn't
been benchmarked at the full 1,000+250 synthetic dataset scale yet.

## A note on fuzzy matching and name pairs

Fuzzy matching is designed to catch **spelling/formatting variants of the
same name**- e.g. "O'Neill" vs "Oneill" (punctuation), or "Doherty" vs
"Docherty" (one-character edit). It is not designed to, and should not,
match genuinely different names to each other- e.g. "O'Neill" and
"O'Neal" are different surnames, and "Sean" and "Shaun" are different
first names, not variants of one another. Always verify the Double
Metaphone output first (`python/field_encoding.py` has no phonetic logic
itself- see `zkp_system_original.normalise_name` for that) rather than
assuming two similar-sounding names should bucket together before using
an example pair in a demo, talk, or dissertation claim. In this system, a
false match linking two different people is a far more serious failure
mode than a missed match.

## Repository hygiene

- `.gitignore` excludes `node_modules/`, `__pycache__/`, intermediate
  `.ptau` files, and regenerable witness/input/proof JSON files-
  regenerate these locally via the setup steps above rather than
  committing them.
- `.gitlab-ci.yml` recompiles both circuits and reruns the demos on every
  push, as a smoke test that the toolchain and circuits still work
  together. It repeats a full trusted setup on every CI run purely for
  testing- CI-generated keys are disposable and are **not** the same as
  the `keys/*_final.zkey` files checked into this repo, which should be
  treated as the canonical ones for this dissertation.
