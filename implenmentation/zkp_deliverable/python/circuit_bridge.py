"""
circuit_bridge.py

Bridges the existing Python pipeline (fuzzy normalisation from
zkp_system_original.py) to the REAL Circom/SnarkJS Groth16 circuit.

This replaces the simulated `make_commitment` / `generate_proof` /
`verify_proof` functions (which used SHA-256 + HMAC as a stand-in)
with actual zk-SNARK witness generation, proving, and verification.

Pipeline per record:
    Record
      -> normalise_name / normalise_dob / normalise_postcode   (existing, unchanged)
      -> phonetic_to_field / dob_to_field / postcode_to_field  (new: field encoding)
      -> write input.json                                      (private witness)
      -> node generate_witness.js  (circom-generated wasm)      (compute witness)
      -> snarkjs groth16 prove                                  (real Groth16 proof)
      -> snarkjs groth16 verify                                 (real verification)
"""

import json
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

from field_encoding import (
    phonetic_to_field,
    dob_to_field,
    postcode_to_field,
    generate_salt_field,
)
from zkp_system_original import Record, normalise_name, normalise_dob, normalise_postcode

# ─────────────────────────────────────────────────────────────────────────────
# Project paths
# ─────────────────────────────────────────────────────────────────────────────

PROJECT_ROOT = Path(__file__).resolve().parent.parent
WASM_PATH = PROJECT_ROOT / "build" / "commitment_js" / "commitment.wasm"
GEN_WITNESS_JS = PROJECT_ROOT / "build" / "commitment_js" / "generate_witness.js"
ZKEY_PATH = PROJECT_ROOT / "keys" / "commitment_final.zkey"
VERIFICATION_KEY_PATH = PROJECT_ROOT / "keys" / "verification_key.json"
INPUTS_DIR = PROJECT_ROOT / "inputs"
PROOFS_DIR = PROJECT_ROOT / "proofs"
BUILD_DIR = PROJECT_ROOT / "build"


@dataclass
class RealProof:
    """A real Groth16 proof object, plus timing info for benchmarking."""
    record_id: str
    agency: str
    phonetic_key: str          # kept for human-readable debugging only —
                                # NOT sent to the verifier when using the
                                # equality circuit (see equality_bridge.py)
    proof: dict                 # the actual Groth16 proof (pi_a, pi_b, pi_c)
    public_signals: list        # the public output: [commitment_hash]
    witness_time_s: float
    proof_time_s: float
    private_witness: dict = None  # {"phonetic_key":.., "dob":.., "postcode":..,
                                   #  "salt":.., "commitment_hash":..}
                                   # Kept ONLY for feeding the equality circuit
                                   # in this same trusted process. Never sent
                                   # to any external verifier.


def record_to_private_inputs(record: Record) -> dict:
    """
    Converts a Record into the private witness inputs the circuit expects.
    Reuses the EXISTING fuzzy-normalisation logic unchanged.
    """
    _cleaned_name, phonetic_key = normalise_name(record.name)
    norm_dob = normalise_dob(record.dob)
    norm_postcode = normalise_postcode(record.postcode)

    return {
        "phonetic_key": str(phonetic_to_field(phonetic_key)),
        "dob": str(dob_to_field(norm_dob)),
        "postcode": str(postcode_to_field(norm_postcode)),
        "salt": str(generate_salt_field()),
    }, phonetic_key


def generate_real_proof(record: Record, record_id: str) -> RealProof:
    """
    Full pipeline: Record -> private inputs -> witness -> Groth16 proof.
    """
    private_inputs, phonetic_key = record_to_private_inputs(record)

    input_path = INPUTS_DIR / f"input_{record_id}.json"
    witness_path = BUILD_DIR / f"witness_{record_id}.wtns"
    proof_path = PROOFS_DIR / f"proof_{record_id}.json"
    public_path = PROOFS_DIR / f"public_{record_id}.json"

    with open(input_path, "w") as f:
        json.dump(private_inputs, f)

    # 1. Generate witness
    t0 = time.time()
    subprocess.run(
        ["node", str(GEN_WITNESS_JS), str(WASM_PATH), str(input_path), str(witness_path)],
        check=True, capture_output=True, text=True,
    )
    witness_time = time.time() - t0

    # 2. Generate Groth16 proof
    t0 = time.time()
    subprocess.run(
        ["snarkjs", "groth16", "prove", str(ZKEY_PATH), str(witness_path),
         str(proof_path), str(public_path)],
        check=True, capture_output=True, text=True,
    )
    proof_time = time.time() - t0

    with open(proof_path) as f:
        proof = json.load(f)
    with open(public_path) as f:
        public_signals = json.load(f)

    private_witness = {
        "phonetic_key": private_inputs["phonetic_key"],
        "dob": private_inputs["dob"],
        "postcode": private_inputs["postcode"],
        "salt": private_inputs["salt"],
        "commitment_hash": public_signals[0],
    }

    return RealProof(
        record_id=record_id,
        agency=record.agency,
        phonetic_key=phonetic_key,
        proof=proof,
        public_signals=public_signals,
        witness_time_s=witness_time,
        proof_time_s=proof_time,
        private_witness=private_witness,
    )


def verify_real_proof(rp: RealProof) -> bool:
    """
    Verifies a real Groth16 proof using snarkjs.
    Returns True if the proof is cryptographically valid.
    """
    proof_path = PROOFS_DIR / f"proof_{rp.record_id}.json"
    public_path = PROOFS_DIR / f"public_{rp.record_id}.json"

    result = subprocess.run(
        ["snarkjs", "groth16", "verify", str(VERIFICATION_KEY_PATH),
         str(public_path), str(proof_path)],
        capture_output=True, text=True,
    )
    return "OK!" in result.stdout
