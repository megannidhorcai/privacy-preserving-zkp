"""
equality_bridge.py

Generates and verifies "equality proofs" — proofs that two commitments
correspond to the same phonetic_key WITHOUT revealing the phonetic_key,
dob, postcode, or salt of either party, and WITHOUT the verifier ever
seeing anything except the two original public commitment hashes and a
final yes/no match result.

ARCHITECTURAL NOTE — read before using this in anger:
This circuit needs BOTH full private witnesses in one proof-generation
run. Here, a single "matching service" role (simulated by this Python
process) holds both witnesses in memory only long enough to build the
proof, then discards them. The VERIFIER never sees either witness or the
phonetic_key — only the final is_match boolean and the two commitment
hashes it already had. This is a real privacy improvement over comparing
plaintext phonetic keys, but it is NOT full multi-party computation: the
matching service itself is a trusted role that briefly sees both sides'
raw data. A true MPC protocol would remove even that step — documented
as future work in ISSUE_phonetic_key_leak.md.
"""

import json
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
WASM_PATH = PROJECT_ROOT / "build" / "equality_js" / "equality.wasm"
GEN_WITNESS_JS = PROJECT_ROOT / "build" / "equality_js" / "generate_witness.js"
ZKEY_PATH = PROJECT_ROOT / "keys" / "equality_final.zkey"
VERIFICATION_KEY_PATH = PROJECT_ROOT / "keys" / "equality_verification_key.json"
INPUTS_DIR = PROJECT_ROOT / "inputs"
PROOFS_DIR = PROJECT_ROOT / "proofs"
BUILD_DIR = PROJECT_ROOT / "build"


@dataclass
class EqualityProof:
    pair_id: str
    proof: dict
    public_signals: list      # [is_match, commitment_hash_a, commitment_hash_b]
    is_match_claimed: bool
    witness_time_s: float
    proof_time_s: float


def generate_equality_proof(
    pair_id: str,
    witness_a: dict,       # {"phonetic_key":.., "dob":.., "postcode":.., "salt":.., "commitment_hash":..}
    witness_b: dict,
) -> EqualityProof:
    """
    Builds an equality proof for one pair of full witnesses.
    Both witnesses are only ever passed to this single function call,
    in memory, and are never written anywhere except the ephemeral
    input.json used for witness generation (deleted by the caller if
    desired — see run_equality_demo.py for cleanup).
    """
    private_inputs = {
        "phonetic_key_a": str(witness_a["phonetic_key"]),
        "dob_a": str(witness_a["dob"]),
        "postcode_a": str(witness_a["postcode"]),
        "salt_a": str(witness_a["salt"]),
        "phonetic_key_b": str(witness_b["phonetic_key"]),
        "dob_b": str(witness_b["dob"]),
        "postcode_b": str(witness_b["postcode"]),
        "salt_b": str(witness_b["salt"]),
        "commitment_hash_a": str(witness_a["commitment_hash"]),
        "commitment_hash_b": str(witness_b["commitment_hash"]),
    }

    input_path = INPUTS_DIR / f"eq_input_{pair_id}.json"
    witness_path = BUILD_DIR / f"eq_witness_{pair_id}.wtns"
    proof_path = PROOFS_DIR / f"eq_proof_{pair_id}.json"
    public_path = PROOFS_DIR / f"eq_public_{pair_id}.json"

    with open(input_path, "w") as f:
        json.dump(private_inputs, f)

    t0 = time.time()
    subprocess.run(
        ["node", str(GEN_WITNESS_JS), str(WASM_PATH), str(input_path), str(witness_path)],
        check=True, capture_output=True, text=True,
    )
    witness_time = time.time() - t0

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

    # public_signals[0] is is_match (the circuit's declared output)
    is_match_claimed = public_signals[0] == "1"

    return EqualityProof(
        pair_id=pair_id,
        proof=proof,
        public_signals=public_signals,
        is_match_claimed=is_match_claimed,
        witness_time_s=witness_time,
        proof_time_s=proof_time,
    )


def verify_equality_proof(ep: EqualityProof) -> bool:
    """
    Verifies the equality proof cryptographically. If this returns True,
    the verifier can trust is_match_claimed WITHOUT ever having seen
    phonetic_key, dob, postcode, or salt for either record.
    """
    proof_path = PROOFS_DIR / f"eq_proof_{ep.pair_id}.json"
    public_path = PROOFS_DIR / f"eq_public_{ep.pair_id}.json"

    result = subprocess.run(
        ["snarkjs", "groth16", "verify", str(VERIFICATION_KEY_PATH),
         str(public_path), str(proof_path)],
        capture_output=True, text=True,
    )
    return "OK!" in result.stdout
