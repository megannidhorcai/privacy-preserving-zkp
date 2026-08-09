"""
run_equality_v2_demo.py

End-to-end demo of the FIXED equality circuit (equality_v2.circom).
Mirrors the structure of the existing run_equality_demo.py, but exercises
both fixes:

  FIX #1 — full quasi-identifier match: builds a genuine cross-silo match
  ("Sean O'Neill" / PSNI vs "Sean Oneill" / Women's Aid, same DOB/postcode)
  and a genuine near-miss (same phonetic name, DIFFERENT DOB — must NOT
  match under v2, even though it WOULD have incorrectly matched under v1).

  FIX #2 — registry binding: builds a small Merkle registry per silo,
  proves inclusion of each commitment, and additionally demonstrates that
  a fabricated commitment (never actually published to the registry)
  fails to produce a valid proof at all.

Requires: node, snarkjs, and the compiled circuit + trusted-setup keys
(run run_trusted_setup.sh first, or point ZKEY_PATH at the demo-scale
keys if you're just sanity-checking the logic).
"""

import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from field_encoding import phonetic_to_field, dob_to_field, postcode_to_field, generate_salt_field
from zkp_system_original import normalise_name, normalise_dob, normalise_postcode
from merkle_registry import MerkleRegistry

PROJECT_ROOT = Path(__file__).resolve().parent.parent
BUILD_DIR = PROJECT_ROOT / "build2"
KEYS_DIR = PROJECT_ROOT / "keys"
INPUTS_DIR = PROJECT_ROOT / "inputs"
PROOFS_DIR = PROJECT_ROOT / "proofs"
INPUTS_DIR.mkdir(exist_ok=True)
PROOFS_DIR.mkdir(exist_ok=True)

# Set CIRCUIT_LEVELS to match whichever compiled circuit you're pointing at:
#   4  -> equality_v2_demo (fast, sandbox-friendly, this file's default)
#   13 -> equality_v2 (production — after running run_trusted_setup.sh)
CIRCUIT_LEVELS = 4
CIRCUIT_NAME = "equality_v2_demo" if CIRCUIT_LEVELS == 4 else "equality_v2"

WASM_PATH = BUILD_DIR / f"{CIRCUIT_NAME}_js" / f"{CIRCUIT_NAME}.wasm"
GEN_WITNESS_JS = BUILD_DIR / f"{CIRCUIT_NAME}_js" / "generate_witness.js"
ZKEY_PATH = KEYS_DIR / f"{CIRCUIT_NAME}_final.zkey"
VERIFICATION_KEY_PATH = KEYS_DIR / f"{CIRCUIT_NAME}_verification_key.json"


def build_witness_fields(name: str, dob_iso: str, postcode: str):
    """Turns a raw record into the field-encoded (phonetic_key, dob, postcode)
    triple AND the human-readable phonetic key (for building the registry
    leaf and for printing what's happening)."""
    _cleaned, phonetic_key = normalise_name(name)
    norm_dob = normalise_dob(dob_iso)
    norm_postcode = normalise_postcode(postcode)
    return {
        "phonetic_key": phonetic_to_field(phonetic_key),
        "dob": dob_to_field(norm_dob),
        "postcode": postcode_to_field(norm_postcode),
        "salt": generate_salt_field(),
    }, phonetic_key


def poseidon4(a: int, b: int, c: int, d: int) -> int:
    """Computes the same Poseidon(4) commitment the circuit computes, so we
    can build registry leaves in Python before proving anything."""
    helper = Path(__file__).resolve().parent / "poseidon_helper.js"
    result = subprocess.run(
        ["node", str(helper), f"{a},{b},{c},{d}"],
        check=True, capture_output=True, text=True,
    )
    return int(result.stdout.strip())


def run_equality_proof(pair_id: str, wa: dict, wb: dict,
                        path_a, idx_a, root_a, path_b, idx_b, root_b) -> dict:
    private_inputs = {
        "phonetic_key_a": str(wa["phonetic_key"]),
        "dob_a": str(wa["dob"]),
        "postcode_a": str(wa["postcode"]),
        "salt_a": str(wa["salt"]),
        "path_elements_a": [str(x) for x in path_a],
        "path_indices_a": [str(x) for x in idx_a],
        "phonetic_key_b": str(wb["phonetic_key"]),
        "dob_b": str(wb["dob"]),
        "postcode_b": str(wb["postcode"]),
        "salt_b": str(wb["salt"]),
        "path_elements_b": [str(x) for x in path_b],
        "path_indices_b": [str(x) for x in idx_b],
        "registry_root_a": str(root_a),
        "registry_root_b": str(root_b),
    }

    input_path = INPUTS_DIR / f"eqv2_input_{pair_id}.json"
    witness_path = BUILD_DIR / f"eqv2_witness_{pair_id}.wtns"
    proof_path = PROOFS_DIR / f"eqv2_proof_{pair_id}.json"
    public_path = PROOFS_DIR / f"eqv2_public_{pair_id}.json"

    with open(input_path, "w") as f:
        json.dump(private_inputs, f)

    gen = subprocess.run(
        ["node", str(GEN_WITNESS_JS), str(WASM_PATH), str(input_path), str(witness_path)],
        capture_output=True, text=True,
    )
    if gen.returncode != 0:
        return {"pair_id": pair_id, "witness_ok": False, "stderr": gen.stderr}

    prove = subprocess.run(
        ["snarkjs", "groth16", "prove", str(ZKEY_PATH), str(witness_path),
         str(proof_path), str(public_path)],
        capture_output=True, text=True,
    )
    if prove.returncode != 0:
        return {"pair_id": pair_id, "witness_ok": True, "proof_ok": False, "stderr": prove.stderr}

    verify = subprocess.run(
        ["snarkjs", "groth16", "verify", str(VERIFICATION_KEY_PATH),
         str(public_path), str(proof_path)],
        capture_output=True, text=True,
    )
    with open(public_path) as f:
        public_signals = json.load(f)

    return {
        "pair_id": pair_id,
        "witness_ok": True,
        "proof_ok": True,
        "proof_verified": "OK!" in verify.stdout,
        "is_match_claimed": public_signals[0] == "1",
    }


def main():
    print(f"Using circuit: {CIRCUIT_NAME} (levels={CIRCUIT_LEVELS})\n")

    # --- Build two silo registries, each with a few dummy leaves plus the
    #     real records we care about, so the demo isn't a trivial 1-leaf tree ---
    records = {
        # (name, dob, postcode)
        "psni_1": ("Sean O'Neill", "1985-03-15", "BT1 2AB"),
        "wa_1":   ("Sean Oneill",   "1985-03-15", "BT1 2AB"),   # genuine match (name variant, same DOB/postcode)
        "wa_2":   ("Sean Oneill",   "1990-07-01", "BT1 2AB"),   # SAME phonetic name, DIFFERENT dob
                                                                  # -> must NOT match under v2 (would have
                                                                  #    incorrectly matched under v1)
    }

    witnesses = {}
    for rid, (name, dob, postcode) in records.items():
        w, phon = build_witness_fields(name, dob, postcode)
        w["commitment"] = poseidon4(w["phonetic_key"], w["dob"], w["postcode"], w["salt"])
        witnesses[rid] = w
        print(f"{rid}: name={name!r} dob={dob} postcode={postcode!r} phonetic_key={phon!r} "
              f"commitment={w['commitment']}")

    # PSNI registry: just psni_1 (plus padding leaves)
    psni_registry = MerkleRegistry([witnesses["psni_1"]["commitment"], 999, 888, 777], levels=CIRCUIT_LEVELS)
    # Women's Aid registry: wa_1 and wa_2 (plus padding)
    wa_leaves = [witnesses["wa_1"]["commitment"], witnesses["wa_2"]["commitment"], 555, 444]
    wa_registry = MerkleRegistry(wa_leaves, levels=CIRCUIT_LEVELS)

    print(f"\npsni_registry.root = {psni_registry.root}")
    print(f"wa_registry.root   = {wa_registry.root}\n")

    psni1_path, psni1_idx = psni_registry.inclusion_path(0)
    wa1_path, wa1_idx = wa_registry.inclusion_path(0)
    wa2_path, wa2_idx = wa_registry.inclusion_path(1)

    print("=== TEST 1: genuine cross-silo match (psni_1 vs wa_1) ===")
    r1 = run_equality_proof(
        "test1_genuine_match", witnesses["psni_1"], witnesses["wa_1"],
        psni1_path, psni1_idx, psni_registry.root,
        wa1_path, wa1_idx, wa_registry.root,
    )
    print(r1)
    assert r1["proof_verified"] and r1["is_match_claimed"], "Expected TEST 1 to verify as a match"
    print("PASS: proof verified, is_match=True, as expected.\n")

    print("=== TEST 2: same phonetic name, DIFFERENT dob (psni_1 vs wa_2) ===")
    print("    (this is exactly the false-positive case v1's circuit would have missed)")
    r2 = run_equality_proof(
        "test2_dob_mismatch", witnesses["psni_1"], witnesses["wa_2"],
        psni1_path, psni1_idx, psni_registry.root,
        wa2_path, wa2_idx, wa_registry.root,
    )
    print(r2)
    assert r2["proof_verified"] and not r2["is_match_claimed"], \
        "Expected TEST 2 to verify successfully but report is_match=False"
    print("PASS: proof verified, is_match=False — v2 correctly rejects the DOB mismatch.\n")

    print("=== TEST 3: fabricated commitment not in any registry ===")
    # NOTE: the circuit has NO input that lets a caller directly assert a
    # commitment value — hasher_b always recomputes the leaf from the real
    # private fields (phonetic_key/dob/postcode/salt). That's the point:
    # you cannot just claim a commitment, you must prove a preimage. So to
    # genuinely fabricate a record, we need different underlying field
    # values (a person who was never actually committed to the registry)
    # paired with an inclusion path that belongs to someone else's real
    # leaf. The mismatch should make the Merkle constraint unsatisfiable.
    fake_witness, _ = build_witness_fields("Completely Different Person", "1970-01-01", "ZZ9 9ZZ")
    r3 = run_equality_proof(
        "test3_fabricated_commitment", witnesses["psni_1"], fake_witness,
        psni1_path, psni1_idx, psni_registry.root,
        wa1_path, wa1_idx, wa_registry.root,  # wa_1's real path, but NOT wa_1's data
    )
    print(r3)
    assert not r3["witness_ok"], "Expected witness generation to fail for a non-registered commitment"
    print("PASS: witness generation correctly failed — a commitment never published to the "
          "registry cannot be used in a proof.\n")

    print("All three tests behaved as expected.")


if __name__ == "__main__":
    main()
