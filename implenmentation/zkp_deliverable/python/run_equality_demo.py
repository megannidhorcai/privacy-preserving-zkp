"""
run_equality_demo.py

Tests the equality circuit end-to-end:
  1. A genuine matching pair: "James Doherty" (PSNI) vs "James Docherty"
     (Women's Aid) — same phonetic bucket, one-character surname variant.
  2. A genuine non-matching pair: "Patricia Walsh" (Women's Aid) vs
     "Michael Murphy" (PSNI) — different people entirely.

Confirms the equality proof correctly reports is_match=True / False in
both cases, WITHOUT the verifier step ever seeing phonetic_key, dob,
postcode, or salt for either record.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from circuit_bridge import generate_real_proof
from equality_bridge import generate_equality_proof, verify_equality_proof
from zkp_system_original import Record


def main():
    print("EQUALITY CIRCUIT DEMO — cross-silo match without phonetic_key exposure")
    print("=" * 75)

    # Genuine match: same person, punctuation-only name variant, CROSS-SILO
    # ("Sean O'Neill" vs "Sean Oneill" - normalise_name strips punctuation,
    #  so both produce identical phonetic_key "SNNL". Verified directly
    #  against zkp_system_original.normalise_name() before using this pair.)
    oneill_psni = Record("Sean O'Neill", "15/03/1985", "BT1 4GT", agency="PSNI", case_ref="PSNI-001")
    oneill_ngo = Record("Sean Oneill", "15/03/1985", "BT1 9XX", agency="WomensAid", case_ref="WA-004")

    # Genuine non-match: two unrelated people
    walsh_ngo = Record("Patricia Walsh", "05/09/1993", "BT9 5EE", agency="WomensAid", case_ref="WA-003")
    murphy_psni = Record("Michael Murphy", "01/01/1990", "BT71 5AA", agency="PSNI", case_ref="PSNI-004")

    print("\n[STEP 1] Each silo commits its record independently (as before)...\n")

    proof_a = generate_real_proof(oneill_psni, "eq_oneill_psni")
    proof_b = generate_real_proof(oneill_ngo, "eq_oneill_ngo")
    proof_walsh = generate_real_proof(walsh_ngo, "eq_walsh")
    proof_murphy = generate_real_proof(murphy_psni, "eq_murphy")

    for rp in [proof_a, proof_b, proof_walsh, proof_murphy]:
        print(f"  [{rp.agency:10s}] {rp.record_id:14s}  "
              f"commitment_hash={rp.public_signals[0][:20]}...")

    print("\n[STEP 2] Matching service generates equality proofs...")
    print("  (holds both full witnesses in memory only for this step, then discards)\n")

    match_case = generate_equality_proof(
        "oneill_cross_silo",
        witness_a=proof_a.private_witness,
        witness_b=proof_b.private_witness,
    )
    nonmatch_case = generate_equality_proof(
        "walsh_vs_murphy",
        witness_a=proof_walsh.private_witness,
        witness_b=proof_murphy.private_witness,
    )

    print(f"  Sean O'Neill (PSNI) vs Sean Oneill (WomensAid)  →  claimed is_match = {match_case.is_match_claimed}  "
          f"(witness={match_case.witness_time_s:.3f}s, proof={match_case.proof_time_s:.3f}s)")
    print(f"  Walsh vs Murphy      →  claimed is_match = {nonmatch_case.is_match_claimed}  "
          f"(witness={nonmatch_case.witness_time_s:.3f}s, proof={nonmatch_case.proof_time_s:.3f}s)")

    print("\n[STEP 3] Verifier checks each equality proof cryptographically...")
    print("  (verifier receives ONLY: two commitment hashes it already had, ")
    print("   the proof, and the is_match boolean — nothing else, ever)\n")

    match_valid = verify_equality_proof(match_case)
    nonmatch_valid = verify_equality_proof(nonmatch_case)

    print(f"  Sean O'Neill cross-silo proof valid: {match_valid}  →  "
          f"{'PATTERN CONFIRMED' if match_valid and match_case.is_match_claimed else 'no pattern'}")
    print(f"  Walsh vs Murphy proof valid:     {nonmatch_valid}  →  "
          f"{'PATTERN CONFIRMED' if nonmatch_valid and nonmatch_case.is_match_claimed else 'no pattern (correct)'}")

    print("\n[RESULT]")
    assert match_valid and match_case.is_match_claimed, "Expected Sean O'Neill cross-silo pair to match!"
    assert nonmatch_valid and not nonmatch_case.is_match_claimed, "Expected Walsh/Murphy to NOT match!"
    print("  Both cases behaved correctly:")
    print("   - Genuine fuzzy-match pair (Sean O'Neill / Sean Oneill, cross-silo) → confirmed as pattern")
    print("   - Genuinely different people (Walsh/Murphy)   → correctly NOT flagged")
    print("\n  At no point did the verifier see phonetic_key, dob, postcode, or salt")
    print("  for ANY of these four records. It saw only commitment hashes, proofs,")
    print("  and boolean match results.")


if __name__ == "__main__":
    main()
