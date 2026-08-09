"""
run_real_pipeline_demo.py

Same demo dataset as zkp_system_original.run_pipeline_demo(), but wired
through REAL Groth16 proofs (Circom + SnarkJS) instead of the SHA-256/HMAC
simulation.

Cross-silo pattern detection still groups by phonetic_key (kept public,
per the documented Phase 6 limitation — see notes at the bottom).
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from circuit_bridge import generate_real_proof, verify_real_proof
from zkp_system_original import Record

PATTERN_THRESHOLD = 2


def main():
    print("REAL ZKP PIPELINE DEMO (Circom + SnarkJS + Groth16)")
    print("=" * 60)

    psni_records = [
        Record("Sean O'Neill",   "15/03/1985", "BT1 4GT",  agency="PSNI", case_ref="PSNI-001"),
        Record("Sean Oneill",    "15/03/1985", "BT14GT",   agency="PSNI", case_ref="PSNI-002"),
        Record("James Doherty",  "22/07/1979", "BT48 7PL", agency="PSNI", case_ref="PSNI-003"),
        Record("Michael Murphy", "01/01/1990", "BT71 5AA", agency="PSNI", case_ref="PSNI-004"),
    ]

    ngo_records = [
        Record("Shaun O'Neal",   "15/03/1985", "BT1 9XX",  agency="WomensAid", case_ref="WA-001"),
        Record("James Docherty", "22/07/1979", "BT48 2YY", agency="WomensAid", case_ref="WA-002"),
        Record("Patricia Walsh", "05/09/1993", "BT9 5EE",  agency="WomensAid", case_ref="WA-003"),
    ]

    all_records = [(r, f"psni_{i}") for i, r in enumerate(psni_records)] + \
                  [(r, f"ngo_{i}") for i, r in enumerate(ngo_records)]

    print(f"\n[COMMIT + PROVE]  Generating {len(all_records)} real Groth16 proofs...\n")

    proofs = []
    total_witness_time = 0.0
    total_proof_time = 0.0

    for record, record_id in all_records:
        rp = generate_real_proof(record, record_id)
        proofs.append(rp)
        total_witness_time += rp.witness_time_s
        total_proof_time += rp.proof_time_s
        print(f"  [{rp.agency:10s}] {record_id:10s}  phonetic_key={rp.phonetic_key:10s}  "
              f"witness={rp.witness_time_s:.3f}s  proof={rp.proof_time_s:.3f}s")

    print(f"\n[VERIFY]  Verifying all {len(proofs)} proofs against the real verification key...\n")

    valid_proofs = []
    for rp in proofs:
        is_valid = verify_real_proof(rp)
        status = "VALID" if is_valid else "INVALID"
        print(f"  {rp.record_id:10s}  →  {status}")
        if is_valid:
            valid_proofs.append(rp)

    print(f"\n  {len(valid_proofs)}/{len(proofs)} proofs cryptographically verified.")

    # Cross-silo grouping (public phonetic_key only — see limitation note below)
    groups = {}
    for rp in valid_proofs:
        groups.setdefault(rp.phonetic_key, []).append(rp)

    print("\n[CROSS-SILO PATTERN DETECTION]")
    print(f"  {'Phonetic Key':<12} {'Count':>6}  {'Pattern?':<10}  Agencies")
    print("  " + "-" * 55)

    flagged_count = 0
    for phonetic_key, group in sorted(groups.items(), key=lambda kv: -len(kv[1])):
        agencies = list({rp.agency for rp in group})
        count = len(group)
        flagged = count >= PATTERN_THRESHOLD
        flagged_count += int(flagged)
        flag_str = "FLAGGED" if flagged else "ok"
        print(f"  {phonetic_key:<12} {count:>6}  {flag_str:<10}  {', '.join(agencies)}")

    print(f"\n  → {flagged_count} perpetrator(s) flagged as cross-silo pattern match.")

    print("\n[PERFORMANCE SUMMARY — Sprint 11 benchmarking data]")
    print(f"  Total witness generation time : {total_witness_time:.3f}s "
          f"({total_witness_time/len(proofs)*1000:.1f}ms/record avg)")
    print(f"  Total proof generation time    : {total_proof_time:.3f}s "
          f"({total_proof_time/len(proofs)*1000:.1f}ms/record avg)")

    print("\n[REAL ZERO-KNOWLEDGE GUARANTEE]")
    print("   Each commitment_hash is a real Groth16 public output — a Poseidon hash")
    print("   of (phonetic_key, dob, postcode, salt). The proof cryptographically")
    print("   demonstrates knowledge of these private inputs without revealing them.")
    print("   No plaintext name, DOB, or postcode ever left the Python process.")
    print()
    print("   LIMITATION (documented, not yet solved): phonetic_key itself is used")
    print("   in the clear for cross-silo grouping in this prototype. A follow-up")
    print("   'equality circuit' (Phase 6 in the project to-do list) would prove")
    print("   two commitments share a phonetic_key without revealing it at all.")


if __name__ == "__main__":
    main()
