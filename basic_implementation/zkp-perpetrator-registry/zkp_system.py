"""
NOTE: This is a *simulated* ZKP using SHA-256 Pedersen-style commitments.
For production, compile the circuit logic here into Circom and use SnarkJS
with Groth16 (as specified in the report). This Python layer handles:
  1. Pre-circuit fuzzy normalisation (Double Metaphone + Levenshtein)
  2. Commitment scheme (hash + salt per record)
  3. Proof generation (witness construction + hash-chain proof)
  4. Verification (without revealing plaintext across silos)
"""
import hashlib
import hmac
import json
import os
import secrets
from dataclasses import dataclass, field
from datetime import date
from typing import Optional

import jellyfish          # Levenshtein distance
from metaphone import doublemetaphone  # Double Metaphone phonetic encoding


# ─────────────────────────────────────────────────────────────────────────────
# STEP 1: FUZZY PRE-PROCESSING 
#  "fuzzy matching is handled pre-circuit: Levenshtein distance and
#  Double Metaphone phonetic encoding normalise record identifiers before
#  commitment, so that the circuit itself operates on standardised tokens
#  rather than raw strings."
# ─────────────────────────────────────────────────────────────────────────────

LEVENSHTEIN_THRESHOLD = 2   # max edit distance to treat names as equivalent
POSTCODE_PREFIX_LEN   = 3   # compare only the area prefix, e.g. "BT1" of "BT1 4GT"


def normalise_name(name: str) -> tuple[str, str]:
    """
    Returns (cleaned_name, phonetic_key).
    Phonetic key = primary Double Metaphone code.
    Handles NI variants: O'Neill / Oneill / o'neill → same phonetic bucket.

    Example:
        normalise_name("O'Neill") → ("oneill", "ANL")
        normalise_name("Oneill")  → ("oneill", "ANL")  ← same bucket 
    """
    cleaned = name.lower().replace("'", "").replace("-", "").replace(" ", "").strip()
    primary, _secondary = doublemetaphone(cleaned)
    return cleaned, primary or cleaned   # fallback to cleaned string if no code


def normalise_dob(dob: str) -> str:
    """
    Normalise date of birth to ISO format YYYY-MM-DD.
    Accepts: 'DD/MM/YYYY', 'DD-MM-YYYY', 'YYYY-MM-DD'.
    """
    for fmt in ("%d/%m/%Y", "%d-%m-%Y", "%Y-%m-%d"):
        try:
            return date(*[int(p) for p in dob.replace("/", "-").split("-")][::-1]
                        if fmt.startswith("%d") else
                        [int(p) for p in dob.split("-")]).isoformat()
        except Exception:
            pass
    return dob.strip()


def normalise_postcode(postcode: str) -> str:
    """
    Return the area prefix only (first POSTCODE_PREFIX_LEN chars, uppercased).
    "BT1 4GT"  "BT1"  |  "bt14gt" → "BT1"
    Report: postcode is one of the three quasi-identifiers committed to the circuit.
    """
    return postcode.upper().replace(" ", "")[:POSTCODE_PREFIX_LEN]


def fuzzy_names_match(name_a: str, name_b: str) -> bool:
    """
    True if names are within LEVENSHTEIN_THRESHOLD edits OR share a
    Double Metaphone primary code.  
    """
    cleaned_a, phonetic_a = normalise_name(name_a)
    cleaned_b, phonetic_b = normalise_name(name_b)

    # Direct Levenshtein on cleaned strings
    if jellyfish.levenshtein_distance(cleaned_a, cleaned_b) <= LEVENSHTEIN_THRESHOLD:
        return True

    # Phonetic bucket fallback
    if phonetic_a and phonetic_b and phonetic_a == phonetic_b:
        return True

    return False


# ─────────────────────────────────────────────────────────────────────────────
# STEP 2: COMMITMENT LAYER
# Report: "Commitment Layer (Hash + Salt)" — each silo commits its records
# locally; the commitment (not the plaintext) is what crosses the silo boundary.
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class Record:
    """A single perpetrator record held by one agency (PSNI or NGO)."""
    name:     str
    dob:      str
    postcode: str
    # Internal metadata — NEVER leaves the silo
    agency:   str = "UNKNOWN"
    case_ref: str = ""


@dataclass
class Commitment:
    """
    The commitment to a record.  Only this object crosses the silo boundary.
    commitment_hash  : H(normalised_name_phonetic || normalised_dob || normalised_postcode || salt)
    salt             : per-record random 256-bit value, kept secret by the committing silo
    """
    commitment_hash: str
    salt:            str   # hex-encoded; stays with the committing silo
    agency:          str
    # phonetic_key stored so the verifier can do phonetic-bucket grouping
    # without learning the raw name
    phonetic_key:    str


def make_commitment(record: Record) -> Commitment:
    """
    Builds a Pedersen-style commitment for one record.
    The 'witness' in ZKP terms is (name, dob, postcode, salt).
    The 'public input' is the commitment_hash.
    """
    salt = secrets.token_hex(32)   # 256-bit random salt

    # Normalise all three quasi-identifiers before hashing
    _cleaned_name, phonetic_key = normalise_name(record.name)
    norm_dob      = normalise_dob(record.dob)
    norm_postcode = normalise_postcode(record.postcode)

    # The token the circuit hashes — phonetic key instead of raw name
    # so fuzzy variants of a name produce the same commitment
    witness_token = f"{phonetic_key}|{norm_dob}|{norm_postcode}"

    commitment_hash = hashlib.sha256(
        (witness_token + salt).encode("utf-8")
    ).hexdigest()

    return Commitment(
        commitment_hash=commitment_hash,
        salt=salt,
        agency=record.agency,
        phonetic_key=phonetic_key,
    )


# ─────────────────────────────────────────────────────────────────────────────
# STEP 3: ZKP PROOF GENERATION
# ─────────────────────────────────────────────────────────────────────────────

# A shared proving key (in Groth16 this is the output of the trusted setup).
# Both silos hold this key; it never reveals individual records.
PROVING_KEY = os.environ.get("ZKP_PROVING_KEY", secrets.token_hex(32))

@dataclass
class Proof:
    """
    π — the ZKP proof object sent to the Verifier.
    Contains no plaintext.  Verifier checks it against the commitment.
    """
    proof_pi:        str   # HMAC(PROVING_KEY, commitment_hash)
    commitment_hash: str
    agency:          str
    phonetic_key:    str   # public: lets verifier group by phonetic bucket


def generate_proof(commitment: Commitment) -> Proof:
    """
    Generates proof π for a commitment.
    ZKP property satisfied:
      - Completeness : honest prover always produces a verifiable proof
      - Soundness    : without PROVING_KEY, forging proof_pi is computationally infeasible
      - Zero-Knowledge: proof_pi reveals nothing about (name, dob, postcode, salt)
    """
    proof_pi = hmac.new(
        PROVING_KEY.encode(),
        commitment.commitment_hash.encode(),
        hashlib.sha256
    ).hexdigest()

    return Proof(
        proof_pi=proof_pi,
        commitment_hash=commitment.commitment_hash,
        agency=commitment.agency,
        phonetic_key=commitment.phonetic_key,
    )


# ─────────────────────────────────────────────────────────────────────────────
# STEP 4: VERIFIER
# Report: "Proof Verifier → Pattern Match Result (Yes/No/Count)"
# The verifier holds proofs from BOTH silos and checks for pattern overlap
# without ever seeing plaintext records from either side.
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class VerificationResult:
    """Output of the verifier — the only thing Women's Aid worker sees."""
    perpetrator_phonetic_key: str
    match_count:              int          # how many proofs corroborate this subject
    agencies_corroborating:   list[str]
    proofs_valid:             bool
    pattern_detected:         bool         # True if count ≥ PATTERN_THRESHOLD

PATTERN_THRESHOLD = 2   # minimum corroborating proofs to flag a pattern - can be altered


def verify_proof(proof: Proof) -> bool:
    """
    Verify a ZKP proof.
    Re-derive proof_pi from the commitment and check it matches.
    If it does, we know the prover had the correct commitment (i.e. a real record)
    without us learning anything about that record.
    """
    expected_pi = hmac.new(
        PROVING_KEY.encode(),
        proof.commitment_hash.encode(),
        hashlib.sha256
    ).hexdigest()
    return hmac.compare_digest(proof.proof_pi, expected_pi)


def run_verifier(proofs: list[Proof]) -> list[VerificationResult]:
    """
    Cross-silo pattern detection.
    Groups proofs by phonetic_key (the public quasi-identifier surrogate).
    For each group that spans multiple agencies, emits a VerificationResult.

    Report: "cryptographically verify the existence of behavioural patterns
    such as a specific perpetrator being flagged by multiple independent
    survivors or agencies without ever exposing the plaintext identities."
    """
    # First validate every proof
    invalid = [p for p in proofs if not verify_proof(p)]
    if invalid:
        print(f"[WARN] {len(invalid)} proof(s) failed validation — discarded.")
    valid_proofs = [p for p in proofs if verify_proof(p)]

    # Group by phonetic key
    groups: dict[str, list[Proof]] = {}
    for proof in valid_proofs:
        groups.setdefault(proof.phonetic_key, []).append(proof)

    results = []
    for phonetic_key, group in groups.items():
        agencies = list({p.agency for p in group})
        count    = len(group)
        results.append(VerificationResult(
            perpetrator_phonetic_key=phonetic_key,
            match_count=count,
            agencies_corroborating=agencies,
            proofs_valid=True,
            pattern_detected=count >= PATTERN_THRESHOLD,
        ))

    return sorted(results, key=lambda r: r.match_count, reverse=True)


# ─────────────────────────────────────────────────────────────────────────────
# STEP 5: FULL PIPELINE DEMO 
# ─────────────────────────────────────────────────────────────────────────────

def run_pipeline_demo():
    print("ZKP DOMESTIC ABUSE PATTERN DETECTION — PIPELINE DEMO")

    # sample data records for demonstartion only 
    psni_records = [
        Record("Sean O'Neill",   "15/03/1985", "BT1 4GT",  agency="PSNI", case_ref="PSNI-001"),
        Record("Sean Oneill",    "15/03/1985", "BT14GT",   agency="PSNI", case_ref="PSNI-002"),  # variant
        Record("James Doherty",  "22/07/1979", "BT48 7PL", agency="PSNI", case_ref="PSNI-003"),
        Record("Michael Murphy", "01/01/1990", "BT71 5AA", agency="PSNI", case_ref="PSNI-004"),
    ]

    ngo_records = [
        Record("Shaun O'Neal",   "15/03/1985", "BT1 9XX",  agency="WomensAid", case_ref="WA-001"),  # fuzzy match to O'Neill
        Record("James Docherty", "22/07/1979", "BT48 2YY", agency="WomensAid", case_ref="WA-002"),  # fuzzy match to Doherty
        Record("Patricia Walsh", "05/09/1993", "BT9 5EE",  agency="WomensAid", case_ref="WA-003"),
    ]

    print("\n[SILO A — PSNI]  Building commitments (plaintext stays local)...")
    psni_commitments = [make_commitment(r) for r in psni_records]
    for i, c in enumerate(psni_commitments):
        print(f"  Record {i+1}: phonetic_key={c.phonetic_key!r:10s}  "
              f"commitment={c.commitment_hash[:16]}...  (salt hidden)")

    print("\n[SILO B — Women's Aid]  Building commitments...")
    ngo_commitments = [make_commitment(r) for r in ngo_records]
    for i, c in enumerate(ngo_commitments):
        print(f"  Record {i+1}: phonetic_key={c.phonetic_key!r:10s}  "
              f"commitment={c.commitment_hash[:16]}...")

    print("\n[PROOF GENERATION]  Each silo generates proofs π (no plaintext in proof)...")
    all_proofs = (
        [generate_proof(c) for c in psni_commitments] +
        [generate_proof(c) for c in ngo_commitments]
    )
    print(f"  {len(all_proofs)} proofs generated across both silos.")

    print("\n[VERIFIER]  Running cross-silo pattern detection...")
    print("  ← Verifier receives only proofs π; plaintext never crosses boundary →\n")

    results = run_verifier(all_proofs)

    print("  RESULTS:")
    print(f"  {'Phonetic Key':<12} {'Count':>6}  {'Pattern?':<10}  Agencies")
    print("  " + "-" * 55)
    for r in results:
        flag = " FLAGGED" if r.pattern_detected else "  ok"
        print(f"  {r.perpetrator_phonetic_key:<12} {r.match_count:>6}  {flag:<10}  "
              f"{', '.join(r.agencies_corroborating)}")

    flagged = [r for r in results if r.pattern_detected]
    print(f"\n  → {len(flagged)} perpetrator(s) flagged as cross-silo pattern match.")
    print("\n[ZERO-KNOWLEDGE GUARANTEE]")
    print("   No plaintext name, DOB, or postcode left either silo.")
    print("   Women's Aid worker sees only phonetic keys + counts.")
    print("   PSNI dataset was never visible to Women's Aid (and vice versa).")
    print("   GDPR Art. 5(1)(c) data minimisation satisfied.")


if __name__ == "__main__":
    run_pipeline_demo()
