"""
field_encoding.py

Converts the outputs of the existing fuzzy-normalisation layer
(normalise_name, normalise_dob, normalise_postcode from zkp_system.py)
into field elements that can be safely passed as private inputs to the
Circom/Groth16 circuit.

BN254 (the curve used by default in Circom/SnarkJS) has a scalar field
of size ~2^254. Every value handed to the circuit MUST be strictly less
than this prime, or witness generation will silently wrap/fail.
"""

import secrets

# BN254 scalar field prime (the modulus snarkjs/circom use by default)
BN254_FIELD_PRIME = 21888242871839275222246405745257275088548364400416034343698204186575808495617


def _to_field(value: int) -> int:
    """Reduce any integer into the valid BN254 field range."""
    return value % BN254_FIELD_PRIME


def phonetic_to_field(phonetic_key: str) -> int:
    """
    Converts a Double Metaphone phonetic code (e.g. 'ANL') into a field element.
    Phonetic codes are short strings; encode as a big-endian integer.
    """
    if not phonetic_key:
        phonetic_key = "EMPTY"
    raw = int.from_bytes(phonetic_key.encode("utf-8"), "big")
    return _to_field(raw)


def dob_to_field(dob_iso: str) -> int:
    """
    Converts an ISO date string 'YYYY-MM-DD' into an integer YYYYMMDD.
    e.g. '1985-03-15' -> 19850315
    """
    y, m, d = dob_iso.split("-")
    return _to_field(int(y) * 10000 + int(m) * 100 + int(d))


def postcode_to_field(postcode_prefix: str) -> int:
    """
    Converts a postcode prefix (e.g. 'BT1') into a field element.
    Same big-endian byte encoding approach as phonetic_to_field.
    """
    if not postcode_prefix:
        postcode_prefix = "NONE"
    raw = int.from_bytes(postcode_prefix.encode("utf-8"), "big")
    return _to_field(raw)


def generate_salt_field() -> int:
    """Generates a cryptographically random salt as a field element."""
    return _to_field(secrets.randbits(253))


if __name__ == "__main__":
    # Quick sanity check
    print("phonetic_to_field('ANL') =", phonetic_to_field("ANL"))
    print("dob_to_field('1985-03-15') =", dob_to_field("1985-03-15"))
    print("postcode_to_field('BT1') =", postcode_to_field("BT1"))
    print("generate_salt_field() =", generate_salt_field())
