pragma circom 2.0.0;

include "../node_modules/circomlib/circuits/poseidon.circom";
include "../node_modules/circomlib/circuits/comparators.circom";
include "merkle.circom";

// Equality circuit v2 — fixes two issues found in review of v1
// (circuits/equality.circom):
//
//   FIX #1 (was: equality.circom only compared phonetic_key, so two
//   different people sharing a Double Metaphone code would be flagged
//   as a match despite different DOB/postcode). This version proves:
//     phonetic_key_a == phonetic_key_b  AND
//     dob_a           == dob_b          AND
//     postcode_a      == postcode_b
//   i.e. the FULL stated intersection criteria (name + DOB + postcode),
//   not name alone.
//
//   FIX #2 (was: commitment_hash_a/commitment_hash_b were accepted as
//   bare public inputs with no proof they were ever actually published
//   by PSNI/Women's Aid — a party could fabricate an arbitrary
//   well-formed commitment off-protocol). This version additionally
//   requires a Merkle-inclusion proof of each commitment against a
//   published registry_root (one root per silo, published once per
//   ingestion epoch). Only commitments a silo actually committed to
//   its registry can be used in a match.
//
// Public inputs:  registry_root_a, registry_root_b
// Public output:  is_match (1 or 0)
//
// Trust model (unchanged from v1, documented explicitly — see README):
// a single semi-trusted "matching service" process holds both full
// witnesses in memory only long enough to build this proof, then
// discards them. The verifier sees only registry_root_a/b and
// is_match. This is not full MPC — see Future Work.

template EqualityV2(levels) {
    // Private witness — silo A
    signal input phonetic_key_a;
    signal input dob_a;
    signal input postcode_a;
    signal input salt_a;
    signal input path_elements_a[levels];
    signal input path_indices_a[levels];

    // Private witness — silo B
    signal input phonetic_key_b;
    signal input dob_b;
    signal input postcode_b;
    signal input salt_b;
    signal input path_elements_b[levels];
    signal input path_indices_b[levels];

    // Public inputs — the published registry roots (one per silo/epoch)
    signal input registry_root_a;
    signal input registry_root_b;

    // Public output
    signal output is_match;

    // ---- Step 1: reconstruct each commitment from its private witness ----
    component hasher_a = Poseidon(4);
    hasher_a.inputs[0] <== phonetic_key_a;
    hasher_a.inputs[1] <== dob_a;
    hasher_a.inputs[2] <== postcode_a;
    hasher_a.inputs[3] <== salt_a;

    component hasher_b = Poseidon(4);
    hasher_b.inputs[0] <== phonetic_key_b;
    hasher_b.inputs[1] <== dob_b;
    hasher_b.inputs[2] <== postcode_b;
    hasher_b.inputs[3] <== salt_b;

    // ---- Step 2 (FIX #2): prove each commitment is a genuine, published
    //      leaf of its silo's registry Merkle tree ----
    component merkle_a = MerkleTreeInclusionProof(levels);
    merkle_a.leaf <== hasher_a.out;
    for (var i = 0; i < levels; i++) {
        merkle_a.path_elements[i] <== path_elements_a[i];
        merkle_a.path_indices[i] <== path_indices_a[i];
    }
    merkle_a.root === registry_root_a;

    component merkle_b = MerkleTreeInclusionProof(levels);
    merkle_b.leaf <== hasher_b.out;
    for (var j = 0; j < levels; j++) {
        merkle_b.path_elements[j] <== path_elements_b[j];
        merkle_b.path_indices[j] <== path_indices_b[j];
    }
    merkle_b.root === registry_root_b;

    // ---- Step 3 (FIX #1): compare ALL THREE quasi-identifiers, not just
    //      phonetic_key, WITHOUT revealing any of them ----
    component eq_name = IsEqual();
    eq_name.in[0] <== phonetic_key_a;
    eq_name.in[1] <== phonetic_key_b;

    component eq_dob = IsEqual();
    eq_dob.in[0] <== dob_a;
    eq_dob.in[1] <== dob_b;

    component eq_postcode = IsEqual();
    eq_postcode.in[0] <== postcode_a;
    eq_postcode.in[1] <== postcode_b;

    // AND of three boolean (0/1) signals via multiplication.
    signal name_and_dob;
    name_and_dob <== eq_name.out * eq_dob.out;
    is_match <== name_and_dob * eq_postcode.out;
}

// NOTE: LEVELS=13 (8192 leaves/silo/epoch) is the production parameter.
// Compiled here at a smaller depth purely to demonstrate correctness
// quickly in a constrained sandbox — see equality_v2_demo.circom.
component main {public [registry_root_a, registry_root_b]} = EqualityV2(13);
