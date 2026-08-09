pragma circom 2.0.0;

include "../node_modules/circomlib/circuits/poseidon.circom";
include "../node_modules/circomlib/circuits/comparators.circom";

// Equality circuit
//
// Proves: "I know two full private witnesses (phonetic_key, dob, postcode, salt)
//          for silo A and silo B, such that:
//            1. Each witness genuinely reconstructs its previously-published
//               public commitment_hash (so this proof is tied to real,
//               already-committed records — you can't fabricate a match
//               for records that were never committed)
//            2. phonetic_key_a == phonetic_key_b
//          without revealing phonetic_key, dob, postcode, or salt for
//          either side, and without revealing WHICH commitment_hash pair
//          this proof belongs to beyond the two public hashes given."
//
// Public inputs:  commitment_hash_a, commitment_hash_b (already known/public
//                 from the original commitment circuit)
// Public output:  is_match (1 or 0)
//
// IMPORTANT ARCHITECTURAL NOTE (see ISSUE_phonetic_key_leak.md):
// This circuit requires BOTH full private witnesses in a single proof
// generation run. In this prototype, a single trusted "matching service"
// role holds both witnesses in memory only long enough to generate the
// proof, then discards them. This is NOT full multi-party computation —
// it is a genuine privacy improvement (the VERIFIER never sees either
// witness or the phonetic_key), but it does mean the matching service
// itself is a trusted role that briefly sees both sides' raw data.
// A true MPC protocol would remove even that — documented as future work.

template Equality() {
    // Private witness — silo A
    signal input phonetic_key_a;
    signal input dob_a;
    signal input postcode_a;
    signal input salt_a;

    // Private witness — silo B
    signal input phonetic_key_b;
    signal input dob_b;
    signal input postcode_b;
    signal input salt_b;

    // Public inputs — must match the commitments already published
    signal input commitment_hash_a;
    signal input commitment_hash_b;

    // Public output
    signal output is_match;

    // Step 1: reconstruct and check commitment A
    component hasher_a = Poseidon(4);
    hasher_a.inputs[0] <== phonetic_key_a;
    hasher_a.inputs[1] <== dob_a;
    hasher_a.inputs[2] <== postcode_a;
    hasher_a.inputs[3] <== salt_a;
    hasher_a.out === commitment_hash_a;

    // Step 2: reconstruct and check commitment B
    component hasher_b = Poseidon(4);
    hasher_b.inputs[0] <== phonetic_key_b;
    hasher_b.inputs[1] <== dob_b;
    hasher_b.inputs[2] <== postcode_b;
    hasher_b.inputs[3] <== salt_b;
    hasher_b.out === commitment_hash_b;

    // Step 3: compare phonetic keys WITHOUT revealing them
    component eq = IsEqual();
    eq.in[0] <== phonetic_key_a;
    eq.in[1] <== phonetic_key_b;

    is_match <== eq.out;
}

component main {public [commitment_hash_a, commitment_hash_b]} = Equality();
