pragma circom 2.0.0;

include "../node_modules/circomlib/circuits/poseidon.circom";

// Commitment circuit
//
// Proves: "I know (phonetic_key, dob, postcode, salt) such that
//          Poseidon(phonetic_key, dob, postcode, salt) = commitment_hash"
// without revealing phonetic_key, dob, postcode, or salt.
//
// - phonetic_key, dob, postcode, salt are PRIVATE inputs (the witness)
// - commitment_hash is a PUBLIC output (this is what crosses the silo boundary)
//
// This corresponds to the "Commitment Layer (Hash + Salt)" in Fig. 1 of the
// dissertation, replacing the SHA-256/HMAC simulation in zkp_system.py with
// a real SNARK-friendly hash (Poseidon) inside a Groth16 arithmetic circuit.

template Commitment() {
    signal input phonetic_key;   // private: field-encoded Double Metaphone code
    signal input dob;            // private: normalised DOB as integer (YYYYMMDD)
    signal input postcode;       // private: normalised postcode prefix as integer
    signal input salt;           // private: random 254-bit salt

    signal output commitment_hash;

    component hasher = Poseidon(4);
    hasher.inputs[0] <== phonetic_key;
    hasher.inputs[1] <== dob;
    hasher.inputs[2] <== postcode;
    hasher.inputs[3] <== salt;

    commitment_hash <== hasher.out;
}

component main = Commitment();
