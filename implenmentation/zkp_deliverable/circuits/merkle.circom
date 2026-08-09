pragma circom 2.0.0;

include "../node_modules/circomlib/circuits/poseidon.circom";
include "../node_modules/circomlib/circuits/mux1.circom";

// Fixed-depth Merkle inclusion proof using Poseidon(2) as the hash.
//
// Proves: "leaf is included in a tree whose root is `root`, given a sibling
// path (path_elements) and a set of left/right direction bits (path_indices)."
//
// This is what stops a party fabricating an arbitrary well-formed commitment
// off-protocol and claiming it corresponds to a real, published PSNI/Women's
// Aid record: `root` is the single published Merkle root of all commitments
// a silo has actually issued, and only leaves with a valid path against that
// root are accepted by the equality circuit (see equality.circom).
//
// levels = tree depth (e.g. 13 -> up to 8192 leaves per silo per epoch)

template MerkleTreeInclusionProof(levels) {
    signal input leaf;
    signal input path_elements[levels];
    signal input path_indices[levels]; // 0 = leaf is left child, 1 = leaf is right child

    signal output root;

    component hashers[levels];
    component mux_left[levels];
    component mux_right[levels];

    signal levelHashes[levels + 1];
    levelHashes[0] <== leaf;

    for (var i = 0; i < levels; i++) {
        // path_indices[i] must be boolean
        path_indices[i] * (1 - path_indices[i]) === 0;

        mux_left[i] = Mux1();
        mux_left[i].c[0] <== levelHashes[i];
        mux_left[i].c[1] <== path_elements[i];
        mux_left[i].s <== path_indices[i];

        mux_right[i] = Mux1();
        mux_right[i].c[0] <== path_elements[i];
        mux_right[i].c[1] <== levelHashes[i];
        mux_right[i].s <== path_indices[i];

        hashers[i] = Poseidon(2);
        hashers[i].inputs[0] <== mux_left[i].out;
        hashers[i].inputs[1] <== mux_right[i].out;

        levelHashes[i + 1] <== hashers[i].out;
    }

    root <== levelHashes[levels];
}
