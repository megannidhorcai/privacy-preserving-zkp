"""
merkle_registry.py

Builds the per-silo commitment registry as a fixed-depth Poseidon Merkle
tree, and produces inclusion paths for individual leaves.

This is the Python-side counterpart to circuits/merkle.circom. A silo
(PSNI or Women's Aid) commits a batch of records, computes this tree over
their commitment hashes, and PUBLISHES ONLY THE ROOT. The equality circuit
then requires a Merkle-inclusion proof against that published root before
it will accept a commitment as real (see equality_v2.circom FIX #2).

Poseidon hashing is delegated to poseidon_helper.js (via circomlibjs) so
it is guaranteed to match the in-circuit Poseidon exactly.
"""

import json
import subprocess
from pathlib import Path

LEVELS = 13  # supports up to 2**13 = 8192 leaves per silo per epoch
BUILD_JS = Path(__file__).resolve().parent / "merkle_build.js"
HELPER_JS = Path(__file__).resolve().parent / "poseidon_helper.js"

# Domain-separated "empty leaf" filler so unused slots in the tree can't be
# mistaken for a real record's commitment.
EMPTY_LEAF = 0


def poseidon2(a: int, b: int) -> int:
    """Single-pair Poseidon hash — only used for the small manual
    sanity-check recompute below, NOT for tree construction (that's
    batched through merkle_build.js; spawning one Node process per hash
    does not scale past a handful of leaves)."""
    result = subprocess.run(
        ["node", str(HELPER_JS), f"{a},{b}"],
        check=True, capture_output=True, text=True,
    )
    return int(result.stdout.strip())


class MerkleRegistry:
    """
    Fixed-depth (LEVELS) Poseidon Merkle tree over a list of leaves
    (commitment hashes). Pads with EMPTY_LEAF up to 2**LEVELS.

    Tree construction happens in a single batched Node process
    (merkle_build.js) rather than one subprocess per hash.
    """

    def __init__(self, leaves: list[int], levels: int = LEVELS):
        self.levels = levels
        payload = json.dumps({"leaves": [str(x) for x in leaves], "levels": levels})
        result = subprocess.run(
            ["node", str(BUILD_JS)],
            input=payload, check=True, capture_output=True, text=True,
        )
        data = json.loads(result.stdout)
        self.layers = [[int(x) for x in layer] for layer in data["layers"]]

    @property
    def root(self) -> int:
        return self.layers[-1][0]

    def inclusion_path(self, leaf_index: int):
        """
        Returns (path_elements, path_indices) for the leaf at leaf_index,
        in the exact format circuits/merkle.circom expects.
        """
        path_elements = []
        path_indices = []
        idx = leaf_index
        for level in range(self.levels):
            layer = self.layers[level]
            is_right_child = idx % 2  # 0 = leaf is left child, 1 = right child
            sibling_idx = idx - 1 if is_right_child else idx + 1
            path_elements.append(layer[sibling_idx])
            path_indices.append(is_right_child)
            idx //= 2
        return path_elements, path_indices


if __name__ == "__main__":
    # Sanity check: build a SMALL registry (levels=3, i.e. 8 leaves) so
    # this runs fast; the production circuit uses LEVELS=13 (8192 leaves).
    reg = MerkleRegistry([111, 222, 333], levels=3)
    print("root =", reg.root)
    path_elements, path_indices = reg.inclusion_path(0)
    print("path_elements =", path_elements)
    print("path_indices =", path_indices)

    # Manual recompute to sanity-check the path is genuinely valid
    cur = 111
    for elem, is_right in zip(path_elements, path_indices):
        cur = poseidon2(elem, cur) if is_right else poseidon2(cur, elem)
    print("recomputed root =", cur)
    print("MATCHES:", cur == reg.root)
