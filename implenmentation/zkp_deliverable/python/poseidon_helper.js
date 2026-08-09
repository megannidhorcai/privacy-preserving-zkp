// poseidon_helper.js
//
// CLI helper so the Python registry-building code can compute the same
// Poseidon hash the circuit uses, without re-implementing Poseidon in
// Python. Used for building the off-chain Merkle tree of published
// commitments (registry_root) and is NOT part of the trusted circuit
// logic itself — it only needs to match the circuit's Poseidon, which
// circomlibjs and circomlib share by construction.
//
// Usage:
//   node poseidon_helper.js <comma,separated,field,elements>
// Prints the resulting Poseidon hash as a decimal string.

const circomlibjs = require("circomlibjs");

async function main() {
  const argInputs = process.argv[2];
  if (!argInputs) {
    console.error("Usage: node poseidon_helper.js <comma,separated,inputs>");
    process.exit(1);
  }
  const inputs = argInputs.split(",").map((x) => BigInt(x.trim()));

  const poseidon = await circomlibjs.buildPoseidon();
  const hash = poseidon(inputs);
  console.log(poseidon.F.toString(hash));
}

main();
