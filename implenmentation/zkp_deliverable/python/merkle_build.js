// merkle_build.js
//
// Builds a full fixed-depth Poseidon Merkle tree in a single Node process
// (spawning one Node process per hash, as an earlier version of this
// helper did, does not scale past a handful of leaves). Reads leaves and
// level count from stdin as JSON, writes the tree layers to stdout as
// JSON so the Python side can extract roots and inclusion paths without
// re-implementing Poseidon.
//
// stdin:  {"leaves": ["111","222", ...], "levels": 13}
// stdout: {"layers": [["111","222",...], [...], ..., ["<root>"]]}

const circomlibjs = require("circomlibjs");

function readStdin() {
  return new Promise((resolve, reject) => {
    let data = "";
    process.stdin.on("data", (chunk) => (data += chunk));
    process.stdin.on("end", () => resolve(data));
    process.stdin.on("error", reject);
  });
}

async function main() {
  const raw = await readStdin();
  const { leaves, levels } = JSON.parse(raw);

  const poseidon = await circomlibjs.buildPoseidon();
  const F = poseidon.F;

  const capacity = 2 ** levels;
  if (leaves.length > capacity) {
    throw new Error(`Registry supports at most ${capacity} leaves per epoch`);
  }
  let cur = leaves.map((x) => BigInt(x));
  while (cur.length < capacity) cur.push(0n);

  const layers = [cur.map((x) => x.toString())];
  for (let level = 0; level < levels; level++) {
    const next = [];
    for (let i = 0; i < cur.length; i += 2) {
      const h = poseidon([cur[i], cur[i + 1]]);
      next.push(BigInt(F.toString(h)));
    }
    layers.push(next.map((x) => x.toString()));
    cur = next;
  }

  process.stdout.write(JSON.stringify({ layers }));
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
