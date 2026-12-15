// Evaluates parity vectors with the browser engine (site/policy-eval.js).
// Input (stdin): {"policy": <policy doc as JSON>, "vectors": [{tool, input, cwd}]}
// Output (stdout): [{decision, rule, risk}] in the same order.
const path = require("path");
const API = require(path.join(__dirname, "..", "..", "site", "policy-eval.js"));

let raw = "";
process.stdin.setEncoding("utf8");
process.stdin.on("data", (c) => (raw += c));
process.stdin.on("end", () => {
  const { policy, vectors } = JSON.parse(raw);
  const p = API.createPolicy(policy);
  const out = vectors.map((v) => p.evaluate(v.tool, v.input || {}, v.cwd || null));
  process.stdout.write(JSON.stringify(out));
});
