// Runs the recheck npm package on a batch of regexes: JSON array on stdin, one JSON line per
// regex on stdout. recheck is resolved from bench/_work, where bench/run.sh installs it, so the
// repository itself carries no node_modules.
import { createRequire } from "node:module";
import { readFileSync } from "node:fs";
import { availableParallelism } from "node:os";

const require = createRequire(new URL("../_work/", import.meta.url));
const { check } = require("recheck");
const { version } = require("recheck/package.json");

const TIMEOUT_MS = 10_000; // recheck's own default
const SEED = 0;            // fixed so the fuzzing checker repeats from run to run

async function checkOne(item) {
  const start = process.hrtime.bigint();
  let result;
  try {
    result = await check(item.source, item.flags, { timeout: TIMEOUT_MS, randomSeed: SEED });
  } catch (error) {
    result = { status: "unknown", error: { kind: "exception", message: String(error) } };
  }
  const seconds = Number(process.hrtime.bigint() - start) / 1e9;
  return {
    id: item.id,
    version,
    seconds,
    status: result.status,
    complexity: result.complexity ?? null,
    attack: result.attack ?? null,
    error: result.error ?? null,
  };
}

// One result per line, in pure ASCII: every non-ASCII code unit is written as a \uXXXX escape.
// Attack strings can hold U+2028/U+2029 (line breaks to Python's splitlines) and lone surrogates
// (not encodable as UTF-8); escaped, neither can split or corrupt a line.
function asciiLine(result) {
  const escape = (unit) => "\\u" + unit.charCodeAt(0).toString(16).padStart(4, "0");
  return JSON.stringify(result).replace(/[\u007f-\uffff]/g, escape) + "\n";
}

const queue = JSON.parse(readFileSync(0, "utf8"));
async function worker() {
  for (let item = queue.shift(); item; item = queue.shift()) {
    process.stdout.write(asciiLine(await checkOne(item)));
  }
}
await Promise.all(Array.from({ length: availableParallelism() }, worker));
