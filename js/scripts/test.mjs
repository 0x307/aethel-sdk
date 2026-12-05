// Run every test/*.test.mjs with node:test. Lists the files itself because
// `node --test <dir>` and `node --test <glob>` behave differently across Node 18 to 22.
import { spawnSync } from "node:child_process";
import { readdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const test = join(dirname(fileURLToPath(import.meta.url)), "..", "test");
const files = readdirSync(test).filter((f) => f.endsWith(".test.mjs")).sort().map((f) => join(test, f));
const run = spawnSync(process.execPath, ["--test", ...files], { stdio: "inherit" });
process.exit(run.status ?? 1);
