#!/usr/bin/env bun
import { parseArgs } from "node:util";
import { BaseError, getContractAddress, isAddress, type Address, type Hex } from "viem";
import { z } from "zod";
import { bundle as bundleSchema, bundleHash } from "./bundle";
import { invariantsRoot, ruleSet } from "./rules";
import { fork, type Fork } from "./anvil";
import { passes, replay, resultHash, watchedAssets } from "./replay";
import { commitmentOf, voteCommitmentOf } from "./commitment";
import { ballot, priceTable, rate, rootCause, SEVERITIES, type Prices, type Severity } from "./rubric";

const DEADLINE_S = 900;

const usage = `Replays a Sapper reproduction bundle on a fork and prints the measured result.

Usage
  bun src/cli.ts replay --bundle bundle.json [--rules rules.json] [--rpc <archive rpc url>] [--tokens 0x..,0x.. ...]
                        [--prices prices.json] [--rated <Critical|High|Medium|Low>] [--duplicate]
                        [--finding 0x.. --checker 0x.. --salt 0x..] [--deadline <seconds>]
  bun src/cli.ts hash --bundle bundle.json
  bun src/cli.ts root --rules rules.json

A project that installs the package runs the same commands as bunx sapper-replay.

The replay forks the bundle's chain at its pinned block, so the RPC must serve historical state for that chain.
Without --rpc it reads RPC_URL_<chainId> (RPC_URL_4663 for Robinhood Chain), then RPC_URL.

--tokens takes watched token addresses separated by commas, and repeated flags add up.
--prices rates the finding with the public rubric. --rated adds the dispute ballot for a finding rated at that
severity, and --duplicate marks its root cause as already found. --finding, --checker and --salt add the
commitments SapperCheckerNet expects. --deadline stops the replay and its fork after that many seconds, from 1 to
99999 (${DEADLINE_S} by default).

Exit codes: 0 the finding reproduces; 2 it does not, or the bundle is refused, which running it again cannot change;
1 the replay could not run (fix the cause and run it again).`;

const fail = (message: string): never => {
  console.error(message);
  process.exit(1);
};

// A bundle the schema refuses stays refused whatever the RPC, the rules or a retry, so it ends like a replay that does
// not reproduce: a result on one line and exit code 2.
const refuse = (reason: string): never => {
  console.log(JSON.stringify({ confirmed: false, passes: false, reason }));
  process.exit(2);
};

// One line for any error: viem's carry their node's answer in `details`, and our own wrap a cause.
function oneLine(err: unknown): string {
  if (err instanceof BaseError) return [err.shortMessage.replace(/\.$/, ""), err.details].filter(Boolean).join(": ").replace(/\s+/g, " ");
  if (err instanceof Error) return `${err.message}${err.cause ? `: ${oneLine(err.cause)}` : ""}`.replace(/\s+/g, " ");
  return String(err);
}

const options = {
    bundle: { type: "string" },
    rules: { type: "string" },
    rpc: { type: "string" },
    tokens: { type: "string", multiple: true },
    prices: { type: "string" },
    rated: { type: "string" },
    duplicate: { type: "boolean" },
    finding: { type: "string" },
    checker: { type: "string" },
    salt: { type: "string" },
    deadline: { type: "string" },
    help: { type: "boolean", short: "h" },
} as const;

const { values, positionals } = (() => {
  try {
    return parseArgs({ args: Bun.argv.slice(2), allowPositionals: true, options });
  } catch (err) {
    return fail(`${(err as Error).message.split(". ")[0]} (see bun src/cli.ts --help)`);
  }
})();

async function read<S extends z.ZodType>(schema: S, path: string | undefined, flag: string, refused = (reason: string) => fail(`${flag}: ${reason}`)): Promise<z.output<S>> {
  if (!path) return fail(`${flag} is missing (see bun src/cli.ts --help)`);
  const file = Bun.file(path);
  if (!(await file.exists())) return fail(`${flag}: no file at ${path}`);
  const parsed = schema.safeParse(await file.json().catch(() => fail(`${flag}: ${path} is not JSON`)));
  if (!parsed.success) return refused(parsed.error.issues.map((i) => [i.path.join("."), i.message].filter(Boolean).join(" ")).join("; "));
  return parsed.data;
}

const readRules = (path?: string) => (path ? read(ruleSet, path, "--rules") : Promise.resolve([]));
const readBundle = (path?: string) => read(bundleSchema, path, "--bundle", refuse);
const command = positionals[0];

if (values.help) {
  console.log(usage);
  process.exit(0);
}
if (!command) {
  console.error(usage);
  process.exit(1);
}

if (command === "root") {
  console.log(invariantsRoot(await read(ruleSet, values.rules, "--rules")));
  process.exit(0);
}

if (command === "hash") {
  console.log(bundleHash(await readBundle(values.bundle)));
  process.exit(0);
}

if (command !== "replay") fail(`unknown command ${JSON.stringify(command)} (see bun src/cli.ts --help)`);

const rated = values.rated as Severity | undefined;
if (rated && !SEVERITIES.includes(rated)) fail(`--rated ${rated} is not one of ${SEVERITIES.join(", ")}`);
if (rated && !values.prices) fail("--rated is set without --prices, and the ballot compares the rating with the rubric's");
if (values.duplicate && !rated) fail("--duplicate is set without --rated, and it marks the rated finding's root cause as already found");
const BYTES32 = /^0x[0-9a-fA-F]{64}$/;
const signing = [values.finding, values.checker, values.salt];
const missing = ["--finding", "--checker", "--salt"].filter((_, i) => signing[i] === undefined);
if (missing.length > 0 && missing.length < 3) fail(`${missing.join(" and ")} ${missing.length > 1 ? "are" : "is"} missing; --finding, --checker and --salt go together`);
if (values.finding !== undefined && !BYTES32.test(values.finding)) fail("--finding is not 32 bytes of hex");
if (values.salt !== undefined && !BYTES32.test(values.salt)) fail("--salt is not 32 bytes of hex");
if (values.checker !== undefined && !isAddress(values.checker, { strict: false })) fail("--checker is not an address");
const deadline = values.deadline === undefined ? DEADLINE_S : /^[1-9]\d{0,4}$/.test(values.deadline) ? Number(values.deadline) : fail(`--deadline ${values.deadline} is not a whole number of seconds from 1 to 99999`);

const b = await readBundle(values.bundle);
const rules = await readRules(values.rules);
const table: Prices | undefined = values.prices ? await read(priceTable, values.prices, "--prices") : undefined;
const tokens = (values.tokens ?? []).flatMap((t) => t.split(",")).map((t) => t.trim()).filter(Boolean);
const watched = (() => {
  try {
    return watchedAssets(tokens).slice(1);
  } catch (err) {
    return fail(`--tokens: ${(err as Error).message}`);
  }
})();
// A balance read from an address without code is zero whatever happens, so a watched token that is not a contract at
// the pinned block, and not one the deploy calls create, is a mistyped address.
const deployed = (b.deploy ?? []).flatMap((c, i) => (c.create ? [getContractAddress({ from: b.deployer!, nonce: BigInt(i) }).toLowerCase()] : []));
async function checkTokens(f: Fork) {
  for (const token of watched.filter((t) => !deployed.includes(t))) {
    const code = await f.pub.getCode({ address: token as Address, blockNumber: BigInt(f.base) });
    if (!code) throw new Error(`--tokens: ${token} has no code at block ${f.block}, so it is not a token`);
  }
}
const rpc = values.rpc ?? process.env[`RPC_URL_${b.chainId}`] ?? process.env.RPC_URL ?? fail(`no RPC for chain ${b.chainId}: pass --rpc or set RPC_URL_${b.chainId}`);

const abort = new AbortController();
let lab: Fork | undefined;
// Stops the fork, however far the replay got, and exits. Once the signal fires, the replay's own failure is not
// reported: this exit code is the outcome.
async function stop(code: number, message?: string): Promise<never> {
  abort.abort();
  if (message) console.error(message);
  await lab?.stop();
  process.exit(code);
}
const timer = setTimeout(() => void stop(1, `the replay did not finish within ${deadline} s`), deadline * 1000);
process.on("SIGINT", () => void stop(130));
process.on("SIGHUP", () => void stop(129));
process.on("SIGTERM", () => void stop(143));
try {
  lab = await fork({ upstream: rpc, block: b.forkBlock, chainId: b.chainId, signal: abort.signal });
  await checkTokens(lab);
  const m = await replay(lab, b, rules, tokens);
  const hash = resultHash(m);
  const passed = passes(m);
  const rubric = table ? rate(b, m, rules, table) : undefined;
  const vote = rubric && rated ? ballot(rated, rubric.severity, Boolean(values.duplicate)) : undefined;
  const signer = values.finding && values.checker && values.salt ? { finding: values.finding as Hex, checker: values.checker.toLowerCase() as Address, salt: values.salt as Hex } : undefined;
  console.log(
    JSON.stringify(
      {
        confirmed: m.confirmed,
        passes: passed,
        reason: passed || !m.confirmed ? m.reason : "replay reached HyperCore, which a fork cannot verify",
        bundleHash: m.bundleHash,
        resultHash: hash,
        rootCause: rootCause(b),
        rubric,
        ballot: vote,
        commitment: signer ? commitmentOf(signer.finding, signer.checker, passed, hash, signer.salt) : undefined,
        voteCommitment: signer && vote ? voteCommitmentOf(signer.finding, signer.checker, vote.ruling, vote.severity, signer.salt) : undefined,
        measurement: m,
      },
      null,
      2,
    ),
  );
  process.exitCode = passed ? 0 : 2;
} catch (err) {
  if (!abort.signal.aborted) {
    console.error(oneLine(err));
    process.exitCode = 1;
  }
} finally {
  clearTimeout(timer);
  await lab?.stop();
}
