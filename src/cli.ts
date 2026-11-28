#!/usr/bin/env bun
import { parseArgs } from "node:util";
import type { Address, Hex } from "viem";
import { z } from "zod";
import { bundle as bundleSchema, bundleHash } from "./bundle";
import { invariantsRoot, rule } from "./rules";
import { fork } from "./anvil";
import { passes, replay, resultHash, watchedAssets } from "./replay";
import { commitmentOf, voteCommitmentOf } from "./commitment";
import { ballot, rate, rootCause, SEVERITIES, type Prices, type Severity } from "./rubric";

const usage = `sapper-replay: replay a Sapper reproduction bundle on a fork and print the measured result.

Usage
  sapper-replay replay --bundle bundle.json [--rules rules.json] [--rpc <archive rpc url>] [--tokens 0x..,0x..]
                       [--prices prices.json] [--rated <Critical|High|Medium|Low>] [--duplicate]
                       [--finding 0x.. --checker 0x.. --salt 0x..]
  sapper-replay hash --bundle bundle.json
  sapper-replay root --rules rules.json

The replay forks the bundle's chain at its pinned block, so the RPC must serve historical state for that chain.
Without --rpc it reads RPC_URL_<chainId> (RPC_URL_8453 for Base, for example), then RPC_URL.

--prices rates the finding with the public rubric. --rated adds the dispute ballot for a finding rated at that
severity, and --duplicate marks its root cause as already found. --finding, --checker and --salt add the
commitments SapperCheckerNet expects.`;

const { values, positionals } = parseArgs({
  args: Bun.argv.slice(2),
  allowPositionals: true,
  options: {
    bundle: { type: "string" },
    rules: { type: "string" },
    rpc: { type: "string" },
    tokens: { type: "string" },
    prices: { type: "string" },
    rated: { type: "string" },
    duplicate: { type: "boolean" },
    finding: { type: "string" },
    checker: { type: "string" },
    salt: { type: "string" },
    help: { type: "boolean", short: "h" },
  },
});

const fail = (message: string): never => {
  console.error(message);
  process.exit(1);
};

const prices = z.record(z.string(), z.object({ usd: z.number().nonnegative(), decimals: z.number().int().min(0).max(36) }));

async function read<S extends z.ZodType>(schema: S, path: string | undefined, flag: string): Promise<z.output<S>> {
  if (!path) return fail(`${flag} is required.\n\n${usage}`);
  const file = Bun.file(path);
  if (!(await file.exists())) return fail(`${flag}: no file at ${path}`);
  const parsed = schema.safeParse(await file.json().catch(() => fail(`${flag}: ${path} is not JSON`)));
  if (!parsed.success) return fail(`${flag}: ${parsed.error.issues.map((i) => `${i.path.join(".") || "bundle"} ${i.message}`).join("; ")}`);
  return parsed.data;
}

const readRules = (path?: string) => (path ? read(rule.array(), path, "--rules") : Promise.resolve([]));
const readBundle = (path?: string) => read(bundleSchema, path, "--bundle");
const command = positionals[0];

if (values.help || !command) {
  console.log(usage);
  process.exit(command ? 0 : 1);
}

if (command === "root") {
  console.log(invariantsRoot(await readRules(values.rules)));
  process.exit(0);
}

if (command === "hash") {
  console.log(bundleHash(await readBundle(values.bundle)));
  process.exit(0);
}

if (command !== "replay") fail(usage);

const rated = values.rated as Severity | undefined;
if (rated && !SEVERITIES.includes(rated)) fail(`--rated is one of ${SEVERITIES.join(", ")}`);
if (rated && !values.prices) fail("--rated needs --prices: the ballot compares the rating with the rubric's");

const b = await readBundle(values.bundle);
const rules = await readRules(values.rules);
const table: Prices | undefined = values.prices ? await read(prices, values.prices, "--prices") : undefined;
const tokens = values.tokens?.split(",").map((t) => t.trim()).filter(Boolean) ?? [];
try {
  watchedAssets(tokens);
} catch (err) {
  fail(`--tokens: ${(err as Error).message}`);
}
const rpc = values.rpc ?? process.env[`RPC_URL_${b.chainId}`] ?? process.env.RPC_URL ?? fail(`No RPC for chain ${b.chainId}: pass --rpc or set RPC_URL_${b.chainId}.`);

const lab = await fork({ upstream: rpc, block: b.forkBlock, chainId: b.chainId });
try {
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
} finally {
  await lab.stop();
}
