import { afterAll, beforeAll, expect, test } from "bun:test";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { Address } from "viem";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { bundleHash, type Bundle } from "../src/bundle";
import { commitmentOf, voteCommitmentOf } from "../src/commitment";
import { invariantsRoot } from "../src/rules";
import { seed, type Scenario } from "./scenarios";
import { CHAIN_ID, startChain, type Chain } from "./chain";

let chain: Chain;
let dir: string;
let s: Scenario;
let b: Bundle;

beforeAll(async () => {
  chain = await startChain();
  s = (await seed(chain)).find((x) => x.name === "reentrant withdraw")!;
  const attacker = privateKeyToAccount(generatePrivateKey()).address.toLowerCase() as Address;
  b = { version: 1, chainId: CHAIN_ID, target: s.target, forkBlock: Number(await chain.pub.getBlockNumber()), attacker, calls: await s.exploit(attacker), claim: s.claim as Bundle["claim"] };
  dir = await mkdtemp(join(tmpdir(), "sapper-replay-cli-"));
  await Bun.write(join(dir, "bundle.json"), JSON.stringify(b));
  await Bun.write(join(dir, "rules.json"), JSON.stringify(s.rules));
  await Bun.write(join(dir, "prices.json"), JSON.stringify({ eth: { usd: 3000, decimals: 18 } }));
}, 60_000);
afterAll(async () => {
  chain.stop();
  await rm(dir, { recursive: true, force: true });
});

const cli = async (args: string[], env: Record<string, string> = {}) => {
  const proc = Bun.spawn(["bun", new URL("../src/cli.ts", import.meta.url).pathname, ...args], { env: { PATH: process.env.PATH ?? "", ...env }, stdout: "pipe", stderr: "pipe" });
  const [out, err, code] = await Promise.all([new Response(proc.stdout).text(), new Response(proc.stderr).text(), proc.exited]);
  return { out, err, code };
};

test("hash and root print what goes on chain", async () => {
  expect((await cli(["hash", "--bundle", join(dir, "bundle.json")])).out.trim()).toBe(bundleHash(b));
  expect((await cli(["root", "--rules", join(dir, "rules.json")])).out.trim()).toBe(invariantsRoot(s.rules));
});

test("replay finds its RPC from RPC_URL_<chainId> and prints both commitments", async () => {
  const finding = `0x${"ab".repeat(32)}` as const, salt = `0x${"cd".repeat(32)}` as const;
  const checker = "0x00000000000000000000000000000000000000c1" as const;
  const { out, code } = await cli(
    ["replay", "--bundle", join(dir, "bundle.json"), "--rules", join(dir, "rules.json"), "--prices", join(dir, "prices.json"), "--rated", "Critical", "--finding", finding, "--checker", checker, "--salt", salt],
    { [`RPC_URL_${CHAIN_ID}`]: chain.url },
  );
  expect(code).toBe(0);
  const r = JSON.parse(out);
  expect(r).toMatchObject({ confirmed: true, passes: true, bundleHash: bundleHash(b) });
  expect(r.commitment).toBe(commitmentOf(finding, checker, true, r.resultHash, salt));
  expect(r.ballot.ruling).toBe(r.rubric.severity === "Critical" ? "Keep" : "Lower");
  expect(r.voteCommitment).toBe(voteCommitmentOf(finding, checker, r.ballot.ruling, r.ballot.severity, salt));
}, 60_000);

test("replay without an RPC says which variable to set", async () => {
  const { err, code } = await cli(["replay", "--bundle", join(dir, "bundle.json")]);
  expect(code).toBe(1);
  expect(err).toContain(`RPC_URL_${CHAIN_ID}`);
});

test("--help prints the usage and exits 0", async () => {
  const { out, code } = await cli(["--help"]);
  expect(code).toBe(0);
  expect(out).toContain("Usage");
});

// Nothing listens on the RPC given here, so each refusal has to come before the fork starts.
test("bad commitment and ballot arguments are refused before forking, in one line", async () => {
  const hex = `0x${"ab".repeat(32)}`, checker = "0x00000000000000000000000000000000000000c1";
  const replayWith = (...args: string[]) => cli(["replay", "--bundle", join(dir, "bundle.json"), "--rpc", "http://127.0.0.1:9", ...args]);
  const cases: [string[], string][] = [
    [["--finding", hex], "--finding, --checker and --salt go together"],
    [["--finding", "0x12", "--checker", checker, "--salt", hex], "--finding must be 32 bytes of hex"],
    [["--finding", hex, "--checker", checker, "--salt", "nothex"], "--salt must be 32 bytes of hex"],
    [["--finding", hex, "--checker", "0x1", "--salt", hex], "--checker must be an address"],
    [["--duplicate"], "--duplicate needs --rated"],
    [["--tokens", "0x01,junk"], '--tokens: watched token "0x01" is not an address'],
    [["--bogus"], "Unknown option '--bogus'"],
  ];
  for (const [args, message] of cases) {
    const { err, code } = await replayWith(...args);
    expect({ args, code, lines: err.trim().split("\n").length }).toEqual({ args, code: 1, lines: 1 });
    expect(err).toContain(message);
  }
});

test("a replay that cannot run prints one line and exits 1", async () => {
  const { err, code } = await cli(["replay", "--bundle", join(dir, "bundle.json"), "--rpc", "http://127.0.0.1:9"]);
  expect(code).toBe(1);
  expect(err.trim().split("\n")).toHaveLength(1);
  expect(err).not.toContain("    at ");
}, 30_000);

test("a call the node rejects is measured and exits 2", async () => {
  const path = join(dir, "too-much.json");
  await Bun.write(path, JSON.stringify({ ...b, calls: [{ to: s.target, data: "0x", value: (2000n * 10n ** 18n).toString() }] }));
  const { out, code } = await cli(["replay", "--bundle", path], { RPC_URL: chain.url });
  expect(code).toBe(2);
  expect(JSON.parse(out).measurement.txs).toEqual([{ status: "rejected", gasUsed: "0", created: null }]);
}, 60_000);
