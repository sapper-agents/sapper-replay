import { afterAll, beforeAll, expect, test } from "bun:test";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { encodeDeployData, getContractAddress, type Address } from "viem";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { bundleHash, type Bundle } from "../src/bundle";
import { commitmentOf, voteCommitmentOf } from "../src/commitment";
import { invariantsRoot } from "../src/rules";
import { seed, type Scenario } from "./scenarios";
import { artifact, CHAIN_ID, startChain, type Chain } from "./chain";

let chain: Chain;
let dir: string;
let s: Scenario;
let b: Bundle;
let tokens: Address[];

beforeAll(async () => {
  chain = await startChain();
  const scenarios = await seed(chain);
  s = scenarios.find((x) => x.name === "reentrant withdraw")!;
  tokens = scenarios.flatMap((x) => x.watchTokens);
  const attacker = privateKeyToAccount(generatePrivateKey()).address.toLowerCase() as Address;
  b = { version: 1, chainId: CHAIN_ID, target: s.target, forkBlock: Number(await chain.pub.getBlockNumber()), attacker, calls: await s.exploit(attacker), claim: s.claim as Bundle["claim"] };
  dir = await mkdtemp(join(tmpdir(), "sapper-replay-cli-"));
  await Bun.write(join(dir, "bundle.json"), JSON.stringify(b));
  await Bun.write(join(dir, "rules.json"), JSON.stringify(s.rules));
  await Bun.write(join(dir, "prices.json"), JSON.stringify({ eth: { usd: 3000, decimals: 18 } }));
}, 60_000);
afterAll(async () => {
  await chain?.stop();
  await rm(dir, { recursive: true, force: true });
});

const spawnCli = (args: string[], env: Record<string, string> = {}) =>
  Bun.spawn(["bun", new URL("../src/cli.ts", import.meta.url).pathname, ...args], { env: { PATH: process.env.PATH ?? "", ...env }, stdout: "pipe", stderr: "pipe" });

const cli = async (args: string[], env: Record<string, string> = {}) => {
  const proc = spawnCli(args, env);
  const [out, err, code] = await Promise.all([new Response(proc.stdout).text(), new Response(proc.stderr).text(), proc.exited]);
  return { out, err, code };
};

// An upstream that never answers a request about the attacker: the fork starts, and the replay hangs on its first
// read.
function hangingUpstream() {
  let hung = false;
  const server = Bun.serve({
    port: 0,
    async fetch(req) {
      const body = await req.text();
      if (body.toLowerCase().includes(b.attacker.slice(2))) {
        hung = true;
        await new Promise(() => {});
      }
      return fetch(chain.url, { method: "POST", headers: { "content-type": "application/json" }, body });
    },
  });
  return { url: `http://127.0.0.1:${server.port}`, hung: () => hung, stop: () => server.stop(true) };
}

const children = async (pid: number) => (await Bun.$`pgrep -P ${pid}`.nothrow().text()).trim().split("\n").filter(Boolean).map(Number);
const alive = (pid: number) => {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
};

async function until(check: () => boolean | Promise<boolean>, ms = 20_000) {
  const end = Date.now() + ms;
  while (!(await check())) {
    if (Date.now() > end) throw new Error("timed out waiting");
    await Bun.sleep(50);
  }
}

test("hash and root print what goes on chain", async () => {
  expect((await cli(["hash", "--bundle", join(dir, "bundle.json")])).out.trim()).toBe(bundleHash(b));
  expect((await cli(["root", "--rules", join(dir, "rules.json")])).out.trim()).toBe(invariantsRoot(s.rules));
});

test("a refused rules file is reported as the rules, never as a bundle", async () => {
  const path = join(dir, "wrapped-rules.json");
  await Bun.write(path, JSON.stringify({ rules: s.rules }));
  const { err, code } = await cli(["root", "--rules", path]);
  expect(code).toBe(1);
  expect(err.trim()).toBe("--rules: the rules file is not a JSON array of rules");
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

test("hash without --bundle and root without --rules exit 1", async () => {
  for (const [command, flag] of [["hash", "--bundle"], ["root", "--rules"]]) {
    const { out, err, code } = await cli([command!]);
    expect({ command, code, out, err: err.trim() }).toEqual({ command, code: 1, out: "", err: `${flag} is missing (see bun src/cli.ts --help)` });
  }
});

test("replay without an RPC says which variable to set", async () => {
  const { err, code } = await cli(["replay", "--bundle", join(dir, "bundle.json")]);
  expect(code).toBe(1);
  expect(err).toContain(`RPC_URL_${CHAIN_ID}`);
});

test("--help prints the usage and exits 0", async () => {
  const { out, code } = await cli(["--help"]);
  expect(code).toBe(0);
  expect(out).toContain("Usage");
  expect(out).toContain("RPC_URL_4663 for Robinhood Chain");
});

// Nothing listens on the RPC given here, so each refusal has to come before the fork starts.
test("bad commitment and ballot arguments are refused before forking, in one line", async () => {
  const hex = `0x${"ab".repeat(32)}`, checker = "0x00000000000000000000000000000000000000c1";
  const replayWith = (...args: string[]) => cli(["replay", "--bundle", join(dir, "bundle.json"), "--rpc", "http://127.0.0.1:9", ...args]);
  const cases: [string[], string][] = [
    [["--finding", hex], "--checker and --salt are missing; --finding, --checker and --salt go together"],
    [["--finding", hex, "--checker", checker], "--salt is missing; --finding, --checker and --salt go together"],
    [["--finding", "0x12", "--checker", checker, "--salt", hex], "--finding is not 32 bytes of hex"],
    [["--finding", hex, "--checker", checker, "--salt", "nothex"], "--salt is not 32 bytes of hex"],
    [["--finding", hex, "--checker", "0x1", "--salt", hex], "--checker is not an address"],
    [["--duplicate"], "--duplicate is set without --rated"],
    [["--rated", "Info", "--prices", "prices.json"], "--rated Info is not one of Critical, High, Medium, Low"],
    [["--tokens", "0x01,junk"], '--tokens: watched token "0x01" is not an address'],
    [["--bogus"], "Unknown option '--bogus'"],
    [["--deadline", "0"], "--deadline 0 is not a whole number of seconds from 1 to 99999"],
    [["--deadline", "100000"], "--deadline 100000 is not a whole number of seconds from 1 to 99999"],
  ];
  for (const [args, message] of cases) {
    const { err, code } = await replayWith(...args);
    expect({ args, code, lines: err.trim().split("\n").length }).toEqual({ args, code: 1, lines: 1 });
    expect(err).toContain(message);
  }
});

// Nothing listens on the RPC given here: a refused bundle never reaches a fork.
test("a bundle the schema refuses exits 2 with a one-line result, from replay and from hash", async () => {
  const deployer = privateKeyToAccount(generatePrivateKey()).address.toLowerCase();
  const v2 = { ...b, version: 2, deployer, deploy: [{ create: "0x60" }] };
  const cases: [unknown, string][] = [
    [{ ...v2, deployer: b.attacker }, "the deployer and the attacker are the same account; they must differ"],
    [{ ...v2, calls: [{ to: s.target, data: "0xAB" }] }, "calls.0.data has uppercase hex; version 2 needs lowercase"],
    [{ ...b, calls: Array.from({ length: 25 }, () => b.calls[0]) }, "calls has 25 calls; an attacker sends at most 24"],
  ];
  for (const [i, [bundle, reason]] of cases.entries()) {
    const path = join(dir, `refused-${i}.json`);
    await Bun.write(path, JSON.stringify(bundle));
    for (const args of [["replay", "--bundle", path, "--rpc", "http://127.0.0.1:9"], ["hash", "--bundle", path]]) {
      const { out, code } = await cli(args);
      expect({ args: args[0], code, lines: out.trim().split("\n").length, result: JSON.parse(out) }).toEqual({ args: args[0], code: 2, lines: 1, result: { confirmed: false, passes: false, reason } });
    }
  }
});

test("a reserved attacker is measured, and exits 2 with the full result", async () => {
  const path = join(dir, "reserved.json");
  await Bun.write(path, JSON.stringify({ ...b, attacker: "0x0000000000000000000000000000000000000000" }));
  const { out, code } = await cli(["replay", "--bundle", path], { RPC_URL: chain.url });
  expect(code).toBe(2);
  expect(JSON.parse(out)).toMatchObject({ confirmed: false, passes: false, reason: "attacker is a reserved address", measurement: { reason: "attacker is a reserved address" } });
}, 60_000);

test("a replay that cannot run prints one line and exits 1", async () => {
  const { err, code } = await cli(["replay", "--bundle", join(dir, "bundle.json"), "--rpc", "http://127.0.0.1:9"]);
  expect(code).toBe(1);
  expect(err.trim().split("\n")).toHaveLength(1);
  expect(err).not.toContain("    at ");
}, 30_000);

test("repeated --tokens flags add up", async () => {
  const [one, two, three] = tokens;
  const { out } = await cli(["replay", "--bundle", join(dir, "bundle.json"), "--tokens", `${one},${two}`, "--tokens", three!], { RPC_URL: chain.url });
  expect(JSON.parse(out).measurement.balances.map((x: { token: string }) => x.token)).toEqual(["eth", ...[one, two, three].sort()]);
}, 60_000);

test("a watched token needs code at the pinned block, unless the deploy calls create it", async () => {
  const eoa = privateKeyToAccount(generatePrivateKey()).address.toLowerCase();
  const refused = await cli(["replay", "--bundle", join(dir, "bundle.json"), "--tokens", `${tokens[0]},${eoa}`], { RPC_URL: chain.url });
  expect({ code: refused.code, err: refused.err.trim() }).toEqual({ code: 1, err: `--tokens: ${eoa} has no code at block ${b.forkBlock}, so it is not a token` });

  const token = await artifact("Token.sol", "Token");
  const deployer = privateKeyToAccount(generatePrivateKey()).address.toLowerCase() as Address;
  const created = getContractAddress({ from: deployer, nonce: 0n }).toLowerCase();
  const path = join(dir, "deploys-token.json");
  await Bun.write(path, JSON.stringify({ ...b, version: 2, deployer, deploy: [{ create: encodeDeployData({ abi: token.abi, bytecode: token.bytecode.object }) }] }));
  const { out } = await cli(["replay", "--bundle", path, "--tokens", created], { RPC_URL: chain.url });
  expect(JSON.parse(out).measurement.balances.map((x: { token: string }) => x.token)).toEqual(["eth", created]);
}, 60_000);

test("a call the node rejects is measured and exits 2", async () => {
  const path = join(dir, "too-much.json");
  await Bun.write(path, JSON.stringify({ ...b, calls: [{ to: s.target, data: "0x", value: (2000n * 10n ** 18n).toString() }] }));
  const { out, code } = await cli(["replay", "--bundle", path], { RPC_URL: chain.url });
  expect(code).toBe(2);
  expect(JSON.parse(out).measurement.txs).toEqual([{ status: "rejected", gasUsed: "0", created: null }]);
}, 60_000);

test("--deadline stops a replay that hangs, and its fork, and exits 1", async () => {
  const upstream = hangingUpstream();
  try {
    const proc = spawnCli(["replay", "--bundle", join(dir, "bundle.json"), "--rpc", upstream.url, "--deadline", "3"]);
    let anvils: number[] = [];
    await until(async () => (anvils = await children(proc.pid)).length > 0);
    const [err, code] = await Promise.all([new Response(proc.stderr).text(), proc.exited]);
    expect(upstream.hung()).toBe(true);
    expect(code).toBe(1);
    expect(err.trim()).toBe("the replay did not finish within 3 s");
    await until(() => anvils.every((pid) => !alive(pid)), 3_000);
  } finally {
    upstream.stop();
  }
}, 60_000);

// An upstream that answers only the chain id and head checks: anvil never finishes fetching the fork's starting state.
function deadUpstream() {
  const server = Bun.serve({
    port: 0,
    async fetch(req) {
      const body = await req.text();
      if (/"eth_(chainId|blockNumber)"/.test(body)) return fetch(chain.url, { method: "POST", headers: { "content-type": "application/json" }, body });
      return new Promise<Response>(() => {});
    },
  });
  return { url: `http://127.0.0.1:${server.port}`, stop: () => server.stop(true) };
}

test("SIGTERM, SIGHUP and SIGINT stop the fork, mid-replay or while it starts, and exit 143, 129 and 130", async () => {
  const cases = [
    { signal: "SIGTERM", code: 143, upstream: hangingUpstream() },
    { signal: "SIGHUP", code: 129, upstream: hangingUpstream() },
    { signal: "SIGINT", code: 130, upstream: deadUpstream() },
  ] as const;
  for (const { signal, code, upstream } of cases) {
    try {
      const proc = spawnCli(["replay", "--bundle", join(dir, "bundle.json"), "--rpc", upstream.url]);
      let anvils: number[] = [];
      await until(async () => (anvils = await children(proc.pid)).length > 0);
      if ("hung" in upstream) await until(upstream.hung);
      else await Bun.sleep(500);
      proc.kill(signal);
      expect({ signal, code: await proc.exited }).toEqual({ signal, code });
      await until(() => anvils.every((pid) => !alive(pid)), 3_000);
    } finally {
      upstream.stop();
    }
  }
}, 60_000);
