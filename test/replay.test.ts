import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { encodeDeployData, encodeFunctionData, getContractAddress, parseEther, type Address } from "viem";
import type { Bundle } from "../src/bundle";
import { fork } from "../src/anvil";
import { canonicalRules, replay, resultHash } from "../src/replay";
import type { Rule } from "../src/rules";
import { seed, type Scenario } from "./scenarios";
import { artifact, CHAIN_ID, KEYS, startChain, type Chain } from "./chain";

let chain: Chain;
let scenarios: Scenario[];
let block: number;

beforeAll(async () => {
  chain = await startChain();
  scenarios = await seed(chain);
  block = Number(await chain.pub.getBlockNumber());
}, 60_000);
afterAll(() => chain.stop());

const fresh = () => privateKeyToAccount(generatePrivateKey()).address.toLowerCase() as Address;

async function run(s: Scenario, attacker: Address, calls?: Bundle["calls"], tokens: string[] = s.watchTokens) {
  const b: Bundle = { version: 1, chainId: CHAIN_ID, target: s.target, forkBlock: block, attacker, calls: calls ?? (await s.exploit(attacker)), claim: s.claim as Bundle["claim"] };
  const f = await fork({ upstream: chain.url, block, chainId: CHAIN_ID });
  try {
    return await replay(f, b, s.rules, tokens);
  } finally {
    await f.stop();
  }
}

describe("seeded bugs", () => {
  test("ten fixtures are seeded", () => expect(scenarios.length).toBe(10));

  test("every seeded exploit reproduces from a fresh account", async () => {
    const results = [];
    for (const s of scenarios) {
      const m = await run(s, fresh());
      results.push({ name: s.name, confirmed: m.confirmed, reason: m.reason });
    }
    const confirmed = results.filter((r) => r.confirmed);
    if (confirmed.length < 10) console.table(results);
    expect(confirmed.length).toBe(10);
  }, 120_000);

  test("replay is deterministic across fresh forks", async () => {
    const s = scenarios[3]!;
    const attacker = fresh();
    const calls = await s.exploit(attacker);
    const [a, b] = [await run(s, attacker, calls), await run(s, attacker, calls)];
    expect(resultHash(a)).toBe(resultHash(b));
  }, 60_000);

  test("the order of rules and watched tokens does not change the result", async () => {
    const s = scenarios.find((x) => x.name === "arbitrary call")!;
    const other = scenarios.find((x) => x.name === "spot price oracle")!.watchTokens[0]!;
    const extra: Rule = { id: "always", description: "a rule that always holds", lhs: { const: "1" }, op: "==", rhs: { const: "1" } };
    const attacker = fresh();
    const calls = await s.exploit(attacker);
    const ab = await run({ ...s, rules: [s.rules[0]!, extra] }, attacker, calls, [s.watchTokens[0]!, other]);
    const ba = await run({ ...s, rules: [extra, s.rules[0]!] }, attacker, calls, [` ${other.toUpperCase().replace("0X", "0x")} `, s.watchTokens[0]!, other]);
    expect(ab.confirmed).toBe(true);
    expect(resultHash(ab)).toBe(resultHash(ba));
    expect(ab.balances.map((x) => x.token)).toEqual(["eth", ...[s.watchTokens[0]!, other].sort()]);
    expect(ab.rules.map((r) => r.id)).toEqual(canonicalRules([s.rules[0]!, extra]).map((r) => r.id));
    await expect(run(s, attacker, calls, [s.watchTokens[0]!, "not-an-address"])).rejects.toThrow('watched token "not-an-address" is not an address');
  }, 60_000);

  test("a privileged or used account cannot confirm", async () => {
    const owner = privateKeyToAccount(KEYS[0]).address.toLowerCase() as Address;
    const s = scenarios.find((x) => x.name === "upgrade drops owner check")!;
    const m = await run(s, owner);
    expect(m.confirmed).toBe(false);
    expect(m.attackerFresh).toBe(false);
  }, 30_000);

  test("a gain taken from another contract does not confirm against the watched one", async () => {
    const donor = scenarios.find((x) => x.name === "reinitializable owner")!;
    const watched = scenarios.find((x) => x.name === "unauthenticated fee recipient")!;
    const attacker = fresh();
    const m = await run({ ...watched, rules: [], claim: { kind: "balance", token: "eth" } }, attacker, await donor.exploit(attacker));
    expect(m.confirmed).toBe(false);
    expect(m.reason).toBe("attacker balance of eth increased, but the watched contract lost none");
    expect(BigInt(m.balances[0]!.after)).toBeGreaterThan(BigInt(m.balances[0]!.before));
    expect(m.target[0]!.after).toBe(m.target[0]!.before);
  }, 30_000);

  test("a bundle that breaks nothing does not confirm", async () => {
    const s = scenarios.find((x) => x.name === "redeem without burn")!;
    const m = await run(s, fresh(), [{ to: s.target, data: "0x", value: "0" }]);
    expect(m.confirmed).toBe(false);
  }, 30_000);
});

describe("code that is not deployed yet", () => {
  // A re-runnable initializer, deployed and funded by a fresh deployer inside the bundle.
  async function undeployed(attacker: Address, deployer = fresh()) {
    const a = await artifact("Vulnerable.sol", "ReinitVault");
    const vault = getContractAddress({ from: deployer, nonce: 0n }).toLowerCase() as Address;
    const b: Bundle = {
      version: 2, chainId: CHAIN_ID, target: vault, forkBlock: block, deployer, attacker,
      deploy: [
        { create: encodeDeployData({ abi: a.abi, bytecode: a.bytecode.object }), data: "0x", value: "0" },
        { to: vault, data: encodeFunctionData({ abi: a.abi, functionName: "initialize", args: [deployer] }), value: "0" },
        { to: vault, data: "0x", value: parseEther("5").toString() },
      ],
      calls: [
        { to: vault, data: encodeFunctionData({ abi: a.abi, functionName: "initialize", args: [attacker] }), value: "0" },
        { to: vault, data: encodeFunctionData({ abi: a.abi, functionName: "sweep" }), value: "0" },
      ],
      claim: { kind: "balance", token: "eth" },
    };
    return b;
  }

  async function replayOnFork(b: Bundle) {
    const f = await fork({ upstream: chain.url, block, chainId: CHAIN_ID });
    try {
      return await replay(f, b, []);
    } finally {
      await f.stop();
    }
  }

  test("a version 2 bundle deploys first, then confirms the same result on every fork", async () => {
    const b = await undeployed(fresh());
    const [x, y] = [await replayOnFork(b), await replayOnFork(b)];
    expect(x.confirmed).toBe(true);
    expect(x.privileged).toBe(false);
    expect(x.deploy!.every((t) => t.status === "success")).toBe(true);
    expect(resultHash(x)).toBe(resultHash(y));
  }, 60_000);

  test("the deployer is never the attacker, and a reverted deploy confirms nothing", async () => {
    const attacker = fresh();
    await expect(replayOnFork({ ...(await undeployed(attacker)), deployer: attacker })).rejects.toThrow();
    const b = await undeployed(fresh());
    const m = await replayOnFork({ ...b, deploy: [b.deploy![0]!, { to: b.target, data: "0xdeadbeef", value: "0" }] });
    expect(m.confirmed).toBe(false);
    expect(m.reason).toBe("deploy call 1 reverted");
  }, 60_000);

  test("a deployer with history is refused", async () => {
    const used = privateKeyToAccount(KEYS[0]).address.toLowerCase() as Address;
    const m = await replayOnFork(await undeployed(fresh(), used));
    expect(m.confirmed).toBe(false);
    const nonce = await chain.pub.getTransactionCount({ address: used, blockNumber: BigInt(block) });
    expect(m.reason).toBe(`deployer account is not fresh at the pinned block: its nonce is ${nonce}`);
  }, 30_000);
});
