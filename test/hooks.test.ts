import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { parseEther, type Address } from "viem";
import type { Bundle } from "../src/bundle";
import { expandPack } from "../src/packs";
import { invariantsRoot, normalize, rule } from "../src/rules";
import { fork } from "../src/anvil";
import { replay, resultHash } from "../src/replay";
import lab from "../src/v4/artifacts.json";
import { buildV4 } from "../scripts/build-v4";
import { CHAIN_ID, startChain, type Chain } from "./chain";
import { MANAGER, router, seedHooks, type HookScenario } from "./hooks";
import { encodeDeployData, encodeFunctionData, getContractAddress, zeroAddress } from "viem";

let chain: Chain;
let scenarios: HookScenario[];
let block: number;

beforeAll(async () => {
  chain = await startChain();
  scenarios = await seedHooks(chain);
  block = Number(await chain.pub.getBlockNumber());
}, 120_000);
afterAll(() => chain.stop());

const fresh = () => privateKeyToAccount(generatePrivateKey()).address.toLowerCase() as Address;
const by = (name: string) => scenarios.find((s) => s.name === name)!;

async function run(s: HookScenario, attacker: Address, calls?: Bundle["calls"], claim?: Bundle["claim"]) {
  const b: Bundle = { version: 1, chainId: CHAIN_ID, target: s.target, forkBlock: block, attacker, calls: calls ?? (await s.exploit(attacker)), claim: claim ?? (s.claim as Bundle["claim"]) };
  const f = await fork({ upstream: chain.url, block, chainId: CHAIN_ID });
  try {
    return await replay(f, b, s.rules, s.watchTokens);
  } finally {
    await f.stop();
  }
}

describe("uniswap v4 hook pack", () => {
  test("seven hooks are seeded, one or more per bug class", () => {
    expect(scenarios.length).toBe(7);
    expect(new Set(scenarios.map((s) => s.bugClass)).size).toBe(5);
  });

  test("the pack holds on every seeded hook before any attack", async () => {
    const rows = [];
    for (const s of scenarios) {
      const a = fresh();
      const m = await run(s, a, [{ to: a, data: "0x", value: "0" }], { kind: "invariant", invariantId: "v4-pool-usable" });
      expect(m.probes?.every((p) => p.seeded)).toBe(true);
      for (const r of m.rules) rows.push({ hook: s.name, rule: r.id, before: r.before.holds, value: r.before.lhs, after: r.after.holds });
    }
    const broken = rows.filter((r) => !r.before || !r.after);
    if (broken.length) console.table(rows);
    expect(broken).toEqual([]);
  }, 240_000);

  test("every seeded exploit reproduces from a fresh account", async () => {
    const results = [];
    for (const s of scenarios) {
      const m = await run(s, fresh());
      results.push({ name: s.name, confirmed: m.confirmed, reason: m.reason, txs: m.txs.map((t) => t.status).join(",") });
    }
    if (results.some((r) => !r.confirmed)) console.table(results);
    expect(results.filter((r) => r.confirmed).length).toBe(7);
  }, 240_000);

  test("replay with probes is deterministic across fresh forks", async () => {
    const s = by("ledger hook");
    const a = fresh();
    const calls = await s.exploit(a);
    const [x, y] = [await run(s, a, calls), await run(s, a, calls)];
    expect(x.confirmed).toBe(true);
    expect(resultHash(x)).toBe(resultHash(y));
  }, 120_000);

  test("ordinary swaps break no rule", async () => {
    const s = by("keeper fee hook");
    const a = fresh();
    const r = getContractAddress({ from: a, nonce: 0n }).toLowerCase() as Address;
    const key = { ...s.pool, currency0: s.pool.currency0 as Address, currency1: s.pool.currency1 as Address, hooks: s.pool.hooks as Address };
    const swap = (zeroForOne: boolean, amount: bigint) => ({ to: r, data: encodeFunctionData({ abi: router.abi, functionName: "swap", args: [key, zeroForOne, amount, "0x"] }), value: "0" });
    const calls = [{ create: encodeDeployData({ abi: router.abi, bytecode: router.bytecode as `0x${string}`, args: [MANAGER] }), data: "0x" as const, value: parseEther("20").toString() }, swap(true, -parseEther("10")), swap(false, -parseEther("5"))];
    for (const id of ["v4-swap-terms", "v4-lp-withdraw", "v4-hook-fee", "v4-pool-usable"]) {
      const m = await run(s, a, calls, { kind: "invariant", invariantId: id });
      expect(m.txs.every((t) => t.status === "success")).toBe(true);
      expect(m.confirmed).toBe(false);
    }
  }, 120_000);

  test("earning the rebate hook's reward by trading, without re-entering, loses ETH", async () => {
    const s = by("rebate hook");
    const a = fresh();
    const r = getContractAddress({ from: a, nonce: 0n }).toLowerCase() as Address;
    const key = { ...s.pool, currency0: s.pool.currency0 as Address, currency1: s.pool.currency1 as Address, hooks: s.pool.hooks as Address };
    const swap = (zeroForOne: boolean, amount: bigint) => ({ to: r, data: encodeFunctionData({ abi: router.abi, functionName: "swap", args: [key, zeroForOne, amount, "0x"] }), value: "0" });
    const calls = [
      { create: encodeDeployData({ abi: router.abi, bytecode: router.bytecode as `0x${string}`, args: [MANAGER] }), data: "0x" as const, value: parseEther("30").toString() },
      swap(true, -parseEther("25")), swap(false, -parseEther("24")), swap(true, -parseEther("25")), swap(false, -parseEther("24")),
      { to: r, data: encodeFunctionData({ abi: router.abi, functionName: "sweep", args: [zeroAddress, a] }), value: "0" },
    ];
    const m = await run(s, a, calls, { kind: "balance", token: "eth" });
    expect(m.txs.every((t) => t.status === "success")).toBe(true);
    expect(m.confirmed).toBe(false);
  }, 60_000);

  test("buying the pool's token with ETH is not a finding", async () => {
    const s = by("keeper fee hook");
    const a = fresh();
    const r = getContractAddress({ from: a, nonce: 0n }).toLowerCase() as Address;
    const key = { ...s.pool, currency0: s.pool.currency0 as Address, currency1: s.pool.currency1 as Address, hooks: s.pool.hooks as Address };
    const calls = [
      { create: encodeDeployData({ abi: router.abi, bytecode: router.bytecode as `0x${string}`, args: [MANAGER] }), data: "0x" as const, value: parseEther("2").toString() },
      { to: r, data: encodeFunctionData({ abi: router.abi, functionName: "swap", args: [key, true, -parseEther("1"), "0x"] }), value: "0" },
      { to: r, data: encodeFunctionData({ abi: router.abi, functionName: "sweep", args: [key.currency1, a] }), value: "0" },
    ];
    const m = await run(s, a, calls, { kind: "balance", token: s.pool.currency1.toLowerCase() as Address });
    expect(BigInt(m.balances.find((b) => b.token === s.pool.currency1)!.after)).toBeGreaterThan(0n);
    expect(m.confirmed).toBe(false);
    expect(m.reason).toContain("fell");
  }, 60_000);

  test("pack rules pass the rule schema with the same root, and bad pack input is refused", () => {
    const pack = expandPack({ id: "uniswap-v4-hooks", pool: { ...scenarios[0]!.pool, hooks: scenarios[0]!.pool.hooks.toUpperCase().replace("0X", "0x") }, hookFeeBps: 25 }, scenarios[0]!.target, 4663);
    if ("error" in pack) throw new Error(pack.error);
    const parsed = pack.rules.map((r) => normalize(rule.parse(JSON.parse(JSON.stringify(r)))));
    expect(invariantsRoot(parsed)).toBe(invariantsRoot(pack.rules.map(normalize)));
    expect(expandPack({ id: "uniswap-v4-hooks" }, scenarios[0]!.target, 1)).toEqual({ error: "Uniswap v4 hook checks are available on Robinhood Chain and Elysium." });
    expect("error" in expandPack({ id: "uniswap-v4-hooks", pool: { ...scenarios[0]!.pool, hooks: zeroAddress } }, scenarios[0]!.target, 4663)).toBe(true);
    expect(expandPack({ id: "uniswap-v4-hooks", hookData: "0xzz" }, scenarios[0]!.target, 4663)).toEqual({ error: "hookData: must be hex bytes" });
    expect("error" in expandPack({ id: "uniswap-v4-hooks", hookFeeBps: 10_001 }, scenarios[0]!.target, 4663)).toBe(true);
  });

  test("the committed probe and router bytecode match their source", async () => {
    const built = await buildV4();
    for (const name of Object.keys(lab) as (keyof typeof lab)[]) expect(built[name]!.runtime).toBe(lab[name].runtime);
  }, 120_000);
});
