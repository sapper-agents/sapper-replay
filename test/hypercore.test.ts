import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { encodeFunctionData, parseAbiItem, parseEther, type Address } from "viem";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import type { Bundle } from "../src/bundle";
import type { Rule } from "../src/rules";
import { fork } from "../src/anvil";
import { isHyperCore } from "../src/hypercore";
import { passes, replay } from "../src/replay";
import { CHAIN_ID, deploy, startChain, type Chain } from "./chain";

const ELYSIUM = 99901;
const ORACLE_PX = "0x0000000000000000000000000000000000000807";
const CORE_WRITER = "0x3333333333333333333333333333333333333333";

let elysium: Chain;
let robinhood: Chain;
const at: Record<number, { target: Address; block: number }> = {};

async function setup(chain: Chain, chainId: number) {
  const { address } = await deploy(chain, "HyperCore.sol", "CorePriced", [], { value: parseEther("10") });
  at[chainId] = { target: address, block: Number(await chain.pub.getBlockNumber()) };
}

beforeAll(async () => {
  [elysium, robinhood] = await Promise.all([startChain(undefined, ELYSIUM), startChain(undefined, CHAIN_ID)]);
  await Promise.all([setup(elysium, ELYSIUM), setup(robinhood, CHAIN_ID)]);
}, 60_000);
afterAll(() => Promise.all([elysium?.stop(), robinhood?.stop()]));

const fresh = () => privateKeyToAccount(generatePrivateKey()).address.toLowerCase() as Address;

async function run(chain: Chain, chainId: number, calls: Bundle["calls"], rules: Rule[] = []) {
  const { target, block } = at[chainId]!;
  const b: Bundle = { version: 1, chainId, target, forkBlock: block, attacker: fresh(), calls, claim: { kind: "balance", token: "eth" } };
  const f = await fork({ upstream: chain.url, block, chainId });
  try {
    return await replay(f, b, rules);
  } finally {
    await f.stop();
  }
}

const call = (chainId: number, fn: string, args: unknown[] = []) => ({ to: at[chainId]!.target, data: encodeFunctionData({ abi: [parseAbiItem(`function ${fn}`)], args: args as never }), value: "0" });

test("HyperCore is the read precompiles, the CoreWriter and the system address", () => {
  expect(isHyperCore("0x0000000000000000000000000000000000000800")).toBe(true);
  expect(isHyperCore(ORACLE_PX)).toBe(true);
  expect(isHyperCore("0x00000000000000000000000000000000000008ff")).toBe(true);
  expect(isHyperCore(CORE_WRITER)).toBe(true);
  expect(isHyperCore("0x2222222222222222222222222222222222222222")).toBe(true);
  expect(isHyperCore("0x0000000000000000000000000000000000000900")).toBe(false);
  expect(isHyperCore("0x0000000000000000000000000000000000000064")).toBe(false);
});

describe("replay on a HyperCore chain", () => {
  test("a finding that reads a HyperCore precompile is flagged and does not pass", async () => {
    const m = await run(elysium, ELYSIUM, [call(ELYSIUM, "draw()")]);
    expect(m.confirmed).toBe(true);
    expect(m.hypercore).toEqual([ORACLE_PX]);
    expect(passes(m)).toBe(false);
  }, 30_000);

  test("a CoreWriter call is flagged even when nothing is gained", async () => {
    const m = await run(elysium, ELYSIUM, [call(ELYSIUM, "hedge(bytes)", ["0x01"])]);
    expect(m.confirmed).toBe(false);
    expect(m.hypercore).toEqual([CORE_WRITER]);
  }, 30_000);

  test("the same bug without HyperCore carries no flag and passes", async () => {
    const m = await run(elysium, ELYSIUM, [call(ELYSIUM, "drawFixed()")]);
    expect(m.confirmed).toBe(true);
    expect("hypercore" in m).toBe(false);
    expect(passes(m)).toBe(true);
  }, 30_000);

  test("a declared rule that reads HyperCore flags the result", async () => {
    const rule: Rule = { id: "price-set", description: "the payout price is set", lhs: { call: { target: at[ELYSIUM]!.target, fn: "price() view returns (uint256)", args: [] } }, op: ">", rhs: { const: "0" } };
    const m = await run(elysium, ELYSIUM, [call(ELYSIUM, "drawFixed()")], [rule]);
    expect(m.hypercore).toEqual([ORACLE_PX]);
  }, 30_000);

  test("chains without HyperCore are never flagged", async () => {
    const m = await run(robinhood, CHAIN_ID, [call(CHAIN_ID, "draw()")]);
    expect(m.confirmed).toBe(true);
    expect("hypercore" in m).toBe(false);
  }, 30_000);
});
