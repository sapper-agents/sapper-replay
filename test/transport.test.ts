import { afterAll, beforeAll, expect, test } from "bun:test";
import { encodeAbiParameters, encodeFunctionData, keccak256, type Address } from "viem";
import type { Bundle } from "../src/bundle";
import type { Rule } from "../src/rules";
import { fork } from "../src/anvil";
import { replay, resultHash } from "../src/replay";
import { evaluate } from "../src/rules";
import { CHAIN_ID, deploy, startChain, type Chain } from "./chain";

// A replay measures the contract, never the network. When the upstream fails a request mid-replay, the fork answers
// with an error; read as a revert, it would break any rule that reads the state it failed to fetch.
let chain: Chain;
let proxy: ReturnType<typeof Bun.serve>;
let failing = false;
let target: Address;
let b: Bundle;
let rules: Rule[];

// The storage slot of vals[1] in Flaky, which only the reading after the bundle touches.
const COLD = keccak256(encodeAbiParameters([{ type: "uint256" }, { type: "uint256" }], [1n, 1n])).slice(2);

beforeAll(async () => {
  chain = await startChain();
  proxy = Bun.serve({
    port: 0,
    async fetch(req) {
      const body = await req.text();
      if (failing && body.toLowerCase().includes(COLD)) return new Response("upstream unavailable", { status: 503 });
      return fetch(chain.url, { method: "POST", headers: { "content-type": "application/json" }, body });
    },
  });
  const flaky = await deploy(chain, "Flaky.sol", "Flaky");
  target = flaky.address;
  rules = [{ id: "value-fixed", description: "value stays at seven", lhs: { call: { target, fn: "value() view returns (uint256)", args: [] } }, op: "==", rhs: { const: "7" } }];
  b = {
    version: 1, chainId: CHAIN_ID, target, forkBlock: Number(await chain.pub.getBlockNumber()),
    attacker: "0x7e57000000000000000000000000000000000001",
    calls: [{ to: target, data: encodeFunctionData({ abi: flaky.abi, functionName: "bump" }), value: "0" }],
    claim: { kind: "invariant", invariantId: "value-fixed" },
  };
}, 30_000);
afterAll(async () => {
  proxy?.stop(true);
  await chain?.stop();
});

async function run() {
  const f = await fork({ upstream: `http://127.0.0.1:${proxy.port}`, block: b.forkBlock, chainId: CHAIN_ID });
  try {
    return await replay(f, b, rules);
  } finally {
    await f.stop();
  }
}

test("an upstream that fails mid-replay stops the replay instead of breaking a rule", async () => {
  failing = true;
  try {
    await expect(run()).rejects.toThrow(/503/);
  } finally {
    failing = false;
  }
}, 120_000);

// Telling transport errors from reverts must not change what a replay on a healthy upstream measures.
test("the same bundle on a healthy upstream measures its pinned result", async () => {
  const m = await run();
  expect(m.confirmed).toBe(false);
  expect(m.reason).toBe("rule value-fixed still holds after the bundle");
  expect(resultHash(m)).toBe("0x6cccb7ef99c5abc0def85f002ca57f162ab74c7f445990d54e3f1555b364a26c");
}, 60_000);

test("a read the EVM reverts or halts still counts as a revert", async () => {
  const code = { reverts: "0x60006000fd", "runs-out-of-gas": "0x5b600056", "underflows-the-stack": "0x01" };
  const at = (i: number) => `0x${(0x7e5700 + i).toString(16).padStart(40, "0")}` as Address;
  for (const [i, bytecode] of Object.values(code).entries()) await chain.test.setCode({ address: at(i), bytecode: bytecode as `0x${string}` });
  await chain.test.mine({ blocks: 1 });
  const block = Number(await chain.pub.getBlockNumber());
  const f = await fork({ upstream: chain.url, block, chainId: CHAIN_ID });
  try {
    const reads: Rule[] = Object.keys(code).map((id, i) => ({ id, description: `a call that ${id}`, lhs: { call: { target: at(i), fn: "value() view returns (uint256)", args: [] } }, op: "==", rhs: { const: "0" } }));
    expect((await evaluate(f.pub, reads)).map((e) => e.lhs)).toEqual(["revert", "revert", "revert"]);
  } finally {
    await f.stop();
  }
}, 60_000);
