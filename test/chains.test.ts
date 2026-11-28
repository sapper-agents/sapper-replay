import { afterAll, beforeAll, expect, test } from "bun:test";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import type { Address } from "viem";
import { bundleHash, type Bundle } from "../src/bundle";
import { fork } from "../src/anvil";
import { replay } from "../src/replay";
import { seed, type Scenario } from "./scenarios";
import { CHAIN_ID, startChain, type Chain } from "./chain";

// A second chain with Base's id: bundles for contracts outside Robinhood Chain replay on their own chain.
const BASE = 8453;
let base: Chain;
let home: Chain;
let scenario: Scenario;
let block: number;

beforeAll(async () => {
  [base, home] = await Promise.all([startChain(undefined, BASE), startChain()]);
  scenario = (await seed(base))[0]!;
  block = Number(await base.pub.getBlockNumber());
}, 60_000);
afterAll(() => Promise.all([base?.stop(), home?.stop()]));

const fresh = () => privateKeyToAccount(generatePrivateKey()).address.toLowerCase() as Address;

test("a bundle for Base replays on a fork of Base", async () => {
  const attacker = fresh();
  const b: Bundle = { version: 1, chainId: BASE, target: scenario.target, forkBlock: block, attacker, calls: await scenario.exploit(attacker), claim: scenario.claim as Bundle["claim"] };
  const f = await fork({ upstream: base.url, block, chainId: BASE });
  try {
    expect((await replay(f, b, scenario.rules, scenario.watchTokens)).confirmed).toBe(true);
  } finally {
    await f.stop();
  }
}, 60_000);

test("a fork refuses an RPC that serves another chain", async () => {
  await expect(fork({ upstream: home.url, block: 0, chainId: BASE })).rejects.toThrow(`upstream RPC serves chain ${CHAIN_ID}, the fork needs chain ${BASE}`);
});

test("a fork refuses a block past the chain's head before anvil starts", async () => {
  const head = Number(await home.pub.getBlockNumber());
  await expect(fork({ upstream: home.url, block: head + 1, chainId: CHAIN_ID })).rejects.toThrow(`forkBlock ${head + 1} is past the head of chain ${CHAIN_ID}, which is at block ${head}`);
});

test("the bundle hash covers the chain", () => {
  const b: Bundle = { version: 1, chainId: BASE, target: scenario.target, forkBlock: block, attacker: fresh(), calls: [{ to: scenario.target, data: "0x", value: "0" }], claim: { kind: "balance", token: "eth" } };
  expect(bundleHash(b)).not.toBe(bundleHash({ ...b, chainId: CHAIN_ID }));
});

test("a bundle for one chain is refused on a fork of another", async () => {
  const f = await fork({ upstream: home.url, block: 0, chainId: CHAIN_ID });
  try {
    const b: Bundle = { version: 1, chainId: BASE, target: scenario.target, forkBlock: 0, attacker: fresh(), calls: [{ to: scenario.target, data: "0x", value: "0" }], claim: { kind: "balance", token: "eth" } };
    await expect(replay(f, b, [])).rejects.toThrow(`fork serves chain ${CHAIN_ID}, bundle is for chain ${BASE}`);
  } finally {
    await f.stop();
  }
}, 30_000);
