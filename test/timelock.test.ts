import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { concat, encodeFunctionData, pad, parseEther, zeroAddress, type Address } from "viem";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { bundleHash, type Bundle, type Setup } from "../src/bundle";
import { fork } from "../src/anvil";
import { replay, resultHash } from "../src/replay";
import { operationIds, SETUP_ACCOUNT } from "../src/timelock";
import { CHAIN_ID, send, startChain, type Chain } from "./chain";
import { address, floorRule, governedVault, queueBuggyUpgrade, type Governed } from "./timelock";

const OWNER = 1;
let chain: Chain;
const fresh = () => privateKeyToAccount(generatePrivateKey()).address.toLowerCase() as Address;

beforeAll(async () => {
  chain = await startChain();
}, 30_000);
afterAll(() => chain.stop());

const drain = (g: Governed, attacker: Address) => [{ to: g.proxy.address, data: encodeFunctionData({ abi: g.v1.abi, functionName: "withdraw", args: [attacker, parseEther("12")] }), value: "0" }];

async function run(g: Governed, forkBlock: number, attacker: Address, setup?: Setup) {
  const b: Bundle = { version: setup ? 2 : 1, chainId: CHAIN_ID, target: g.proxy.address, forkBlock, attacker, calls: drain(g, attacker), claim: { kind: "invariant", invariantId: "assets-floor" }, ...(setup ? { setup } : {}) };
  const f = await fork({ upstream: chain.url, block: forkBlock, chainId: CHAIN_ID });
  try {
    return await replay(f, b, [floorRule(g.proxy.address)]);
  } finally {
    await f.stop();
  }
}

describe("queued upgrade setup", () => {
  let g: Governed;
  let queued: Awaited<ReturnType<typeof queueBuggyUpgrade>>;

  beforeAll(async () => {
    g = await governedVault(chain, OWNER);
    queued = await queueBuggyUpgrade(chain, g, OWNER);
  }, 60_000);

  const withExecutor = () => ({ ...queued.setup, executor: address(OWNER) });

  test("the attack confirms only on the post-upgrade state", async () => {
    const attacker = fresh();
    const m = await run(g, queued.block, attacker, withExecutor());
    expect(m.reason).toBe("rule assets-floor broken");
    expect(m.confirmed).toBe(true);
    expect(m.setup?.operationId).toBe(operationIds(queued.setup).single!);
    expect(BigInt(m.setup!.executedAt)).toBeGreaterThanOrEqual(BigInt(m.setup!.readyAt));

    const without = await run(g, queued.block, attacker);
    expect(without.confirmed).toBe(false);
    expect(without.setup).toBeUndefined();
  }, 60_000);

  test("replay is deterministic and the setup is part of the bundle hash", async () => {
    const attacker = fresh();
    const [a, b] = [await run(g, queued.block, attacker, withExecutor()), await run(g, queued.block, attacker, withExecutor())];
    expect(resultHash(a)).toBe(resultHash(b));
    const base: Bundle = { version: 1, chainId: CHAIN_ID, target: g.proxy.address, forkBlock: queued.block, attacker, calls: drain(g, attacker), claim: { kind: "invariant", invariantId: "assets-floor" } };
    expect(bundleHash({ ...base, version: 2, setup: withExecutor() })).not.toBe(bundleHash(base));
    // A setup is a version 2 field: an engine that predates it refuses the bundle instead of dropping the upgrade.
    expect(() => bundleHash({ ...base, setup: withExecutor() })).toThrow();
  }, 60_000);

  test("a setup that does not match the queued operation is rejected", async () => {
    const tampered = { ...withExecutor(), payloads: [encodeFunctionData({ abi: g.proxy.abi, functionName: "upgradeTo", args: [fresh()] })] };
    const m = await run(g, queued.block, fresh(), tampered);
    expect(m.confirmed).toBe(false);
    expect(m.reason).toBe("setup does not match an operation pending on the timelock at the pinned block");
    expect(m.txs).toHaveLength(0);
  }, 30_000);

  test("an operation that is not pending at the fork block is rejected", async () => {
    const before = await run(g, queued.block - 1, fresh(), withExecutor());
    expect(before.confirmed).toBe(false);
    expect(before.reason).toBe("setup does not match an operation pending on the timelock at the pinned block");
  }, 30_000);

  test("an executor without EXECUTOR_ROLE, or none when the role is closed, is rejected", async () => {
    const stranger = await run(g, queued.block, fresh(), { ...queued.setup, executor: fresh() });
    expect(stranger.reason).toBe("setup executor does not hold EXECUTOR_ROLE");
    const unnamed = await run(g, queued.block, fresh(), queued.setup);
    expect(unnamed.reason).toBe("EXECUTOR_ROLE is not open, so the setup must name an executor");
  }, 30_000);

  test("the attacker cannot be the executor", async () => {
    const m = await run(g, queued.block, address(OWNER), withExecutor());
    expect(m.confirmed).toBe(false);
    expect(m.reason).toBe("setup executor is the attacker");
  }, 30_000);
});

test("an attacker holding a timelock role cannot confirm", async () => {
  const insider = fresh();
  const g = await governedVault(chain, OWNER, { proposers: [address(OWNER), insider] });
  const queued = await queueBuggyUpgrade(chain, g, OWNER);
  const m = await run(g, queued.block, insider, { ...queued.setup, executor: address(OWNER) });
  expect(m.attackerFresh).toBe(true);
  expect(m.privileged).toBe(true);
  expect(m.confirmed).toBe(false);
  expect(m.reason).toBe("attacker holds a role on the timelock");
}, 60_000);

test("an open executor role and a batch run through executeBatch from the setup account", async () => {
  const g = await governedVault(chain, OWNER, { executors: [zeroAddress] });
  const other = await governedVault(chain, OWNER);
  const ping = { target: other.proxy.address, data: encodeFunctionData({ abi: other.v1.abi, functionName: "totalAssets" }) };
  const queued = await queueBuggyUpgrade(chain, g, OWNER, { batchWith: ping });
  const m = await run(g, queued.block, fresh(), queued.setup);
  expect(m.confirmed).toBe(true);
  expect(m.setup?.operationId).toBe(operationIds(queued.setup).batch);
  expect(m.setup?.executor).toBe(SETUP_ACCOUNT.toLowerCase());
}, 60_000);

test("cancelling the operation on chain leaves nothing to replay against", async () => {
  const g = await governedVault(chain, OWNER);
  const queued = await queueBuggyUpgrade(chain, g, OWNER);
  const receipt = await send(chain, OWNER, g.timelock.address, g.timelock.abi, "cancel", [operationIds(queued.setup).single!]);
  const m = await run(g, Number(receipt.blockNumber), fresh(), { ...queued.setup, executor: address(OWNER) });
  expect(m.confirmed).toBe(false);
  expect(m.reason).toBe("setup does not match an operation pending on the timelock at the pinned block");
}, 60_000);


test("a queued operation that names the attacker cannot confirm", async () => {
  const attacker = fresh();
  const g = await governedVault(chain, OWNER, { executors: [zeroAddress] });
  const ping = { target: g.proxy.address, data: concat([encodeFunctionData({ abi: g.v1.abi, functionName: "totalAssets" }), pad(attacker)]) };
  const queued = await queueBuggyUpgrade(chain, g, OWNER, { batchWith: ping });
  const m = await run(g, queued.block, attacker, queued.setup);
  expect(m.setup?.operationId).toBe(operationIds(queued.setup).batch);
  expect(m).toMatchObject({ privileged: true, confirmed: false, reason: "the queued operation names the attacker or a contract it creates" });
}, 60_000);
