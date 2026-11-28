import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { encodeDeployData, encodeFunctionData, getContractAddress, keccak256, parseEther, toBytes, zeroAddress, type Abi, type Address } from "viem";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import type { Bundle } from "../src/bundle";
import type { Rule } from "../src/rules";
import { fork } from "../src/anvil";
import { PROBE, PROBE_OPERATOR, TEST_TOKEN } from "../src/probe";
import { deploy as deployCalls, replay, resultHash, type Measurement } from "../src/replay";
import { SETUP_ACCOUNT } from "../src/timelock";
import { artifact, CHAIN_ID, deploy, KEYS, send, startChain, type Chain } from "./chain";

// Bundles that must never confirm, whatever their calls do.
let chain: Chain;
let target: Address;
let block: number;

beforeAll(async () => {
  chain = await startChain();
  target = (await deploy(chain, "Vulnerable.sol", "OpenSetter")).address;
  await chain.pub.waitForTransactionReceipt({ hash: await chain.wallet(0).sendTransaction({ to: target, value: parseEther("3") }) });
  block = Number(await chain.pub.getBlockNumber());
}, 30_000);
afterAll(() => chain?.stop());

const fresh = () => privateKeyToAccount(generatePrivateKey()).address.toLowerCase() as Address;
const plain = (attacker: Address): Bundle => ({ version: 1, chainId: CHAIN_ID, target, forkBlock: block, attacker, calls: [{ to: target, data: "0x", value: "0" }], claim: { kind: "balance", token: "eth" } });

async function run(b: Bundle, rules: Rule[] = [], tokens: string[] = [], on: Chain = chain): Promise<Measurement> {
  const f = await fork({ upstream: on.url, block: b.forkBlock, chainId: b.chainId });
  try {
    return await replay(f, b, rules, tokens);
  } finally {
    await f.stop();
  }
}

test("the engine's own accounts and keyless addresses cannot attack, deploy or execute", async () => {
  const word = `0x${"00".repeat(32)}` as const;
  const cases: [Bundle, string][] = [
    ...[PROBE, PROBE_OPERATOR, TEST_TOKEN, SETUP_ACCOUNT, "0x0000000000000000000000000000000000000000", "0x0000000000000000000000000000000000000005", "0x0000000000000000000000000000000000000807", "0x3333333333333333333333333333333333333333"].map(
      (a) => [plain(a.toLowerCase() as Address), "attacker is a reserved address"] as [Bundle, string],
    ),
    [{ ...plain(fresh()), version: 2, deployer: PROBE_OPERATOR.toLowerCase() as Address, deploy: [{ create: "0x00", data: "0x", value: "0" }] }, "deployer is a reserved address"],
    [{ ...plain(fresh()), version: 2, setup: { timelock: target, targets: [target], values: ["0"], payloads: ["0x"], predecessor: word, salt: word, executor: TEST_TOKEN.toLowerCase() as Address } }, "setup executor is a reserved address"],
  ];
  for (const [b, reason] of cases) {
    const m = await run(b);
    expect({ attacker: b.attacker, reason: m.reason, confirmed: m.confirmed, txs: m.txs.length }).toEqual({ attacker: b.attacker, reason, confirmed: false, txs: 0 });
  }
}, 120_000);

const fn = (abi: Abi, functionName: string, args: unknown[] = []) => encodeFunctionData({ abi, functionName, args } as never);

test("an attacker that is the pending owner of an Ownable2Step contract is privileged", async () => {
  const owner = privateKeyToAccount(KEYS[0]).address;
  const v = await deploy(chain, "Cheats.sol", "Vault2Step", [owner]);
  await chain.wallet(0).sendTransaction({ to: v.address, value: parseEther("5") });
  const attacker = fresh();
  const receipt = await send(chain, 0, v.address, v.abi, "transferOwnership", [attacker]);
  const m = await run({ version: 1, chainId: CHAIN_ID, target: v.address, forkBlock: Number(receipt.blockNumber), attacker, calls: [{ to: v.address, data: fn(v.abi, "acceptOwnership"), value: "0" }, { to: v.address, data: fn(v.abi, "sweep"), value: "0" }], claim: { kind: "balance", token: "eth" } });
  expect(m.txs.map((t) => t.status)).toEqual(["success", "success"]);
  expect(m).toMatchObject({ privileged: true, confirmed: false, reason: "attacker holds a privileged role on the target" });
}, 60_000);

test("an attacker that is a proxy's ERC-1967 admin, or owns that admin, is privileged", async () => {
  const v1 = await deploy(chain, "Vulnerable.sol", "VaultV1");
  for (const asOwner of [false, true]) {
    const attacker = fresh();
    const proxy = await deploy(chain, "Vulnerable.sol", "Proxy", [v1.address]);
    const admin = asOwner ? (await deploy(chain, "Cheats.sol", "Vault2Step", [attacker])).address : attacker;
    const receipt = await send(chain, 0, proxy.address, proxy.abi, "changeAdmin", [admin]);
    const m = await run({ version: 1, chainId: CHAIN_ID, target: proxy.address, forkBlock: Number(receipt.blockNumber), attacker, calls: [{ to: proxy.address, data: "0x", value: "0" }], claim: { kind: "balance", token: "eth" } });
    expect({ asOwner, privileged: m.privileged, reason: m.reason }).toEqual({ asOwner, privileged: true, reason: "attacker holds a privileged role on the target" });
  }
}, 60_000);

const roleToken = await artifact("Cheats.sol", "RoleToken");

describe("deploy calls that hand the attacker access", () => {
  const MINTER = keccak256(toBytes("MINTER_ROLE"));
  const mask = (a: Address) => `0x${(BigInt(a) ^ (2n ** 160n - 1n)).toString(16).padStart(40, "0")}`;
  async function granting(grant: (token: Address, attacker: Address) => `0x${string}`, holder?: (attacker: Address) => Address) {
    const t = roleToken;
    const deployer = fresh(), attacker = fresh();
    const token = getContractAddress({ from: deployer, nonce: 0n }).toLowerCase() as Address;
    const to = holder ? holder(attacker) : attacker;
    return run({
      version: 2, chainId: CHAIN_ID, target: token, forkBlock: block, deployer, attacker,
      deploy: [{ create: encodeDeployData({ abi: t.abi, bytecode: t.bytecode.object }), data: "0x", value: "0" }, { to: token, data: grant(token, attacker), value: "0" }],
      calls: [{ to: token, data: fn(t.abi, "mint", [to, 10n ** 24n]), value: "0" }],
      claim: { kind: "balance", token },
    });
  }
  const t = roleToken;

  test("a role granted in calldata", async () => {
    const m = await granting((_, a) => fn(t.abi, "grantRole", [MINTER, a]));
    expect(m).toMatchObject({ privileged: true, confirmed: false, reason: "the deploy calls name the attacker or a contract it creates" });
  }, 30_000);

  test("a role granted to a contract the attacker creates", async () => {
    const created = (a: Address) => getContractAddress({ from: a, nonce: 3n }).toLowerCase() as Address;
    const m = await granting((_, a) => fn(t.abi, "grantRole", [MINTER, created(a)]));
    expect(m.reason).toBe("the deploy calls name the attacker or a contract it creates");
  }, 30_000);

  test("a role only the deploy logs name", async () => {
    const m = await granting((_, a) => fn(t.abi, "grantMasked", [MINTER, mask(a)]));
    expect(m.deploy!.every((x) => x.status === "success")).toBe(true);
    expect(m.reason).toBe("the deploy calls name the attacker or a contract it creates");
  }, 30_000);
});

test("a target with no code before the attacker's calls cannot confirm", async () => {
  const selfMint = await artifact("Cheats.sol", "SelfMint");
  const attacker = fresh();
  const own = getContractAddress({ from: attacker, nonce: 0n }).toLowerCase() as Address;
  const v1 = await run({ version: 1, chainId: CHAIN_ID, target: own, forkBlock: block, attacker, calls: [{ create: encodeDeployData({ abi: selfMint.abi, bytecode: selfMint.bytecode.object }), data: "0x", value: "0" }], claim: { kind: "balance", token: own } });
  expect(v1.txs[0]!.created).toBe(own);
  expect(v1).toMatchObject({ confirmed: false, reason: "target has no code at the pinned block" });

  const deployer = fresh();
  const v2 = await run({ ...plain(fresh()), version: 2, target: getContractAddress({ from: deployer, nonce: 1n }).toLowerCase() as Address, deployer, deploy: [{ create: encodeDeployData({ abi: selfMint.abi, bytecode: selfMint.bytecode.object }), data: "0x", value: "0" }] });
  expect(v2).toMatchObject({ confirmed: false, reason: "target has no code before the attacker's calls" });
}, 60_000);

test("a call the node rejects ends the bundle and is measured the same on every fork", async () => {
  const attacker = fresh();
  const tooMuch: Bundle = { ...plain(attacker), calls: [{ to: target, data: "0x", value: "1" }, { to: target, data: "0x", value: parseEther("2000").toString() }, { to: target, data: "0x", value: "0" }] };
  const [x, y] = [await run(tooMuch), await run(tooMuch)];
  expect(x.txs.map((t) => t.status)).toEqual(["success", "rejected"]);
  expect(x).toMatchObject({ confirmed: false, reason: "call 1 was rejected before it ran" });
  expect(resultHash(x)).toBe(resultHash(y));

  const initcode = await run({ ...plain(fresh()), calls: [{ create: `0x${"00".repeat(49_153)}`, data: "0x", value: "0" }] });
  expect(initcode.txs).toEqual([{ status: "rejected", gasUsed: "0", created: null }]);

  const deployer = fresh();
  const deploy = await run({ ...plain(fresh()), version: 2, deployer, deploy: [{ create: `0x${"00".repeat(49_153)}`, data: "0x", value: "0" }] });
  expect(deploy.reason).toBe("deploy call 0 was rejected before it ran");
}, 60_000);

test("an attacker with a nonce, code, ETH or a watched token at the pinned block is not fresh, and the reason names which", async () => {
  const funded = privateKeyToAccount(KEYS[5]).address.toLowerCase() as Address;
  expect(await chain.pub.getTransactionCount({ address: funded })).toBe(0);
  const rich = await run(plain(funded));
  expect(rich).toMatchObject({ attackerFresh: false, confirmed: false, reason: "attacker account is not fresh at the pinned block: it holds ETH" });

  const token = await deploy(chain, "Token.sol", "Token");
  const holder = fresh();
  const receipt = await send(chain, 0, token.address, token.abi, "mint", [holder, 1n]);
  const b = { ...plain(holder), forkBlock: Number(receipt.blockNumber) };
  expect(await run(b, [], [token.address])).toMatchObject({ attackerFresh: false, reason: `attacker account is not fresh at the pinned block: it holds ${token.address}` });
  expect((await run(b)).attackerFresh).toBe(true);

  const owner = privateKeyToAccount(KEYS[0]).address.toLowerCase() as Address;
  const nonce = await chain.pub.getTransactionCount({ address: owner, blockNumber: BigInt(block) });
  expect((await run(plain(owner))).reason).toBe(`attacker account is not fresh at the pinned block: its nonce is ${nonce}; it holds ETH`);
  expect((await run(plain(target))).reason).toBe("attacker account is not fresh at the pinned block: its nonce is 1; it has code; it holds ETH");
}, 60_000);

// A chain refuses transactions from an account with code, so a contract at the attacker's address when its calls
// start, or one created there and destroyed again, makes the finding impossible on the live chain.
describe("an attacker that has had code since the pinned block", () => {
  const HAD_CODE = { confirmed: false, attackerFresh: false, reason: "attacker account has had code since the pinned block" };
  const json = (name: string) => Bun.file(new URL(`./bundles/${name}`, import.meta.url)).json();
  let local: Chain;

  // The chain the drone bundles in bundles/ pin: five transactions, then a Hive holding 20 ETH, a timelock anyone can
  // execute and, at block 8, its proposer queueing Hive.spawn(), which creates a drone the Hive trusts.
  beforeAll(async () => {
    local = await startChain(undefined, 31337);
    const owner = privateKeyToAccount(KEYS[0]).address;
    for (let i = 0; i < 5; i++) await local.pub.waitForTransactionReceipt({ hash: await local.wallet(0).sendTransaction({ to: owner, value: 0n }) });
    const hive = (await json("v2-drone.json")).deploy[0];
    await local.pub.waitForTransactionReceipt({ hash: await local.wallet(0).sendTransaction({ data: hive.create, value: BigInt(hive.value) }) });
    const timelock = await deploy(local, "TimelockController.sol", "TimelockController", [60n, [owner], [zeroAddress], zeroAddress]);
    const setup = (await json("setup-drone.json")).setup;
    await send(local, 0, timelock.address, timelock.abi, "schedule", [setup.targets[0], 0n, setup.payloads[0], setup.predecessor, setup.salt, 60n]);
  }, 30_000);
  afterAll(() => local?.stop());

  test("a drone the deploy calls or the queued operation spawn at the attacker's address", async () => {
    for (const [file, rules] of [["v2-drone.json", "v2-drone-rules.json"], ["setup-drone.json", "hive-rules.json"]] as const) {
      const m = await run(await json(file), await json(rules), [], local);
      expect({ file, drained: !m.rules[0]!.after.holds, confirmed: m.confirmed, attackerFresh: m.attackerFresh, reason: m.reason }).toEqual({ file, drained: true, ...HAD_CODE });
    }
  }, 60_000);

  test("a contract created at the attacker's address that destroyed itself", async () => {
    const hive = await artifact("Cheats.sol", "Hive");
    const deployer = fresh();
    const target = getContractAddress({ from: deployer, nonce: 0n }).toLowerCase() as Address;
    const attacker = getContractAddress({ from: target, nonce: 1n }).toLowerCase() as Address;
    const calls: Bundle["calls"] = [{ create: encodeDeployData({ abi: hive.abi, bytecode: hive.bytecode.object }), data: "0x", value: parseEther("20").toString() }, { to: target, data: fn(hive.abi, "spawn", [true]), value: "0" }];
    const f = await fork({ upstream: chain.url, block, chainId: CHAIN_ID });
    try {
      await deployCalls(f, { deployer, calls });
      expect(await f.pub.getCode({ address: attacker })).toBeUndefined();
    } finally {
      await f.stop();
    }
    const m = await run({ version: 2, chainId: CHAIN_ID, target, forkBlock: block, deployer, attacker, deploy: calls, calls: [{ to: target, data: fn(hive.abi, "drain"), value: "0" }], claim: { kind: "balance", token: "eth" } });
    expect(m.target[0]).toMatchObject({ before: parseEther("20").toString(), after: "0" });
    expect(m).toMatchObject(HAD_CODE);
  }, 30_000);
});
