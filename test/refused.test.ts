import { afterAll, beforeAll, expect, test } from "bun:test";
import { parseEther, type Address } from "viem";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import type { Bundle } from "../src/bundle";
import type { Rule } from "../src/rules";
import { fork } from "../src/anvil";
import { PROBE, PROBE_OPERATOR, TEST_TOKEN } from "../src/probe";
import { replay, type Measurement } from "../src/replay";
import { SETUP_ACCOUNT } from "../src/timelock";
import { CHAIN_ID, deploy, startChain, type Chain } from "./chain";

// Bundles that must never confirm, whatever their calls do.
let chain: Chain;
let target: Address;
let block: number;

beforeAll(async () => {
  chain = await startChain();
  target = (await deploy(chain, "Vulnerable.sol", "OpenSetter")).address;
  await chain.wallet(0).sendTransaction({ to: target, value: parseEther("3") });
  block = Number(await chain.pub.getBlockNumber());
}, 30_000);
afterAll(() => chain?.stop());

const fresh = () => privateKeyToAccount(generatePrivateKey()).address.toLowerCase() as Address;
const plain = (attacker: Address): Bundle => ({ version: 1, chainId: CHAIN_ID, target, forkBlock: block, attacker, calls: [{ to: target, data: "0x", value: "0" }], claim: { kind: "balance", token: "eth" } });

async function run(b: Bundle, rules: Rule[] = [], tokens: string[] = []): Promise<Measurement> {
  const f = await fork({ upstream: chain.url, block: b.forkBlock, chainId: CHAIN_ID });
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
