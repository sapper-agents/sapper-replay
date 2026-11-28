import { encodeFunctionData, erc20Abi, pad, toHex, zeroAddress, type Address, type Hex } from "viem";
import { poolId, PROBE, PROBE_OPERATOR, seedData, seedsFor, TEST_TOKEN } from "./probe";
import { isRevert, probesIn, tryCall, type Rule } from "./rules";
import { mined, type Fork } from "./anvil";
import artifacts from "./v4/artifacts.json";

export type Seeded = { pool: Hex; seeded: boolean };

// What the probe holds of each pool currency: far more than any seeded position needs.
const FUND = 2n ** 100n;

// Finds the storage word that holds `who`'s balance among the slots balanceOf reads, by overriding each one in a
// call and checking the answer, then writes it. Tokens whose balance shares a word with other data stay unfunded.
async function deal(fork: Fork, token: Address, who: Address, amount: bigint) {
  const data = encodeFunctionData({ abi: erc20Abi, functionName: "balanceOf", args: [who] });
  let list: { accessList: { address: string; storageKeys: Hex[] }[] };
  try {
    list = (await fork.test.request({ method: "eth_createAccessList" as never, params: [{ to: token, data }, "latest"] as never })) as typeof list;
  } catch (err) {
    if (!isRevert(err)) throw err;
    return false;
  }
  const value = pad(toHex(amount), { size: 32 });
  for (const slot of list.accessList.find((x) => x.address.toLowerCase() === token)?.storageKeys ?? []) {
    const res = await tryCall(fork.pub, { to: token, data, stateOverride: [{ address: token, stateDiff: [{ slot, value }] }] });
    if (res && res !== "0x" && BigInt(res) === amount) {
      await fork.test.setStorageAt({ address: token, index: slot, value });
      return true;
    }
  }
  return false;
}

export const hasProbes = (rules: Rule[]) => probesIn(rules).length > 0;

// Installs the probe, funds it and seeds one full-range position per pool, before the bundle runs. Runs only when
// a rule measures through the probe, so other replays are untouched. A seed that fails leaves its rules unmeasurable,
// which reads as broken before the bundle and can never confirm a finding.
export async function prepareProbes(fork: Fork, rules: Rule[], receiptMs?: number): Promise<Seeded[]> {
  const seeds = seedsFor(probesIn(rules));
  if (!seeds.length) return [];
  await fork.test.setCode({ address: PROBE, bytecode: artifacts.SapperV4Probe.runtime as Hex });
  await fork.test.setBalance({ address: PROBE, value: FUND });
  const tokens = new Set(seeds.flatMap((s) => [s.pool.currency0.toLowerCase(), s.pool.currency1.toLowerCase()]).filter((c) => c !== zeroAddress));
  for (const token of tokens) {
    if (token === TEST_TOKEN && !(await fork.pub.getCode({ address: TEST_TOKEN }))) {
      await fork.test.setCode({ address: TEST_TOKEN, bytecode: artifacts.SapperTestToken.runtime as Hex });
    }
    await deal(fork, token as Address, PROBE, FUND);
  }
  await fork.test.impersonateAccount({ address: PROBE_OPERATOR });
  const out: Seeded[] = [];
  try {
    for (const s of seeds) {
      const hash = (await fork.test.request({
        method: "eth_sendTransaction" as never,
        params: [{ from: PROBE_OPERATOR, to: PROBE, data: seedData(s), gas: "0x1c9c380", gasPrice: "0x0" }] as never,
      })) as Hex;
      const receipt = await mined(fork, hash, receiptMs);
      out.push({ pool: poolId(s.pool), seeded: receipt.status === "success" });
    }
  } finally {
    await fork.test.stopImpersonatingAccount({ address: PROBE_OPERATOR });
  }
  return out;
}
