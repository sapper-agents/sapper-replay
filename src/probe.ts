import { encodeAbiParameters, encodeFunctionData, keccak256, parseAbi, zeroAddress, type Address, type Hex } from "viem";
import { z } from "zod";

// A probe operand is a number the replay engine measures by acting on a pool through a fixed helper contract,
// instead of reading a view function. The helper and its setup are part of the engine, so every replay of the same
// bundle measures the same thing.

export const PROBE = "0x5a99e70000000000000000000000000000000001" as Address;
// Sends the one setup transaction. Nobody holds its key; the engine impersonates it on the fork.
export const PROBE_OPERATOR = "0x5a99e70000000000000000000000000000000000" as Address;
// Second currency of a test pool, for a hook that has no pool yet. Installed only when a rule names it.
export const TEST_TOKEN = "0x5a99e70000000000000000000000000000000002" as Address;
export const PROBE_LIQUIDITY = "1000000000000000";

const addr = z.string().regex(/^0x[0-9a-fA-F]{40}$/, "is not an address");

export const poolKey = z.object({
  currency0: addr,
  currency1: addr,
  fee: z.number().int().min(0).max(0xffffff),
  tickSpacing: z.number().int().min(1).max(32767),
  hooks: addr,
});

export type PoolKey = z.infer<typeof poolKey>;

export const MEASURES = ["swap-shortfall", "withdrawable", "hook-excess", "swappable"] as const;

export const probeOperand = z.strictObject({
  probe: z.strictObject({
    kind: z.literal("uniswap-v4"),
    measure: z.enum(MEASURES),
    manager: addr,
    pool: z.strictObject(poolKey.shape),
    hookData: z.string().regex(/^0x([0-9a-fA-F]{2})*$/, "is not 0x-prefixed hex bytes").default("0x"),
    quoter: addr.optional(),
    feeBps: z.number().int().min(0).max(10_000).optional(),
    liquidity: z.string().regex(/^[1-9]\d{0,37}$/, "is not a positive integer of at most 38 digits").default(PROBE_LIQUIDITY),
  }),
});

export type Probe = z.infer<typeof probeOperand>["probe"];

export function normalizeProbe(p: Probe): Probe {
  const pool = { ...p.pool, currency0: p.pool.currency0.toLowerCase(), currency1: p.pool.currency1.toLowerCase(), hooks: p.pool.hooks.toLowerCase() };
  return { ...p, manager: p.manager.toLowerCase(), pool, hookData: p.hookData.toLowerCase(), ...(p.quoter ? { quoter: p.quoter.toLowerCase() } : {}) };
}

export const probeAbi = parseAbi([
  "struct PoolKey { address currency0; address currency1; uint24 fee; int24 tickSpacing; address hooks; }",
  "function seed(address manager, PoolKey key, bytes hookData, uint128 liquidity)",
  "function swapShortfall(address manager, PoolKey key, bytes hookData, address quoter) returns (uint256)",
  "function withdrawable(address manager, PoolKey key, bytes hookData) returns (uint256)",
  "function hookExcess(address manager, PoolKey key, bytes hookData, uint256 feeBps) returns (uint256)",
  "function swappable(address manager, PoolKey key, bytes hookData) returns (uint256)",
]);

const asKey = (k: PoolKey) => ({ ...k, currency0: k.currency0 as Address, currency1: k.currency1 as Address, hooks: k.hooks as Address });

export function probeCall(p: Probe): { to: Address; data: Hex; functionName: "swapShortfall" | "withdrawable" | "hookExcess" | "swappable" } {
  const base = [p.manager as Address, asKey(p.pool), p.hookData as Hex] as const;
  switch (p.measure) {
    case "swap-shortfall":
      return { to: PROBE, functionName: "swapShortfall", data: encodeFunctionData({ abi: probeAbi, functionName: "swapShortfall", args: [...base, (p.quoter ?? zeroAddress) as Address] }) };
    case "withdrawable":
      return { to: PROBE, functionName: "withdrawable", data: encodeFunctionData({ abi: probeAbi, functionName: "withdrawable", args: base }) };
    case "hook-excess":
      return { to: PROBE, functionName: "hookExcess", data: encodeFunctionData({ abi: probeAbi, functionName: "hookExcess", args: [...base, BigInt(p.feeBps ?? 0)] }) };
    case "swappable":
      return { to: PROBE, functionName: "swappable", data: encodeFunctionData({ abi: probeAbi, functionName: "swappable", args: base }) };
  }
}

export const poolId = (k: PoolKey): Hex =>
  keccak256(
    encodeAbiParameters(
      [{ type: "address" }, { type: "address" }, { type: "uint24" }, { type: "int24" }, { type: "address" }],
      [k.currency0 as Address, k.currency1 as Address, k.fee, k.tickSpacing, k.hooks as Address],
    ),
  );

export type Seed = { manager: Address; pool: PoolKey; hookData: Hex; liquidity: bigint };

// One seeded position per pool. When several operands name the same pool, the first one's settings seed it.
export function seedsFor(probes: Probe[]): Seed[] {
  const seen = new Map<string, Seed>();
  for (const p of probes) {
    const key = `${p.manager}:${poolId(p.pool)}`;
    if (!seen.has(key)) seen.set(key, { manager: p.manager as Address, pool: p.pool, hookData: p.hookData as Hex, liquidity: BigInt(p.liquidity) });
  }
  return [...seen.values()];
}

export const seedData = (s: Seed) => encodeFunctionData({ abi: probeAbi, functionName: "seed", args: [s.manager, asKey(s.pool), s.hookData, s.liquidity] });
