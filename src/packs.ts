import { zeroAddress, type Address } from "viem";
import { z } from "zod";
import type { Rule } from "./rules";
import { poolKey, TEST_TOKEN, type PoolKey, type Probe } from "./probe";

// Ready-made rules an owner can pick instead of writing their own. A pack expands into ordinary rules, so its rules
// hash into the registered root and replay like any other.

// Uniswap v4 on each chain the pack runs on, the one table the pack, the console and check-hook.ts read. Robinhood
// Chain's are from docs.uniswap.org/contracts/v4/deployments, Elysium's from github.com/Uniswap/contracts
// (deployments/99901.md); an Elysium pool's native currency is HYPE.
export const V4_DEPLOYMENTS: Record<number, { manager: Address; quoter: Address }> = {
  4663: { manager: "0x8366a39cc670b4001a1121b8f6a443a643e40951", quoter: "0x8dc178efb8111bb0973dd9d722ebeff267c98f94" },
  99901: { manager: "0xe2e105d3f7209a9da11f83ccf3e7398a753823f1", quoter: "0x379f556c5a748bd7cc9baf0f7a344094ac1814f5" },
};
export const V4_CHAINS = Object.keys(V4_DEPLOYMENTS).map(Number);
const CHAIN_NAMES: Record<number, string> = { 4663: "Robinhood Chain", 99901: "Elysium" };

const hex = z.string().regex(/^0x([0-9a-fA-F]{2})*$/, "must be hex bytes");

export const packInput = z.object({
  id: z.literal("uniswap-v4-hooks"),
  pool: poolKey.optional(),
  hookData: hex.max(4098).default("0x"),
  hookFeeBps: z.number().int().min(0).max(10_000).default(0),
});

export type PackInput = z.input<typeof packInput>;

export const PACKS = [
  {
    id: "uniswap-v4-hooks",
    name: "Uniswap v4 hook",
    summary: "Four properties every pool using the hook should keep, measured on a fork after each attempt.",
    rules: [
      { id: "v4-swap-terms", text: "Swaps pay no more than their exact input and receive at least Uniswap's quote" },
      { id: "v4-lp-withdraw", text: "Liquidity providers can remove their whole position" },
      { id: "v4-hook-fee", text: "The hook keeps no pool currency beyond the fee it declares" },
      { id: "v4-pool-usable", text: "Swaps in both directions still go through" },
    ],
    params: {
      pool: "Pool key (currency0, currency1, fee, tickSpacing, hooks). Leave it out to test the hook on a fresh pool of the chain's native currency.",
      hookData: "Bytes your router passes to the hook on every call, if any.",
      hookFeeBps: "The most the hook may keep of a swap or withdrawal, in basis points.",
    },
  },
] as const;

export type PackError = { error: string };

// The pool a hook is tested on when the owner names no pool: the native currency against the engine's test token.
export const testPool = (hook: Address): PoolKey => ({ currency0: zeroAddress, currency1: TEST_TOKEN, fee: 3000, tickSpacing: 60, hooks: hook.toLowerCase() });

export function expandPack(raw: PackInput, target: Address, chainId: number): { rules: Rule[]; watchTokens: Address[] } | PackError {
  const parsed = packInput.safeParse(raw);
  if (!parsed.success) return { error: parsed.error.issues.map((i) => (i.path.length ? `${i.path.join(".")}: ${i.message}` : i.message)).join("; ") };
  const input = parsed.data;
  const v4 = V4_DEPLOYMENTS[chainId];
  if (!v4) return { error: `Uniswap v4 hook checks are available on ${V4_CHAINS.map((id) => CHAIN_NAMES[id]).join(" and ")}.` };
  const pool = input.pool ? { ...input.pool, currency0: input.pool.currency0.toLowerCase(), currency1: input.pool.currency1.toLowerCase(), hooks: input.pool.hooks.toLowerCase() } : testPool(target);
  if (pool.hooks !== target.toLowerCase()) return { error: "The pool key names a different hook. Register the hook contract the pool uses." };
  if (BigInt(pool.currency0) >= BigInt(pool.currency1)) return { error: "In this pool key currency0 is not the lower address. Uniswap v4 sorts the two currencies." };

  const probe = (measure: Probe["measure"], extra: Partial<Probe> = {}) => ({
    probe: { kind: "uniswap-v4" as const, measure, manager: v4.manager, pool, hookData: input.hookData.toLowerCase(), liquidity: "1000000000000000", ...extra },
  });
  const bps = input.hookFeeBps;
  const rules: Rule[] = [
    { id: "v4-swap-terms", description: "Swaps pay no more than their exact input and receive at least Uniswap's quote", lhs: probe("swap-shortfall", { quoter: v4.quoter }), op: "==", rhs: { const: "0" }, severity: "High" },
    { id: "v4-lp-withdraw", description: "Liquidity providers can remove their whole position", lhs: probe("withdrawable"), op: "==", rhs: { const: "1" }, severity: "Critical" },
    { id: "v4-hook-fee", description: bps ? `The hook keeps no pool currency beyond its declared ${bps} bps fee` : "The hook keeps no pool currency from swaps or withdrawals", lhs: probe("hook-excess", { feeBps: bps }), op: "==", rhs: { const: "0" }, severity: "High" },
    { id: "v4-pool-usable", description: "Swaps in both directions still go through", lhs: probe("swappable"), op: "==", rhs: { const: "1" }, severity: "High" },
  ];
  const watchTokens = [pool.currency0, pool.currency1].filter((c) => c !== zeroAddress && c !== TEST_TOKEN) as Address[];
  return { rules, watchTokens };
}
