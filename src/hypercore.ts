import type { Address, Hex } from "viem";
import type { Fork } from "./anvil";

// HyperEVM reaches HyperCore through read precompiles from 0x…0800, the CoreWriter system contract and the HYPE
// system address. Elysium plans the same precompile range. A fork has none of them: anvil runs those addresses as
// empty accounts, so anything that depends on HyperCore state behaves differently than on the live chain.
export const HYPERCORE_CHAINS = new Set([998, 999, 99901]);
const SYSTEM = new Set(["0x3333333333333333333333333333333333333333", "0x2222222222222222222222222222222222222222"]);

// The tag a disclosure carries when its replay touched HyperCore.
export const EVM_ONLY = "evm_only";

export function isHyperCore(address: string) {
  const n = BigInt(address);
  return (n >= 0x800n && n <= 0x8ffn) || SYSTEM.has(address.toLowerCase());
}

type Frame = { to?: string; calls?: Frame[] };

function walk(frame: Frame | undefined, out: Set<string>) {
  if (!frame) return;
  if (frame.to && isHyperCore(frame.to)) out.add(frame.to.toLowerCase());
  for (const c of frame.calls ?? []) walk(c, out);
}

const TRACER = { tracer: "callTracer" } as const;

// HyperCore addresses a transaction mined on the fork called into, at any depth.
export async function touchedByTx(fork: Fork, hash: Hex) {
  const out = new Set<string>();
  walk(await fork.test.request({ method: "debug_traceTransaction" as never, params: [hash, TRACER] as never }), out);
  return out;
}

export type Read = { to: Address; data: Hex; from?: Address; value?: bigint };

export async function touchedByCall(fork: Fork, read: Read, block: bigint | "latest" = "latest") {
  const call = { to: read.to, data: read.data, ...(read.from ? { from: read.from } : {}), ...(read.value ? { value: `0x${read.value.toString(16)}` } : {}) };
  const tag = block === "latest" ? block : `0x${block.toString(16)}`;
  const out = new Set<string>();
  walk(await fork.test.request({ method: "debug_traceCall" as never, params: [call, tag, TRACER] as never }), out);
  return out;
}
