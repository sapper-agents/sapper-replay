import { ContractFunctionRevertedError, decodeFunctionResult, encodeAbiParameters, encodeFunctionData, ExecutionRevertedError, keccak256, parseAbiItem, toBytes, type Abi, type AbiFunction, type AbiParameter, type Address, type BaseError, type CallParameters, type Hex, type PublicClient } from "viem";
import { z } from "zod";
import { normalizeProbe, probeCall, probeOperand, type Probe } from "./probe";

const addr = z.string().regex(/^0x[0-9a-fA-F]{40}$/, "is not an address");

// An operand is exactly one of a call, a constant or a probe, and carries nothing else. A key the schema dropped instead
// of refusing would let two spellings of one rule hash to different leaves.
const KINDS = ["const", "call", "probe"];
const operand = z.union(
  [
    z.strictObject({ call: z.strictObject({ target: addr, fn: z.string().min(10, "is too short to be a function signature"), args: z.array(z.string()).default([]) }) }),
    z.strictObject({ const: z.string().regex(/^(0|-?[1-9]\d*)$/, "is not a plain decimal integer (no leading zeros, no -0)") }),
    probeOperand,
  ],
  {
    error: (iss) => {
      const kinds = iss.input && typeof iss.input === "object" ? KINDS.filter((k) => k in (iss.input as object)) : [];
      if (kinds.length === 1) return undefined;
      const has = kinds.length ? `has ${kinds.map((k) => `\`${k}\``).join(" and ")}` : "has no `const`, `call` or `probe`";
      return `${has}; an operand has exactly one of them`;
    },
  },
);

// A call operand that would fail to encode is refused here rather than read as a revert, which would break the rule.
function checkCall(c: { fn: string; args: string[] }, path: (string | number)[], ctx: z.RefinementCtx) {
  let fn: AbiFunction;
  try {
    fn = parseFn(c.fn);
  } catch {
    ctx.addIssue({ code: "custom", path: [...path, "fn"], message: "is not a function signature that returns exactly one value" });
    return;
  }
  if (c.args.length !== fn.inputs.length) {
    ctx.addIssue({ code: "custom", path: [...path, "args"], message: `has ${c.args.length} values, the function takes ${fn.inputs.length}` });
    return;
  }
  fn.inputs.forEach((input, i) => {
    if (!coerces(input, c.args[i]!)) ctx.addIssue({ code: "custom", path: [...path, "args", i], message: `is not a valid ${input.type}` });
  });
}

function coerces(input: AbiParameter, raw: string) {
  if (input.type === "bool") return raw === "true" || raw === "false";
  try {
    encodeAbiParameters([input], [coerceArg(input.type, raw)]);
    return true;
  } catch {
    return false;
  }
}

export const rule = z
  .strictObject({
    id: z.string().regex(/^[a-z0-9][a-z0-9-]{1,63}$/, "is not 2 to 64 lowercase letters, digits and hyphens, starting with a letter or digit"),
    description: z.string().min(4).max(240),
    lhs: operand,
    op: z.enum(["==", "!=", ">=", "<=", ">", "<"]),
    rhs: operand,
    severity: z.enum(["Critical", "High", "Medium", "Low"]).optional(),
  })
  .superRefine((r, ctx) => {
    for (const side of ["lhs", "rhs"] as const) {
      const o = r[side];
      if ("call" in o) checkCall(o.call, [side, "call"], ctx);
    }
  });

// The rules registered for one contract. A claim names its rule by id, so ids are unique.
export const ruleSet = z.array(rule, { error: (iss) => (iss.code === "invalid_type" ? "the rules file is not a JSON array of rules" : undefined) }).superRefine((rules, ctx) => {
  const seen = new Set<string>();
  rules.forEach((r, i) => {
    if (seen.has(r.id)) ctx.addIssue({ code: "custom", path: [i, "id"], message: `${r.id} is used by an earlier rule` });
    seen.add(r.id);
  });
});

export type Rule = z.infer<typeof rule>;
export type Operand = z.infer<typeof operand>;
export type Evaluation = { id: string; holds: boolean; lhs: string; rhs: string };

function canonical(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  if (value && typeof value === "object") {
    const entries = Object.entries(value as Record<string, unknown>).filter(([, v]) => v !== undefined).sort(([a], [b]) => (a < b ? -1 : 1));
    return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonical(v)}`).join(",")}}`;
  }
  return JSON.stringify(value);
}

export const canonicalJson = canonical;
export const hashJson = (value: unknown) => keccak256(toBytes(canonical(value)));

export function normalize(r: Rule): Rule {
  const norm = (o: Operand): Operand =>
    "call" in o ? { call: { ...o.call, target: o.call.target.toLowerCase(), fn: o.call.fn.trim() } } : "probe" in o ? { probe: normalizeProbe(o.probe) } : o;
  return { ...r, lhs: norm(r.lhs), rhs: norm(r.rhs) };
}

export const leaf = (r: Rule) => hashJson(normalize(r));

// Sorted-pair keccak tree, the layout OpenZeppelin's MerkleProof verifies.
export function merkleRoot(leaves: Hex[]): Hex {
  if (leaves.length === 0) return `0x${"00".repeat(32)}`;
  let level = [...leaves].sort();
  while (level.length > 1) {
    const next: Hex[] = [];
    for (let i = 0; i < level.length; i += 2) {
      const a = level[i]!;
      const b = level[i + 1];
      if (!b) {
        next.push(a);
        continue;
      }
      const [x, y] = a < b ? [a, b] : [b, a];
      next.push(keccak256(`0x${x.slice(2)}${y.slice(2)}`));
    }
    level = next;
  }
  return level[0]!;
}

export const invariantsRoot = (rules: Rule[]) => merkleRoot(rules.map(leaf));

function parseFn(raw: string): AbiFunction {
  const fn = raw.trim();
  const item = parseAbiItem(fn.startsWith("function ") ? fn : `function ${fn}`) as AbiFunction;
  if (item.type !== "function" || item.outputs.length !== 1) throw new Error(`rule call must return one value: ${fn}`);
  return item;
}

function coerceArg(type: string, raw: string): unknown {
  if (type.startsWith("uint") || type.startsWith("int")) return BigInt(raw);
  if (type === "bool") return raw === "true";
  return raw;
}

function toBig(value: unknown): bigint {
  if (typeof value === "bigint") return value;
  if (typeof value === "boolean") return value ? 1n : 0n;
  if (typeof value === "string" && value.startsWith("0x")) return BigInt(value);
  if (typeof value === "number") return BigInt(value);
  throw new Error(`unsupported rule value ${String(value)}`);
}

export const probesIn = (rules: Rule[]): Probe[] => rules.flatMap((r) => [r.lhs, r.rhs]).flatMap((o) => ("probe" in o ? [o.probe] : []));

// anvil answers a revert with code 3, and a halt (out of gas, a bad jump) with -32003 and "EVM error <halt>".
const HALT = /^EVM error /;

// True when a call failed because the EVM reverted or halted it: that is what the contract did, so it is measured.
// Any other failure, such as an upstream that answered 503 or timed out, says nothing about the contract. Callers
// rethrow it, so the replay fails and runs again on a fresh fork instead of recording it as a revert.
export function isRevert(err: unknown): boolean {
  let reverted = false;
  for (let e: unknown = err; e instanceof Error; e = e.cause) {
    const code = (e as { code?: unknown }).code;
    if (typeof code === "number") return code === 3 || (code === -32003 && HALT.test((e as BaseError).details ?? ""));
    if (e instanceof ExecutionRevertedError || (e instanceof ContractFunctionRevertedError && e.raw !== undefined)) reverted = true;
  }
  return reverted;
}

// The return data of an eth_call, or null when the EVM reverted or halted it.
export async function tryCall(client: PublicClient, req: CallParameters): Promise<Hex | null> {
  try {
    return (await client.call(req)).data ?? "0x";
  } catch (err) {
    if (isRevert(err)) return null;
    throw err;
  }
}

// A view read that comes back undefined when the call reverts or its result does not decode.
export async function readView<T>(client: PublicClient, req: { address: Address; abi: Abi; functionName: string; args?: readonly unknown[]; blockNumber?: bigint }): Promise<T | undefined> {
  const { address, abi, functionName, args, blockNumber } = req;
  const data = await tryCall(client, { to: address, data: encodeFunctionData({ abi, functionName, args } as never), blockNumber });
  if (data === null) return undefined;
  try {
    return decodeFunctionResult({ abi, functionName, data } as never) as T;
  } catch {
    return undefined;
  }
}

async function readProbe(client: PublicClient, p: Probe, blockNumber?: bigint) {
  const { to, data } = probeCall(p);
  const res = await tryCall(client, { to, data, blockNumber });
  return res === null || res === "0x" ? "revert" : BigInt(res).toString();
}

// The eth_call a rule operand makes, or null for a constant or an operand that cannot be encoded.
export function operandCall(o: Operand): { to: Address; data: Hex } | null {
  if ("const" in o) return null;
  if ("probe" in o) {
    const { to, data } = probeCall(o.probe);
    return { to, data };
  }
  try {
    const fn = parseFn(o.call.fn);
    const args = fn.inputs.map((input, i) => coerceArg(input.type, o.call.args[i] ?? ""));
    return { to: o.call.target as Address, data: encodeFunctionData({ abi: [fn], args }) };
  } catch {
    return null;
  }
}

export async function readOperand(client: PublicClient, o: Operand, blockNumber?: bigint): Promise<string> {
  if ("const" in o) return o.const;
  if ("probe" in o) return readProbe(client, o.probe, blockNumber);
  const fn = parseFn(o.call.fn);
  const args = fn.inputs.map((input, i) => coerceArg(input.type, o.call.args[i] ?? ""));
  let data: Hex;
  try {
    data = encodeFunctionData({ abi: [fn], args });
  } catch {
    return "revert";
  }
  const res = await tryCall(client, { to: o.call.target as Address, data, blockNumber });
  if (res === null) return "revert";
  try {
    const out = decodeFunctionResult({ abi: [fn], data: res });
    return toBig(Array.isArray(out) ? out[0] : out).toString();
  } catch {
    return "revert";
  }
}

const compare = (a: bigint, op: Rule["op"], b: bigint) =>
  op === "==" ? a === b : op === "!=" ? a !== b : op === ">=" ? a >= b : op === "<=" ? a <= b : op === ">" ? a > b : a < b;

export async function evaluate(client: PublicClient, rules: Rule[], blockNumber?: bigint): Promise<Evaluation[]> {
  const out: Evaluation[] = [];
  for (const r of rules) {
    const [lhs, rhs] = await Promise.all([readOperand(client, r.lhs, blockNumber), readOperand(client, r.rhs, blockNumber)]);
    const holds = lhs !== "revert" && rhs !== "revert" && compare(BigInt(lhs), r.op, BigInt(rhs));
    out.push({ id: r.id, holds, lhs, rhs });
  }
  return out;
}
