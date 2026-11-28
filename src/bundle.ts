import { maxUint256 } from "viem";
import { z } from "zod";
import { hashJson } from "./rules";

const addr = z.string().regex(/^0x[0-9a-fA-F]{40}$/).transform((a) => a.toLowerCase() as `0x${string}`);
const hex = z.string().regex(/^0x([0-9a-fA-F]{2})*$/) as z.ZodType<`0x${string}`>;
const word = z.string().regex(/^0x[0-9a-fA-F]{64}$/).transform((w) => w.toLowerCase() as `0x${string}`);
const uint = z.string().regex(/^\d+$/).refine((v) => BigInt(v) <= maxUint256, "must fit in a uint256");

// Version 1 drops keys it does not define, as it always has, so its bundle hashes never move. Version 2 refuses them,
// so a key one engine reads and another drops can never make the same bundle hash replay two ways.
type Strictness = typeof z.object | typeof z.strictObject;

const callOf = (object: Strictness) =>
  object({
    to: addr.optional(),
    create: hex.optional(),
    data: hex.default("0x"),
    value: uint.default("0"),
  }).refine((c) => Boolean(c.to) !== Boolean(c.create), "a call has exactly one of `to` or `create`");

const claimOf = (object: Strictness) =>
  z.discriminatedUnion("kind", [
    object({ kind: z.literal("invariant"), invariantId: z.string() }),
    object({ kind: z.literal("balance"), token: z.union([z.literal("eth"), addr]) }),
  ]);

export const call = callOf(z.object);
export const claim = claimOf(z.object);

// The attacker starts with this much ETH and nothing else: enough for gas and msg.value,
// nothing a real unprivileged account could not also hold.
export const ATTACKER_ETH = 1000n * 10n ** 18n;
export const MAX_CALLS = 24;
export const MAX_DEPLOY = 32;
export const MAX_SETUP_CALLS = 32;

// An operation queued in an OpenZeppelin TimelockController and not yet executed. The replay
// executes it as the timelock would, from an account holding EXECUTOR_ROLE (`executor`, or a fixed
// setup account when the role is open), before the attacker's calls run. It must match an operation
// that is pending at `forkBlock`, so a bundle can only test what the timelock's proposers queued.
const setupOf = (object: Strictness) =>
  object({
    timelock: addr,
    targets: z.array(addr).min(1).max(MAX_SETUP_CALLS),
    values: z.array(uint).min(1).max(MAX_SETUP_CALLS),
    payloads: z.array(hex).min(1).max(MAX_SETUP_CALLS),
    predecessor: word,
    salt: word,
    executor: addr.optional(),
  }).refine((s) => s.targets.length === s.values.length && s.targets.length === s.payloads.length, "setup targets, values and payloads have the same length");

export const setup = setupOf(z.object);

// Version 2 runs one phase before the attacker's calls, always from an account that is not the attacker:
// `deploy`, the creations and setup calls of code that is not on chain yet, sent by a fresh `deployer`
// (deploying from the attacker would make it the owner of what it attacks); or `setup`, an operation queued in a
// timelock, executed as the timelock would. Roles, rules and balances are measured from the state the phase
// leaves. A bundle with neither stays version 1, byte for byte, so an engine that predates version 2 refuses what
// it cannot replay rather than dropping a field it does not know.
// Version 2 accepts one spelling of each replay, so a bundle cannot be resubmitted under a new hash: lowercase hex,
// values without leading zeros, and no data beside creation code, which a create call sends on its own. Version 1
// keeps the looser forms its hashes were computed from.
const DECIMAL = /^(0|[1-9]\d*)$/;
function canonicalV2(b: { version: number; calls: BundleCall[]; deploy?: BundleCall[]; setup?: Setup }, ctx: z.RefinementCtx) {
  if (b.version !== 2) return;
  const lower = (value: string, path: (string | number)[]) => {
    if (value !== value.toLowerCase()) ctx.addIssue({ code: "custom", path, message: "is lowercase hex in version 2" });
  };
  const decimal = (value: string, path: (string | number)[]) => {
    if (!DECIMAL.test(value)) ctx.addIssue({ code: "custom", path, message: "has no leading zeros in version 2" });
  };
  for (const key of ["deploy", "calls"] as const) {
    (b[key] ?? []).forEach((c, i) => {
      if (c.create && c.data !== "0x") ctx.addIssue({ code: "custom", path: [key, i, "data"], message: "is empty on a create call in version 2" });
      if (c.create) lower(c.create, [key, i, "create"]);
      lower(c.data, [key, i, "data"]);
      decimal(c.value, [key, i, "value"]);
    });
  }
  b.setup?.payloads.forEach((p, i) => lower(p, ["setup", "payloads", i]));
  b.setup?.values.forEach((v, i) => decimal(v, ["setup", "values", i]));
}

const versionOf = (version: 1 | 2, object: Strictness) =>
  object({
    version: z.literal(version),
    chainId: z.number().int().positive(),
    target: addr,
    forkBlock: z.number().int().nonnegative(),
    deployer: addr.optional(),
    deploy: z.array(callOf(object)).min(1).max(MAX_DEPLOY).optional(),
    setup: setupOf(object).optional(),
    attacker: addr,
    calls: z.array(callOf(object)).min(1).max(MAX_CALLS),
    claim: claimOf(object),
  });

export const bundle = z
  .discriminatedUnion("version", [versionOf(1, z.object), versionOf(2, z.strictObject)])
  .refine((b) => Boolean(b.deployer) === Boolean(b.deploy), "deploy calls come with their deployer, and a deployer with deploy calls")
  .refine((b) => !(b.deploy && b.setup), "a bundle deploys new code or applies a queued operation, not both")
  .refine((b) => (b.version === 2) === Boolean(b.deploy || b.setup), "version 2 has deploy calls or a setup; version 1 has neither")
  .refine((b) => b.deployer !== b.attacker, "the deployer and the attacker are different accounts")
  .superRefine(canonicalV2);

export type Bundle = z.infer<typeof bundle>;
export type BundleCall = z.infer<typeof call>;
export type Setup = z.infer<typeof setup>;

export const bundleHash = (b: Bundle) => hashJson(bundle.parse(b));
