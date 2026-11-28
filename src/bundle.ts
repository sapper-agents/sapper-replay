import { maxUint256 } from "viem";
import { z } from "zod";
import { hashJson } from "./rules";

const addr = z.string().regex(/^0x[0-9a-fA-F]{40}$/, "is not an address").transform((a) => a.toLowerCase() as `0x${string}`);
const hex = z.string().regex(/^0x([0-9a-fA-F]{2})*$/, "is not 0x-prefixed hex bytes") as z.ZodType<`0x${string}`>;
const word = z.string().regex(/^0x[0-9a-fA-F]{64}$/, "is not 32 bytes of hex").transform((w) => w.toLowerCase() as `0x${string}`);
const uint = z.string().regex(/^\d+$/, "is not a decimal integer").refine((v) => BigInt(v) <= maxUint256, "does not fit in a uint256");

// Version 1 drops keys it does not define, as it always has, so its bundle hashes never move. Version 2 refuses them,
// so a key one engine reads and another drops can never make the same bundle hash replay two ways.
type Strictness = typeof z.object | typeof z.strictObject;

const callOf = (object: Strictness) =>
  object({
    to: addr.optional(),
    create: hex.optional(),
    data: hex.default("0x"),
    value: uint.default("0"),
  }).superRefine((c, ctx) => {
    if (Boolean(c.to) === Boolean(c.create)) ctx.addIssue({ code: "custom", message: `has ${c.to ? "both `to` and `create`" : "neither `to` nor `create`"}; a call has exactly one of them` });
  });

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
  }).superRefine((s, ctx) => {
    const [t, v, p] = [s.targets.length, s.values.length, s.payloads.length];
    if (t !== v || t !== p) ctx.addIssue({ code: "custom", message: `has targets, values and payloads of different lengths (${t}, ${v} and ${p}); each queued call needs one of each` });
  });

export const setup = setupOf(z.object);

// Version 2 accepts one spelling of each replay, so a bundle cannot be resubmitted under a new hash: lowercase hex,
// values without leading zeros, and no data beside creation code, which a create call sends on its own. Version 1
// keeps the looser forms its hashes were computed from.
const DECIMAL = /^(0|[1-9]\d*)$/;
function canonicalV2(b: { version: number; calls: BundleCall[]; deploy?: BundleCall[]; setup?: Setup }, ctx: z.RefinementCtx) {
  if (b.version !== 2) return;
  const lower = (value: string, path: (string | number)[]) => {
    if (value !== value.toLowerCase()) ctx.addIssue({ code: "custom", path, message: "has uppercase hex; version 2 needs lowercase" });
  };
  const decimal = (value: string, path: (string | number)[]) => {
    if (!DECIMAL.test(value)) ctx.addIssue({ code: "custom", path, message: "has leading zeros; version 2 needs none" });
  };
  for (const key of ["deploy", "calls"] as const) {
    (b[key] ?? []).forEach((c, i) => {
      if (c.create && c.data !== "0x") ctx.addIssue({ code: "custom", path: [key, i, "data"], message: "is not empty on a create call; version 2 needs constructor arguments appended to `create`" });
      if (c.create) lower(c.create, [key, i, "create"]);
      lower(c.data, [key, i, "data"]);
      decimal(c.value, [key, i, "value"]);
    });
  }
  b.setup?.payloads.forEach((p, i) => lower(p, ["setup", "payloads", i]));
  b.setup?.values.forEach((v, i) => decimal(v, ["setup", "values", i]));
}

const count = (input: unknown) => (input as unknown[]).length;
const versionOf = (version: 1 | 2, object: Strictness) =>
  object({
    version: z.literal(version),
    chainId: z.number().int().positive(),
    target: addr,
    forkBlock: z.number().int().nonnegative(),
    deployer: addr.optional(),
    deploy: z.array(callOf(object)).min(1, "is empty; leave it out, with the deployer, when nothing needs deploying").max(MAX_DEPLOY, { error: (iss) => `has ${count(iss.input)} calls; a bundle deploys with at most ${MAX_DEPLOY}` }).optional(),
    setup: setupOf(object).optional(),
    attacker: addr,
    calls: z.array(callOf(object)).min(1, "is empty; the attacker sends at least one call").max(MAX_CALLS, { error: (iss) => `has ${count(iss.input)} calls; an attacker sends at most ${MAX_CALLS}` }),
    claim: claimOf(object),
  });

// Version 2 runs one phase before the attacker's calls, always from an account that is not the attacker:
// `deploy`, the creations and setup calls of code that is not on chain yet, sent by a fresh `deployer`
// (deploying from the attacker would make it the owner of what it attacks); or `setup`, an operation queued in a
// timelock, executed as the timelock would. Roles, rules and balances are measured from the state the phase
// leaves. A bundle with neither stays version 1, byte for byte, and one with a phase must say version 2, which an
// engine that predates version 2 refuses outright instead of replaying the attack without the phase.
export const bundle = z
  .discriminatedUnion("version", [versionOf(1, z.object), versionOf(2, z.strictObject)])
  .superRefine((b, ctx) => {
    const refuse = (message: string) => ctx.addIssue({ code: "custom", message });
    if (b.deployer && !b.deploy) refuse("the bundle has a deployer but no deploy calls; they go together");
    if (b.deploy && !b.deployer) refuse("the bundle has deploy calls but no deployer; they go together");
    if (b.deploy && b.setup) refuse("the bundle has both deploy calls and a setup; it can have one or the other");
    if (b.version === 1 && (b.deploy || b.setup)) refuse("the bundle is version 1 but has deploy calls or a setup, which need version 2");
    if (b.version === 2 && !b.deploy && !b.setup) refuse("the bundle is version 2 but has neither deploy calls nor a setup; without them it is version 1");
    if (b.deployer && b.deployer === b.attacker) refuse("the deployer and the attacker are the same account; they must differ");
  })
  .superRefine(canonicalV2);

export type Bundle = z.infer<typeof bundle>;
export type BundleCall = z.infer<typeof call>;
export type Setup = z.infer<typeof setup>;

export const bundleHash = (b: Bundle) => hashJson(bundle.parse(b));
