import type { Hex } from "viem";
import { z } from "zod";
import type { Bundle } from "./bundle";
import { hashJson, type Rule } from "./rules";
import type { Measurement } from "./replay";

export const SEVERITIES = ["Critical", "High", "Medium", "Low"] as const;
export type Severity = (typeof SEVERITIES)[number];
export const severityIndex = (s: Severity) => SEVERITIES.indexOf(s);

// Dollar price and decimals per asset: "eth" or a lowercase token address. The Breaker's bond, the
// rating and every dispute ballot price a gain from the same table.
export type Prices = Record<string, { usd: number; decimals: number }>;

const price = z.object({ usd: z.number().nonnegative(), decimals: z.number().int().min(0).max(36) });

// A prices file as written: keyed by `eth` or a token address in any case, lowercased to match the measurement.
export const priceTable = z
  .record(z.string(), price)
  .superRefine((table, ctx) => {
    const seen = new Set<string>();
    for (const key of Object.keys(table)) {
      const k = key.toLowerCase();
      if (k !== "eth" && !/^0x[0-9a-f]{40}$/.test(k)) ctx.addIssue({ code: "custom", path: [key], message: "is not eth or a token address" });
      else if (seen.has(k)) ctx.addIssue({ code: "custom", path: [key], message: `prices ${k} a second time` });
      seen.add(k);
    }
  })
  .transform((table): Prices => Object.fromEntries(Object.entries(table).map(([k, p]) => [k.toLowerCase(), p])));

// Same target and same entry points: the same bug, however the calls are ordered or parameterised and
// whatever it is claimed as. A bundle that names no entry point is told apart by its claim instead.
export function rootCause(b: Bundle): Hex {
  const selectors = [...new Set(b.calls.filter((c) => c.to && c.data.length >= 10).map((c) => `${c.to}:${c.data.slice(0, 10).toLowerCase()}`))].sort();
  const created = b.calls.some((c) => c.create);
  const claim = selectors.length ? undefined : b.claim.kind === "invariant" ? `rule:${b.claim.invariantId}` : `gain:${b.claim.token}`;
  return hashJson({ target: b.target, claim, selectors, created });
}

// What the attacker came out ahead by, in dollars, over the priced assets. A gain counts as far as the
// watched contract lost the same asset (its own token counts in full), and what the attacker paid in
// comes off. Negative when it paid more than it took.
export function gainUsd(b: Bundle, m: Measurement, prices: Prices) {
  let usd = 0;
  for (const bal of m.balances) {
    const p = prices[bal.token];
    if (!p) continue;
    let delta = BigInt(bal.after) - BigInt(bal.before);
    if (delta > 0n && bal.token !== b.target) {
      const held = m.target.find((t) => t.token === bal.token);
      const lost = held ? BigInt(held.before) - BigInt(held.after) : 0n;
      if (lost < delta) delta = lost > 0n ? lost : 0n;
    }
    usd += (Number(delta) / 10 ** p.decimals) * p.usd;
  }
  return usd;
}

const bySize = (usd: number): Severity => (usd >= 10_000 ? "Critical" : usd >= 1_000 ? "High" : usd >= 100 ? "Medium" : "Low");

// The most severe of: the size of the gain, each broken rule's severity (High unless its owner set
// one), and Medium for a confirmed gain that cannot be priced.
export function rate(b: Bundle, m: Measurement, rules: Rule[], prices: Prices): { severity: Severity; gainUsd: number; broken: string[] } {
  const broken = m.rules.filter((r) => r.before.holds && !r.after.holds).map((r) => r.id);
  const ruleSeverities = broken.map((id) => rules.find((r) => r.id === id)?.severity ?? "High");
  const usd = gainUsd(b, m, prices);
  const candidates: Severity[] = [bySize(usd), ...ruleSeverities];
  if (b.claim.kind === "balance" && usd === 0) candidates.push("Medium");
  const severity = candidates.reduce((a, c) => (severityIndex(c) < severityIndex(a) ? c : a), "Low" as Severity);
  return { severity, gainUsd: Math.max(0, Math.round(usd * 100) / 100), broken };
}

export type Ballot = { ruling: "Keep" | "Lower" | "Duplicate"; severity: Severity };

// A Checker's dispute ballot from its own replay: a matching root cause is a duplicate, a rubric
// result below the rating lowers it, anything else keeps it. The contract bounds it by the claim.
export function ballot(rated: Severity, rubric: Severity, duplicate: boolean): Ballot {
  if (duplicate) return { ruling: "Duplicate", severity: rated };
  if (severityIndex(rubric) > severityIndex(rated)) return { ruling: "Lower", severity: rubric };
  return { ruling: "Keep", severity: rated };
}
