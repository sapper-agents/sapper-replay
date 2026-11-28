import { expect, test } from "bun:test";
import type { Bundle } from "../src/bundle";
import { voteCommitmentOf } from "../src/commitment";
import type { Measurement } from "../src/replay";
import { ballot, priceTable, rate, rootCause } from "../src/rubric";

const target = "0x00000000000000000000000000000000000000aa" as const;
const usdc = "0x00000000000000000000000000000000000000cc";
const prices = { eth: { usd: 3000, decimals: 18 }, [usdc]: { usd: 1, decimals: 6 } };
const bundle = (calls: Bundle["calls"], claim: Bundle["claim"] = { kind: "balance", token: usdc }): Bundle => ({ version: 1, chainId: 4663, target, forkBlock: 10, attacker: "0x00000000000000000000000000000000000000bb", calls, claim });
const m = (attacker: [string, bigint][], held: [string, bigint][], broken: string[] = []): Measurement => ({
  bundleHash: `0x${"00".repeat(32)}`, attackerFresh: true, privileged: false, txs: [], confirmed: true, reason: "",
  rules: broken.map((id) => ({ id, before: { id, holds: true, lhs: "1", rhs: "1" }, after: { id, holds: false, lhs: "0", rhs: "1" } })),
  balances: attacker.map(([token, d]) => ({ token, before: (10n ** 21n).toString(), after: (10n ** 21n + d).toString() })),
  target: held.map(([token, d]) => ({ token, before: (10n ** 21n).toString(), after: (10n ** 21n + d).toString() })),
});
const k = 10n ** 6n;

test("one bug is one root cause however it is called or claimed", () => {
  const x = bundle([{ to: target, data: "0x11111111aaaa", value: "0" }, { to: target, data: "0x22222222", value: "0" }]);
  const y = bundle([{ to: target, data: "0x22222222", value: "0" }, { to: target, data: "0x11111111bbbb", value: "5" }], { kind: "invariant", invariantId: "a" });
  expect(rootCause(x)).toBe(rootCause(y));
  expect(rootCause(bundle([{ to: target, data: "0xABCDEF12", value: "0" }]))).toBe(rootCause(bundle([{ to: target, data: "0xabcdef12", value: "0" }])));
  expect(rootCause(x)).not.toBe(rootCause(bundle([{ to: target, data: "0x33333333", value: "0" }])));
  const helper = [{ create: "0x6000", data: "0x", value: "0" }] as Bundle["calls"];
  expect(rootCause(bundle(helper))).not.toBe(rootCause(bundle(helper, { kind: "invariant", invariantId: "a" })));
});

test("a gain counts as far as the watched contract lost it, net of what the attacker paid", () => {
  const b = bundle([{ to: target, data: "0x11111111", value: "0" }]);
  expect(rate(b, m([["eth", 0n], [usdc, 20_000n * k]], [["eth", 0n], [usdc, -20_000n * k]]), [], prices)).toMatchObject({ severity: "Critical", gainUsd: 20_000 });
  expect(rate(b, m([["eth", 0n], [usdc, 20_000n * k]], [["eth", 0n], [usdc, -150n * k]]), [], prices)).toMatchObject({ severity: "Medium", gainUsd: 150 });
  expect(rate(b, m([["eth", -7n * 10n ** 18n], [usdc, 20_000n * k]], [["eth", 7n * 10n ** 18n], [usdc, -20_000n * k]]), [], prices)).toMatchObject({ severity: "Low", gainUsd: 0 });
  const own = bundle([{ to: target, data: "0x11111111", value: "0" }], { kind: "balance", token: target });
  expect(rate(own, m([["eth", 0n], [target, 10n ** 24n]], [["eth", 0n], [target, 0n]]), [], prices).severity).toBe("Medium");
});

test("a broken rule rates at its owner's severity, High unless set", () => {
  const b = bundle([{ to: target, data: "0x11111111", value: "0" }], { kind: "invariant", invariantId: "a" });
  const rule = (severity?: "Medium") => [{ id: "a", description: "rule a", lhs: { const: "1" }, op: "==" as const, rhs: { const: "1" }, severity }];
  expect(rate(b, m([["eth", 0n]], [["eth", 0n]], ["a"]), rule(), prices)).toMatchObject({ severity: "High", broken: ["a"] });
  expect(rate(b, m([["eth", 0n]], [["eth", 0n]], ["a"]), rule("Medium"), prices).severity).toBe("Medium");
});

test("a dispute ballot keeps the rating, lowers it to the rubric's or rules a duplicate", () => {
  expect(ballot("Critical", "High", false)).toEqual({ ruling: "Lower", severity: "High" });
  expect(ballot("High", "Critical", false)).toEqual({ ruling: "Keep", severity: "High" });
  expect(ballot("Medium", "Low", true)).toEqual({ ruling: "Duplicate", severity: "Medium" });
  expect(voteCommitmentOf(`0x${"11".repeat(32)}`, target, "Lower", "High", `0x${"22".repeat(32)}`)).toMatch(/^0x[0-9a-f]{64}$/);
});

test("a prices file is keyed by eth or a token address, in any case", () => {
  const checksummed = "0x00000000000000000000000000000000000000Cc";
  const table = priceTable.parse({ ETH: { usd: 3000, decimals: 18 }, [checksummed]: { usd: 1, decimals: 6 } });
  expect(table).toEqual(prices);
  const b = bundle([{ to: target, data: "0x11111111", value: "0" }]);
  expect(rate(b, m([["eth", 0n], [usdc, 20_000n * k]], [["eth", 0n], [usdc, -20_000n * k]]), [], table).gainUsd).toBe(20_000);
  const issues = (raw: unknown) => priceTable.safeParse(raw).error?.issues.map((i) => `${i.path.join(".")} ${i.message}`);
  expect(issues({ usdc: { usd: 1, decimals: 6 } })).toEqual(["usdc is not eth or a token address"]);
  expect(issues({ [usdc]: { usd: 1, decimals: 6 }, [checksummed]: { usd: 2, decimals: 6 } })).toEqual([`${checksummed} prices ${usdc} a second time`]);
});
