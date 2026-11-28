import { expect, test } from "bun:test";
import { invariantsRoot, leaf, merkleRoot, rule as ruleSchema, ruleSet, type Rule } from "../src/rules";
import { receiptHash, verifyChain, ZERO, type ReceiptBody } from "../src/receipts";
import { commitmentOf } from "../src/commitment";

const rule = (id: string, extra: Partial<Rule> = {}): Rule => ({ id, description: `rule ${id}`, lhs: { const: "1" }, op: "==", rhs: { const: "1" }, ...extra });

test("the rules root ignores order and address case", () => {
  const a = rule("a", { lhs: { call: { target: "0xAbCdEf0000000000000000000000000000000001", fn: "x() view returns (uint256)", args: [] } } });
  const lower = rule("a", { lhs: { call: { target: "0xabcdef0000000000000000000000000000000001", fn: "x() view returns (uint256)", args: [] } } });
  expect(invariantsRoot([a, rule("b")])).toBe(invariantsRoot([rule("b"), lower]));
  expect(invariantsRoot([a])).toBe(leaf(a));
  expect(merkleRoot([])).toBe(ZERO);
});

test("a receipt chain detects any edited step", () => {
  const steps: (ReceiptBody & { hash: `0x${string}` })[] = [];
  let prev = ZERO;
  for (let i = 0; i < 3; i++) {
    const body: ReceiptBody = { jobId: "j", findingId: null, step: i, role: "breaker", agent: "0x1", action: "step", prevHash: prev, inputHash: ZERO, modelId: "", toolCallsHash: ZERO, costMicros: i, outputHash: ZERO };
    const hash = receiptHash(body);
    steps.push({ ...body, hash });
    prev = hash;
  }
  expect(verifyChain(steps)).toBe(true);
  steps[1]!.costMicros = 99;
  expect(verifyChain(steps)).toBe(false);
});

test("commitments bind the checker, the vote and the salt", () => {
  const f = `0x${"ab".repeat(32)}` as const, r = `0x${"cd".repeat(32)}` as const, s = `0x${"ef".repeat(32)}` as const;
  const c = "0x00000000000000000000000000000000000000c1" as const;
  expect(commitmentOf(f, c, true, r, s)).not.toBe(commitmentOf(f, c, false, r, s));
  expect(commitmentOf(f, c, true, r, s)).not.toBe(commitmentOf(f, "0x00000000000000000000000000000000000000c2", true, r, s));
});

// The hash pinned here was computed with v0.1.0, before receipts carried tags or a payload.
test("receipts without tags or payload keep their hashes", () => {
  const body: ReceiptBody = { jobId: "j", findingId: null, step: 0, role: "breaker", agent: "0x1", action: "a", prevHash: ZERO, inputHash: ZERO, modelId: "", toolCallsHash: ZERO, costMicros: 0, outputHash: ZERO };
  expect(receiptHash(body)).toBe("0xdea30bbf592c26f11dcd0a305ccf923df41fc0813c57af6ab903ea4598ccf36c");
  expect(receiptHash({ ...body, tags: null, payload: null })).toBe(receiptHash(body));
  expect(receiptHash({ ...body, tags: [] })).toBe(receiptHash(body));
  expect(receiptHash({ ...body, tags: ["evm_only"] })).not.toBe(receiptHash(body));
  expect(receiptHash({ ...body, payload: { rounds: [1] } })).not.toBe(receiptHash(body));
});

test("a rule's call must encode: one return value, one value per input, each of its type", () => {
  const T = "0x00000000000000000000000000000000000000aa";
  const call = (fn: string, args: string[]) => ({ id: "rule-r", description: "rule r", lhs: { call: { target: T, fn, args } }, op: "==", rhs: { const: "1" } });
  const refused = (r: unknown) => ruleSchema.safeParse(r).error?.issues.map((i) => `${i.path.join(".")} ${i.message}`);
  expect(refused(call("balanceOf(address) view returns (uint256)", [T]))).toBeUndefined();
  expect(refused(call(" totalAssets() view returns (uint256) ", []))).toBeUndefined();
  expect(refused(call("check(bool,int8,bytes32) view returns (bool)", ["false", "-128", `0x${"00".repeat(32)}`]))).toBeUndefined();
  expect(refused(call("not a function sig", []))).toEqual(["lhs.call.fn is not a function signature that returns exactly one value"]);
  expect(refused(call("pair() view returns (uint256, uint256)", []))).toEqual(["lhs.call.fn is not a function signature that returns exactly one value"]);
  expect(refused(call("balanceOf(address) view returns (uint256)", []))).toEqual(["lhs.call.args has 0 values, the function takes 1"]);
  expect(refused(call("totalAssets() view returns (uint256)", ["1"]))).toEqual(["lhs.call.args has 1 values, the function takes 0"]);
  expect(refused(call("vals(uint256) view returns (uint256)", ["abc"]))).toEqual(["lhs.call.args.0 is not a valid uint256"]);
  expect(refused(call("small(uint8) view returns (uint256)", ["256"]))).toEqual(["lhs.call.args.0 is not a valid uint8"]);
  expect(refused(call("on(bool) view returns (uint256)", ["yes"]))).toEqual(["lhs.call.args.0 is not a valid bool"]);
  expect(refused(call("of(address) view returns (uint256)", ["0x12"]))).toEqual(["lhs.call.args.0 is not a valid address"]);
});

test("rule ids are unique within a rule set", () => {
  expect(ruleSet.safeParse([rule("aa"), rule("bb")]).success).toBe(true);
  expect(ruleSet.safeParse([rule("aa"), rule("bb"), rule("aa")]).error?.issues.map((i) => `${i.path.join(".")} ${i.message}`)).toEqual(["2.id aa is used by an earlier rule"]);
});

test("an operand is exactly one of const, call or probe, and nothing in a rule is dropped unread", async () => {
  const file = (name: string) => Bun.file(new URL(`./bundles/${name}`, import.meta.url)).json();
  const issues = (raw: unknown) => ruleSet.safeParse(raw).error?.issues.map((i) => `${i.path.join(".")} ${i.message}`);
  expect(issues(await file("x-dual.json"))).toEqual(["0.rhs has `const` and `call`; an operand has exactly one of them"]);
  expect(issues(await file("x-extra-keys.json"))).toEqual(['0.lhs Unrecognized key: "bogus"', '0 Unrecognized key: "zzz"']);

  const T = "0x00000000000000000000000000000000000000aa";
  const call = { target: T, fn: "x() view returns (uint256)", args: [] };
  const probe = { kind: "uniswap-v4", measure: "withdrawable", manager: T, pool: { currency0: T, currency1: T, fee: 3000, tickSpacing: 60, hooks: T } };
  const lhs = (o: unknown) => issues([{ ...rule("aa"), lhs: o }]);
  expect(lhs({})).toEqual(["0.lhs has no `const`, `call` or `probe`; an operand has exactly one of them"]);
  expect(lhs({ const: "1", probe })).toEqual(["0.lhs has `const` and `probe`; an operand has exactly one of them"]);
  expect(lhs({ call: { ...call, note: "x" } })).toEqual(['0.lhs.call Unrecognized key: "note"']);
  expect(lhs({ probe: { ...probe, note: "x" } })).toEqual(['0.lhs.probe Unrecognized key: "note"']);
  expect(lhs({ probe: { ...probe, pool: { ...probe.pool, note: "x" } } })).toEqual(['0.lhs.probe.pool Unrecognized key: "note"']);
  expect(lhs({ call })).toBeUndefined();
  expect(lhs({ probe })).toBeUndefined();
});

test("a constant is a plain decimal integer, so one rule never has two leaves", () => {
  const issues = (c: string) => ruleSet.safeParse([rule("aa", { rhs: { const: c } })]).error?.issues.map((i) => `${i.path.join(".")} ${i.message}`);
  for (const c of ["0", "12", "-12", "115792089237316195423570985008687907853269984665640564039457584007913129639935"]) expect({ c, issues: issues(c) }).toEqual({ c, issues: undefined });
  for (const c of ["012", "00", "-0", "-012", "+1", "1e3", "0x1"]) expect({ c, issues: issues(c) }).toEqual({ c, issues: ["0.rhs.const is not a plain decimal integer (no leading zeros, no -0)"] });
});

// Roots computed with v0.1.0. Owners registered roots like these on chain, so a rules file both versions accept keeps
// its root.
test("rules roots match v0.1.0's", async () => {
  const T = "0xe7f1725E7734CE288F8367e1Bb143E90bb3F0512";
  const floor = (c: string) => ({ id: "assets-floor", description: "Vault assets never fall below the 12 ETH reserve", lhs: { call: { target: T, fn: "totalAssets() view returns (uint256)", args: [] } }, op: ">=", rhs: { const: c }, severity: "High" });
  expect(invariantsRoot(ruleSet.parse([floor("12")]))).toBe("0x364ec7317daee6fb2f86f88ad8dd00ed7a689f0bf54854ce58bb47ad80124a3b");
  expect(invariantsRoot(ruleSet.parse([floor("-5")]))).toBe("0x6207d03f60061d6665ed6beabaf8947a6439e1c404f322c7657e5ee3fd96e9ae");
  const all = await Bun.file(new URL("./bundles/rules-all.json", import.meta.url)).json();
  expect(invariantsRoot(ruleSet.parse(all))).toBe("0x0a967a2c194e26b0da73dc45e09582af318eaa789582a76b2fe2ce15a98aa83d");
});
