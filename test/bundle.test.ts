import { expect, test } from "bun:test";
import { bundle, bundleHash, type Bundle } from "../src/bundle";

const A = "0x00000000000000000000000000000000000000AA", B = "0x00000000000000000000000000000000000000bB", D = "0x00000000000000000000000000000000000000dd";
const plain = { version: 1, chainId: 4663, target: A, forkBlock: 10, attacker: B, calls: [{ to: A, data: "0x1234" }], claim: { kind: "invariant", invariantId: "a" } } as const;

// Hashes computed with the version 1 schema before version 2 existed. Findings already claimed on chain carry
// these, so they must never move.
test("version 1 bundles hash as they did before version 2", () => {
  const cases: [unknown, string][] = [
    [plain, "0xc582e61b8cb57d1eb9147c5c3db091077349a497bc6f063b06ee76b546f8c83d"],
    [{ version: 1, chainId: 99901, target: A.toLowerCase(), forkBlock: 0, attacker: B, calls: [{ create: "0x6080", value: "5" }, { to: A }], claim: { kind: "balance", token: "eth" } }, "0xc5b4bcb8650e80aed5c9777c29f018a575f044d25a8ed68c62f0b37a79e7250d"],
    [{ version: 1, chainId: 8453, target: A, forkBlock: 123456789, attacker: B, calls: [{ to: A, data: "0x", value: "0" }], claim: { kind: "balance", token: D } }, "0x6f39ff467a1842a947029f2a49d73ff54edf2d8638afae66d0acd03b41b650d8"],
    [{ version: 1, chainId: 1, target: A, forkBlock: 7, attacker: B, calls: Array.from({ length: 24 }, () => ({ to: A, data: "0xdeadbeef", value: "1" })), claim: { kind: "invariant", invariantId: "x-y" } }, "0xed2f5b7ccfff7ae7d282f4449defabeb172a033f0ed67bc074e842924f954700"],
  ];
  for (const [b, hash] of cases) expect(bundleHash(b as unknown as Bundle)).toBe(hash as `0x${string}`);
});

test("version 2 carries deploy calls from a deployer that is not the attacker", () => {
  const v2 = { ...plain, version: 2, deployer: D, deploy: [{ create: "0x60" }] };
  expect(bundle.safeParse(v2).success).toBe(true);
  expect(bundleHash(v2 as unknown as Bundle)).not.toBe(bundleHash(plain as unknown as Bundle));
  const refused = (b: unknown) => bundle.safeParse(b).error?.issues.map((i) => i.message).join("; ");
  expect(refused({ ...plain, deployer: D, deploy: [{ create: "0x60" }] })).toBe("the bundle is version 1 but has deploy calls or a setup, which need version 2");
  expect(refused({ ...plain, version: 2 })).toBe("the bundle is version 2 but has neither deploy calls nor a setup; without them it is version 1");
  expect(refused({ ...plain, version: 2, deploy: [{ create: "0x60" }] })).toBe("the bundle has deploy calls but no deployer; they go together");
  expect(refused({ ...v2, deploy: undefined })).toContain("the bundle has a deployer but no deploy calls; they go together");
  expect(refused({ ...v2, deployer: B })).toBe("the deployer and the attacker are the same account; they must differ");
  expect(refused({ ...plain, version: 3 })).toBeDefined();
});

test("version 2 carries a queued timelock operation instead of deploy calls", () => {
  const word = `0x${"00".repeat(32)}`;
  const setup = { timelock: D, targets: [A], values: ["0"], payloads: ["0x3659cfe6"], predecessor: word, salt: word };
  const v2 = { ...plain, version: 2, setup };
  expect(bundle.safeParse(v2).success).toBe(true);
  expect(bundleHash(v2 as unknown as Bundle)).not.toBe(bundleHash(plain as unknown as Bundle));
  const refused = (b: unknown) => bundle.safeParse(b).error?.issues.map((i) => i.message).join("; ");
  expect(refused({ ...plain, setup })).toBe("the bundle is version 1 but has deploy calls or a setup, which need version 2");
  expect(refused({ ...v2, deployer: B.replace("bB", "ee"), deploy: [{ create: "0x60" }] })).toBe("the bundle has both deploy calls and a setup; it can have one or the other");
  expect(refused({ ...v2, setup: { ...setup, values: ["0", "1"] } })).toBe("has targets, values and payloads of different lengths (1, 2 and 1); each queued call needs one of each");
});

test("a value must fit in a uint256", () => {
  const max = (2n ** 256n - 1n).toString();
  expect(bundle.safeParse({ ...plain, calls: [{ to: A, value: max }] }).success).toBe(true);
  expect(bundle.safeParse({ ...plain, calls: [{ to: A, value: (2n ** 256n).toString() }] }).error?.issues[0]?.message).toBe("does not fit in a uint256");
  const word = `0x${"00".repeat(32)}`;
  const setup = { timelock: D, targets: [A], values: [(2n ** 256n).toString()], payloads: ["0x"], predecessor: word, salt: word };
  expect(bundle.safeParse({ ...plain, version: 2, setup }).success).toBe(false);
});

test("version 2 accepts one form of each replay; version 1 keeps its looser forms", () => {
  const v2 = { ...plain, version: 2, deployer: D, deploy: [{ create: "0x60" }] };
  const issues = (b: unknown) => bundle.safeParse(b).error?.issues.map((i) => `${i.path.join(".")} ${i.message}`);
  expect(issues(v2)).toBeUndefined();
  expect(issues({ ...v2, deploy: [{ create: "0x60", data: "0xdeadbeef" }] })).toEqual(["deploy.0.data is not empty on a create call; version 2 needs constructor arguments appended to `create`"]);
  expect(issues({ ...v2, deploy: [{ create: "0x6A" }] })).toEqual(["deploy.0.create has uppercase hex; version 2 needs lowercase"]);
  expect(issues({ ...v2, calls: [{ to: A, data: "0xABCD" }] })).toEqual(["calls.0.data has uppercase hex; version 2 needs lowercase"]);
  expect(issues({ ...v2, calls: [{ to: A, value: "007" }] })).toEqual(["calls.0.value has leading zeros; version 2 needs none"]);
  expect(issues({ ...v2, calls: [{ to: A, create: "0x60" }] })).toEqual(["calls.0 has both `to` and `create`; a call has exactly one of them"]);
  expect(issues({ ...v2, calls: [{ data: "0x60" }] })).toEqual(["calls.0 has neither `to` nor `create`; a call has exactly one of them"]);
  const word = `0x${"00".repeat(32)}`;
  const setup = { timelock: D, targets: [A], values: ["01"], payloads: ["0x3659CFE6"], predecessor: word, salt: word };
  expect(issues({ ...plain, version: 2, setup })).toEqual(["setup.payloads.0 has uppercase hex; version 2 needs lowercase", "setup.values.0 has leading zeros; version 2 needs none"]);

  const loose = { ...plain, calls: [{ create: "0x60", data: "0xAB", value: "007" }] };
  expect(issues(loose)).toBeUndefined();
  expect(bundleHash(loose as unknown as Bundle)).not.toBe(bundleHash({ ...loose, calls: [{ create: "0x60", data: "0xab", value: "7" }] } as unknown as Bundle));
});

test("a chain id is a positive integer", () => {
  for (const chainId of [0, -1, 1.5]) expect(bundle.safeParse({ ...plain, chainId }).success).toBe(false);
  expect(bundle.safeParse({ ...plain, chainId: 1 }).success).toBe(true);
});

test("version 2 refuses keys the format does not define; version 1 drops them", () => {
  const word = `0x${"00".repeat(32)}`;
  const deployed = { ...plain, version: 2, deployer: D, deploy: [{ create: "0x60" }] };
  const queued = { ...plain, version: 2, setup: { timelock: D, targets: [A], values: ["0"], payloads: ["0x"], predecessor: word, salt: word } };
  const issues = (b: unknown) => bundle.safeParse(b).error?.issues.map((i) => `${i.path.join(".")} ${i.message}`);
  expect(issues({ ...deployed, note: "x" })).toEqual([' Unrecognized key: "note"']);
  expect(issues({ ...deployed, claim: { ...plain.claim, note: "x" } })).toEqual(['claim Unrecognized key: "note"']);
  expect(issues({ ...deployed, calls: [{ to: A, gas: "1" }] })).toEqual(['calls.0 Unrecognized key: "gas"']);
  expect(issues({ ...deployed, deploy: [{ create: "0x60", gas: "1" }] })).toEqual(['deploy.0 Unrecognized key: "gas"']);
  expect(issues({ ...queued, setup: { ...queued.setup, eta: 1 } })).toEqual(['setup Unrecognized key: "eta"']);

  const loose = { ...plain, note: "x", claim: { ...plain.claim, note: "x" }, calls: [{ to: A, data: "0x1234", gas: "1" }] };
  expect(issues(loose)).toBeUndefined();
  expect(bundleHash(loose as unknown as Bundle)).toBe(bundleHash(plain as unknown as Bundle));
});

test("version 2 hashes address case, a missing value or data, and empty create data as the plain spelling", () => {
  const v2 = { ...plain, version: 2, deployer: D, deploy: [{ create: "0x60", data: "0x", value: "0" }], calls: [{ to: A.toLowerCase(), data: "0x", value: "0" }] };
  const h = (b: unknown) => bundleHash(b as Bundle);
  expect(h({ ...v2, target: A.toUpperCase().replace("0X", "0x"), deployer: D.toUpperCase().replace("0X", "0x") })).toBe(h(v2));
  expect(h({ ...v2, deploy: [{ create: "0x60" }], calls: [{ to: A }] })).toBe(h(v2));
  expect(bundle.safeParse({ ...v2, calls: [{ to: A, data: "0X12" }] }).success).toBe(false);
});
