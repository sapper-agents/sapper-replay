import { erc20Abi, parseAbi, zeroAddress, type Address, type Hex } from "viem";
import { ATTACKER_ETH, bundle as bundleSchema, bundleHash, type Bundle } from "./bundle";
import { evaluate, hashJson, operandCall, readView, type Evaluation, type Rule } from "./rules";
import { mined, type Fork } from "./anvil";
import { HYPERCORE_CHAINS, isHyperCore, touchedByCall, touchedByTx } from "./hypercore";
import { applySetup, SETUP_ACCOUNT, timelockRoles } from "./timelock";
import { PROBE, PROBE_OPERATOR, TEST_TOKEN } from "./probe";
import { hasProbes, prepareProbes, type Seeded } from "./seed";

export type TxResult = { status: "success" | "reverted"; gasUsed: string; created: string | null };
export type Balance = { token: string; before: string; after: string };

// `balances` are the attacker's, `target` the watched contract's holdings of the same assets.
export type Measurement = {
  bundleHash: Hex;
  attackerFresh: boolean;
  privileged: boolean;
  // Version 2 with `deploy`: the deployer's calls, which must all succeed before anything is measured.
  deploy?: TxResult[];
  // Version 2 with `setup`: the queued operation as the replay executed it.
  setup?: { operationId: Hex; readyAt: string; executedAt: string; executor: string };
  txs: TxResult[];
  rules: { id: string; before: Evaluation; after: Evaluation }[];
  balances: Balance[];
  target: Balance[];
  // Present only when a rule measures through the probe: which pools it seeded before the bundle ran.
  probes?: Seeded[];
  confirmed: boolean;
  reason: string;
  // HyperCore addresses the bundle or the rule reads called into. Present only when there are any, so results
  // on other chains hash as before.
  hypercore?: string[];
};

// The vote of a Checker that was given no bundle matching the claimed hash: a failed replay with
// this result, so every Checker lands on the same one.
export const UNAVAILABLE = hashJson({ unavailable: true });

// A fork that stalls on its archive node leaves a transaction pending. Past this the replay fails, and its job
// runs again on a fresh fork.
const RECEIPT_MS = 120_000;

// Accounts the engine acts as itself, and addresses nobody holds a key for: the zero address, the precompiles from
// 0x01 to 0x0a and HyperCore's system addresses. A bundle sending from one of them could spend the probe's funds or
// act with the engine's own access.
const RESERVED = new Set([PROBE, PROBE_OPERATOR, TEST_TOKEN, SETUP_ACCOUNT].map((a) => a.toLowerCase()));
export const isReserved = (address: string) => RESERVED.has(address.toLowerCase()) || BigInt(address) <= 0x0an || isHyperCore(address);

const controlAbi = parseAbi([
  "function owner() view returns (address)",
  "function admin() view returns (address)",
  "function hasRole(bytes32,address) view returns (bool)",
]);

async function controls(fork: Fork, target: Address, who: Address) {
  const probes = [
    { functionName: "owner" as const, args: [] as const },
    { functionName: "admin" as const, args: [] as const },
    { functionName: "hasRole" as const, args: [`0x${"00".repeat(32)}`, who] as const },
  ];
  for (const p of probes) {
    const out = await readView(fork.pub, { address: target, abi: controlAbi, functionName: p.functionName, args: p.args });
    if (out === true || (typeof out === "string" && out.toLowerCase() === who)) return true;
  }
  return false;
}

async function balanceOf(fork: Fork, token: string, who: Address) {
  if (token === "eth") return (await fork.pub.getBalance({ address: who })).toString();
  return ((await readView<bigint>(fork.pub, { address: token as Address, abi: erc20Abi, functionName: "balanceOf", args: [who] })) ?? 0n).toString();
}

async function send(fork: Fork, from: Address, calls: Bundle["calls"]) {
  await fork.test.impersonateAccount({ address: from });
  const txs: TxResult[] = [];
  for (const c of calls) {
    const hashTx = await fork.test.request({
      method: "eth_sendTransaction" as never,
      params: [{ from, to: c.to, data: c.create ?? c.data, value: `0x${BigInt(c.value).toString(16)}`, gas: "0x1c9c380", gasPrice: "0x0" }] as never,
    }) as Hex;
    const receipt = await mined(fork, hashTx, RECEIPT_MS);
    txs.push({ status: receipt.status, gasUsed: receipt.gasUsed.toString(), created: receipt.contractAddress?.toLowerCase() ?? null });
  }
  await fork.test.stopImpersonatingAccount({ address: from });
  return txs;
}

// Blocks after `from` are mined one second apart from it, so every replay of the same calls produces the same
// blocks.
async function pinClock(fork: Fork, from = BigInt(fork.base)) {
  const block = await fork.pub.getBlock({ blockNumber: from });
  await fork.test.setNextBlockTimestamp({ timestamp: block.timestamp + 1n });
  await fork.test.setBlockTimestampInterval({ interval: 1 });
}

// Every transaction the replay mined after the pinned block: deploy calls, the queued operation, probe seeding and
// the attacker's calls all shape the state that is measured.
async function minedSince(fork: Fork, pinned: bigint) {
  const head = await fork.pub.getBlockNumber();
  const hashes: Hex[] = [];
  for (let n = pinned + 1n; n <= head; n++) hashes.push(...((await fork.pub.getBlock({ blockNumber: n })).transactions as Hex[]));
  return hashes;
}

export type DeployPlan = { deployer: Address; calls: Bundle["calls"] };

// Runs the deploy calls of a version 2 bundle from its fresh deployer, funded with exactly the ETH those
// calls send. Replay, the Breaker's session and the API's dry run all deploy through here, so the
// deployed state is identical in each.
export async function deploy(fork: Fork, plan: DeployPlan) {
  const pinned = BigInt(fork.base);
  const [nonce, code] = await Promise.all([
    fork.pub.getTransactionCount({ address: plan.deployer, blockNumber: pinned }),
    fork.pub.getCode({ address: plan.deployer, blockNumber: pinned }),
  ]);
  const fresh = nonce === 0 && (!code || code === "0x");
  if (!fresh) return { fresh, txs: [] as TxResult[] };
  await fork.test.setBalance({ address: plan.deployer, value: plan.calls.reduce((sum, c) => sum + BigInt(c.value), 0n) });
  await pinClock(fork);
  return { fresh, txs: await send(fork, plan.deployer, plan.calls) };
}

// Replays a bundle on a fork that is still at its pinned block. The fork is consumed: callers
// that need to try again start a new fork (or revert to a snapshot) so every replay begins clean.
export async function replay(fork: Fork, raw: Bundle, rules: Rule[], watchTokens: string[] = []): Promise<Measurement> {
  const b = bundleSchema.parse(raw);
  const hash = bundleHash(b);
  const attacker = b.attacker as Address;
  if (fork.block !== b.forkBlock) throw new Error(`fork is pinned at ${fork.block}, bundle expects ${b.forkBlock}`);
  const pinned = BigInt(fork.base);

  const [nonce, code] = await Promise.all([
    fork.pub.getTransactionCount({ address: attacker, blockNumber: pinned }),
    fork.pub.getCode({ address: attacker, blockNumber: pinned }),
  ]);
  const attackerFresh = nonce === 0 && (!code || code === "0x");
  const reserved = ([["attacker", b.attacker], ["deployer", b.deployer], ["setup executor", b.setup?.executor]] as const).find(([, a]) => a && isReserved(a));
  if (reserved) return { bundleHash: hash, attackerFresh, privileged: false, txs: [], rules: [], balances: [], target: [], confirmed: false, reason: `${reserved[0]} is a reserved address` };

  // Code under review that is not on chain yet is deployed first, so every "before" reading, including whether
  // the attacker holds a role, is taken from the deployed state.
  const deployed = b.deploy ? await deploy(fork, { deployer: b.deployer!, calls: b.deploy }) : null;
  const deployFailed = deployed ? !deployed.fresh || deployed.txs.some((t) => t.status !== "success") : false;
  let privileged = await controls(fork, b.target as Address, attacker);

  // A queued timelock operation runs next; the attacker then works against the post-upgrade state.
  let timelockRole = false;
  let setup: Measurement["setup"];
  if (b.setup) {
    timelockRole = (await timelockRoles(fork, b.setup.timelock, attacker, pinned)).length > 0;
    const applied = await applySetup(fork, b.setup, attacker, RECEIPT_MS);
    if (!applied.ok) return { bundleHash: hash, attackerFresh, privileged: privileged || timelockRole, txs: [], rules: [], balances: [], target: [], confirmed: false, reason: applied.reason };
    setup = { operationId: applied.operationId, readyAt: applied.readyAt, executedAt: applied.executedAt, executor: applied.executor };
    await pinClock(fork, BigInt(applied.block));
    privileged ||= await controls(fork, b.target as Address, attacker);
    timelockRole ||= (await timelockRoles(fork, b.setup.timelock, attacker)).length > 0;
  }

  // Probe seeding mines its own blocks, so the clock starts before it. Without probes, deploy calls or a queued
  // operation, the order is version 1's.
  const probing = hasProbes(rules) && !deployFailed;
  let probes: Seeded[] | undefined;
  if (probing) {
    if (!deployed && !setup) await pinClock(fork);
    probes = await prepareProbes(fork, rules, RECEIPT_MS);
  }

  const tokens = [...new Set(["eth", ...watchTokens.map((t) => t.toLowerCase()), ...(b.claim.kind === "balance" ? [b.claim.token] : [])])];

  await fork.test.setBalance({ address: attacker, value: ATTACKER_ETH });
  const before = await evaluate(fork.pub, rules);
  const balancesBefore = await Promise.all(tokens.map((t) => balanceOf(fork, t, attacker)));
  const targetBefore = await Promise.all(tokens.map((t) => balanceOf(fork, t, b.target as Address)));

  if (!deployed && !setup && !probing) await pinClock(fork);
  const txs = deployFailed ? [] : await send(fork, attacker, b.calls);

  const after = await evaluate(fork.pub, rules);
  const touched = new Set<string>();
  if (HYPERCORE_CHAINS.has(fork.chainId)) {
    for (const tx of await minedSince(fork, pinned)) for (const a of await touchedByTx(fork, tx)) touched.add(a);
    for (const read of rules.flatMap((r) => [operandCall(r.lhs), operandCall(r.rhs)])) {
      if (read) for (const a of await touchedByCall(fork, read)) touched.add(a);
    }
  }
  const balancesAfter = await Promise.all(tokens.map((t) => balanceOf(fork, t, attacker)));
  const targetAfter = await Promise.all(tokens.map((t) => balanceOf(fork, t, b.target as Address)));
  const balances = tokens.map((token, i) => ({ token, before: balancesBefore[i]!, after: balancesAfter[i]! }));
  const target = tokens.map((token, i) => ({ token, before: targetBefore[i]!, after: targetAfter[i]! }));

  const ruleDeltas = rules.map((r, i) => ({ id: r.id, before: before[i]!, after: after[i]! }));
  let confirmed = false;
  let reason: string;
  if (!attackerFresh) reason = "attacker account is not fresh at the pinned block";
  else if (deployed && !deployed.fresh) reason = "deployer account is not fresh at the pinned block";
  else if (deployFailed) reason = `deploy call ${deployed!.txs.findIndex((t) => t.status !== "success")} reverted`;
  else if (privileged) reason = "attacker holds a privileged role on the target";
  else if (timelockRole) reason = "attacker holds a role on the timelock";
  else if (b.claim.kind === "invariant") {
    const id = b.claim.invariantId;
    const r = ruleDeltas.find((d) => d.id === id);
    if (!r) reason = `claimed rule ${id} is not declared for this target`;
    else if (!r.before.holds) reason = `rule ${id} was already broken before the bundle ran`;
    else if (r.after.holds) reason = `rule ${id} still holds after the bundle`;
    else {
      confirmed = true;
      reason = `rule ${id} broken`;
    }
  } else {
    // A gain counts when the watched contract paid for it (it holds less of the asset afterwards, or the asset is
    // its own token) and nothing else the attacker holds fell. Value picked up anywhere else on the chain, or a
    // token bought with ETH, proves nothing about it.
    const token = b.claim.token;
    const bal = balances.find((x) => x.token === token)!;
    const held = target.find((x) => x.token === token)!;
    const spent = balances.find((x) => x.token !== token && BigInt(x.after) < BigInt(x.before));
    if (BigInt(bal.after) <= BigInt(bal.before)) reason = `attacker balance of ${token} did not increase`;
    else if (spent) reason = `attacker balance of ${token} increased but its balance of ${spent.token} fell`;
    else if (token !== b.target && BigInt(held.after) >= BigInt(held.before)) reason = `attacker balance of ${token} increased, but the watched contract lost none`;
    else {
      confirmed = true;
      reason = `attacker balance of ${token} increased`;
    }
  }

  const m: Measurement = {
    bundleHash: hash,
    attackerFresh,
    privileged: privileged || timelockRole,
    ...(deployed ? { deploy: deployed.txs } : {}),
    ...(setup ? { setup } : {}),
    txs,
    rules: ruleDeltas,
    balances,
    target,
    ...(probes ? { probes } : {}),
    confirmed,
    reason,
  };
  return touched.size ? { ...m, hypercore: [...touched].sort() } : m;
}

export const resultHash = (m: Measurement) => hashJson(m);

// A replay that reached HyperCore proves nothing about the live chain, so a Checker votes it down.
export const passes = (m: Measurement) => m.confirmed && !m.hypercore?.length;
