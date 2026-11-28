import { erc20Abi, getContractAddress, parseAbi, zeroAddress, zeroHash, type Address, type Hex, type Log } from "viem";
import { ATTACKER_ETH, bundle as bundleSchema, bundleHash, MAX_CALLS, type Bundle } from "./bundle";
import { evaluate, hashJson, leaf, operandCall, readView, type Evaluation, type Rule } from "./rules";
import { mined, type Fork } from "./anvil";
import { HYPERCORE_CHAINS, isHyperCore, touchedByCall, touchedByTx } from "./hypercore";
import { applySetup, SETUP_ACCOUNT, timelockRoles } from "./timelock";
import { PROBE, PROBE_OPERATOR, TEST_TOKEN } from "./probe";
import { hasProbes, prepareProbes, type Seeded } from "./seed";

export type TxResult = { status: "success" | "reverted" | "rejected"; gasUsed: string; created: string | null };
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
  "function pendingOwner() view returns (address)",
  "function admin() view returns (address)",
  "function hasRole(bytes32,address) view returns (bool)",
]);

// ERC-1967's proxy admin slot. The admin is often a ProxyAdmin contract, whose owner upgrades the proxy.
const ADMIN_SLOT = "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103";

async function controls(fork: Fork, target: Address, who: Address) {
  const probes = [
    { functionName: "owner" as const, args: [] as const },
    { functionName: "pendingOwner" as const, args: [] as const },
    { functionName: "admin" as const, args: [] as const },
    { functionName: "hasRole" as const, args: [`0x${"00".repeat(32)}`, who] as const },
  ];
  for (const p of probes) {
    const out = await readView(fork.pub, { address: target, abi: controlAbi, functionName: p.functionName, args: p.args });
    if (out === true || (typeof out === "string" && out.toLowerCase() === who)) return true;
  }
  const admin = `0x${((await fork.pub.getStorageAt({ address: target, slot: ADMIN_SLOT })) ?? zeroHash).slice(-40)}` as Address;
  if (admin === zeroAddress) return false;
  if (admin === who) return true;
  return (await readView<string>(fork.pub, { address: admin, abi: controlAbi, functionName: "owner" }))?.toLowerCase() === who;
}

// Whether the calldata or logs of the phase before the attacker name the attacker, or a contract its calls could
// create. Such a phase hands the attacker access (a role, an allowance, ownership) that no fresh account has.
function namesAttacker(attacker: Address, hexes: Hex[]) {
  const accounts = [attacker, ...Array.from({ length: MAX_CALLS }, (_, i) => getContractAddress({ from: attacker, nonce: BigInt(i) }))].map((a) => a.slice(2).toLowerCase());
  for (const h of hexes) {
    const hay = h.slice(2).toLowerCase();
    for (const a of accounts) for (let i = hay.indexOf(a); i !== -1; i = hay.indexOf(a, i + 1)) if (i % 2 === 0) return true;
  }
  return false;
}

const logHexes = (logs: Log[]) => logs.flatMap((l) => [...l.topics, l.data] as Hex[]);

async function balanceOf(fork: Fork, token: string, who: Address, blockNumber?: bigint) {
  if (token === "eth") return (await fork.pub.getBalance({ address: who, blockNumber })).toString();
  return ((await readView<bigint>(fork.pub, { address: token as Address, abi: erc20Abi, functionName: "balanceOf", args: [who], blockNumber })) ?? 0n).toString();
}

// The node refused to send the transaction (value above the sender's balance, initcode over the size limit, more gas
// than a block holds), which follows from the bundle alone. Anything else is not a measurement.
function isRejected(err: unknown) {
  for (let e: unknown = err; e instanceof Error; e = e.cause) {
    const code = (e as { code?: unknown }).code;
    if (typeof code === "number") return code === -32003 || code === -32000;
  }
  return false;
}

// Sends the calls in order. A call the node rejects is recorded as such and ends the sequence, since every later
// call would run with a different nonce.
async function send(fork: Fork, from: Address, calls: Bundle["calls"]) {
  await fork.test.impersonateAccount({ address: from });
  const txs: TxResult[] = [];
  const logs: Log[] = [];
  try {
    for (const c of calls) {
      let hashTx: Hex;
      try {
        hashTx = (await fork.test.request({
          method: "eth_sendTransaction" as never,
          params: [{ from, to: c.to, data: c.create ?? c.data, value: `0x${BigInt(c.value).toString(16)}`, gas: "0x1c9c380", gasPrice: "0x0" }] as never,
        })) as Hex;
      } catch (err) {
        if (!isRejected(err)) throw err;
        txs.push({ status: "rejected", gasUsed: "0", created: null });
        break;
      }
      const receipt = await mined(fork, hashTx, RECEIPT_MS);
      txs.push({ status: receipt.status, gasUsed: receipt.gasUsed.toString(), created: receipt.contractAddress?.toLowerCase() ?? null });
      logs.push(...receipt.logs);
    }
  } finally {
    await fork.test.stopImpersonatingAccount({ address: from });
  }
  return { txs, logs };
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

type Frame = { type?: string; to?: string; calls?: Frame[] };

// Every address the transactions created a contract at, at any depth, including contracts that destroyed themselves in
// the transaction that created them and left no code behind.
async function createdBy(fork: Fork, hashes: Hex[]) {
  const out = new Set<string>();
  const walk = (f: Frame | undefined) => {
    if (!f) return;
    if ((f.type === "CREATE" || f.type === "CREATE2") && f.to) out.add(f.to.toLowerCase());
    f.calls?.forEach(walk);
  };
  for (const hash of hashes) walk(await fork.test.request({ method: "debug_traceTransaction" as never, params: [hash, { tracer: "callTracer" }] as never }));
  return out;
}

// The assets a replay measures: ETH, then every watched token and the claimed one as lowercase addresses in
// ascending order. The measurement lists them in this order, so it does not depend on how the caller listed them.
export function watchedAssets(watchTokens: string[], claim?: Bundle["claim"]): string[] {
  const tokens = watchTokens.map((t) => t.trim().toLowerCase()).filter((t) => t !== "eth");
  const junk = tokens.find((t) => !/^0x[0-9a-f]{40}$/.test(t));
  if (junk !== undefined) throw new Error(`watched token ${JSON.stringify(junk)} is not an address`);
  if (claim?.kind === "balance" && claim.token !== "eth") tokens.push(claim.token);
  return ["eth", ...[...new Set(tokens)].sort()];
}

// Rules in ascending order of their leaf in the rules root: the order they are seeded, evaluated and measured in.
export function canonicalRules(rules: Rule[]): Rule[] {
  return rules
    .map((r) => [leaf(r), r] as const)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([, r]) => r);
}

export type DeployPlan = { deployer: Address; calls: Bundle["calls"] };

// Why an account is not fresh at the pinned block, one clause per failed check; empty when it is fresh.
function staleness(nonce: number, code: Hex | undefined, held: (readonly [string, string])[] = []) {
  return [
    ...(nonce > 0 ? [`its nonce is ${nonce}`] : []),
    ...(code && code !== "0x" ? ["it has code"] : []),
    ...held.filter(([, amount]) => amount !== "0").map(([token]) => `it holds ${token === "eth" ? "ETH" : token}`),
  ];
}

// Runs the deploy calls of a version 2 bundle from its fresh deployer, funded with exactly the ETH those
// calls send. Replay, the Breaker's session and the API's dry run all deploy through here, so the
// deployed state is identical in each.
export async function deploy(fork: Fork, plan: DeployPlan) {
  const pinned = BigInt(fork.base);
  const [nonce, code] = await Promise.all([
    fork.pub.getTransactionCount({ address: plan.deployer, blockNumber: pinned }),
    fork.pub.getCode({ address: plan.deployer, blockNumber: pinned }),
  ]);
  const stale = staleness(nonce, code);
  const fresh = stale.length === 0;
  if (!fresh) return { fresh, stale, txs: [] as TxResult[], logs: [] as Log[] };
  await fork.test.setBalance({ address: plan.deployer, value: plan.calls.reduce((sum, c) => sum + BigInt(c.value), 0n) });
  await pinClock(fork);
  return { fresh, stale, ...(await send(fork, plan.deployer, plan.calls)) };
}

// Replays a bundle on a fork that is still at its pinned block. The fork is consumed: callers
// that need to try again start a new fork (or revert to a snapshot) so every replay begins clean.
export async function replay(fork: Fork, raw: Bundle, declared: Rule[], watchTokens: string[] = []): Promise<Measurement> {
  const b = bundleSchema.parse(raw);
  const hash = bundleHash(b);
  const rules = canonicalRules(declared);
  const tokens = watchedAssets(watchTokens, b.claim);
  const attacker = b.attacker as Address;
  if (fork.chainId !== b.chainId) throw new Error(`fork serves chain ${fork.chainId}, bundle is for chain ${b.chainId}`);
  if (fork.block !== b.forkBlock) throw new Error(`fork is pinned at ${fork.block}, bundle expects ${b.forkBlock}`);
  const pinned = BigInt(fork.base);

  // Fresh means never used: no transactions, no code and none of the watched assets, read before the engine funds
  // anything.
  const [nonce, code, held] = await Promise.all([
    fork.pub.getTransactionCount({ address: attacker, blockNumber: pinned }),
    fork.pub.getCode({ address: attacker, blockNumber: pinned }),
    Promise.all(tokens.map((t) => balanceOf(fork, t, attacker, pinned))),
  ]);
  const stale = staleness(nonce, code, tokens.map((t, i) => [t, held[i]!] as const));
  const freshAtPin = stale.length === 0;
  const reserved = ([["attacker", b.attacker], ["deployer", b.deployer], ["setup executor", b.setup?.executor]] as const).find(([, a]) => a && isReserved(a));
  if (reserved) return { bundleHash: hash, attackerFresh: freshAtPin, privileged: false, txs: [], rules: [], balances: [], target: [], confirmed: false, reason: `${reserved[0]} is a reserved address` };

  // Code under review that is not on chain yet is deployed first, so every "before" reading, including whether
  // the attacker holds a role, is taken from the deployed state.
  const deployed = b.deploy ? await deploy(fork, { deployer: b.deployer!, calls: b.deploy }) : null;
  const failedDeploy = deployed ? deployed.txs.findIndex((t) => t.status !== "success") : -1;
  const deployFailed = deployed ? !deployed.fresh || failedDeploy >= 0 : false;
  let privileged = await controls(fork, b.target as Address, attacker);
  const named = deployed ? namesAttacker(attacker, [...b.deploy!.flatMap((c) => [c.create ?? "0x", c.data]), ...logHexes(deployed.logs)]) : false;

  // A queued timelock operation runs next; the attacker then works against the post-upgrade state.
  let timelockRole = false;
  let queuedNames = false;
  let setup: Measurement["setup"];
  if (b.setup) {
    timelockRole = (await timelockRoles(fork, b.setup.timelock, attacker, pinned)).length > 0;
    const applied = await applySetup(fork, b.setup, attacker, RECEIPT_MS);
    if (!applied.ok) return { bundleHash: hash, attackerFresh: freshAtPin, privileged: privileged || timelockRole, txs: [], rules: [], balances: [], target: [], confirmed: false, reason: applied.reason };
    queuedNames = namesAttacker(attacker, [...b.setup.payloads, ...logHexes(applied.logs)]);
    setup = { operationId: applied.operationId, readyAt: applied.readyAt, executedAt: applied.executedAt, executor: applied.executor };
    await pinClock(fork, BigInt(applied.block));
    privileged ||= await controls(fork, b.target as Address, attacker);
    timelockRole ||= (await timelockRoles(fork, b.setup.timelock, attacker)).length > 0;
  }

  // The watched contract must exist before the attacker acts. A target the attacker's own calls create proves
  // nothing about anyone else's code.
  const targetCode = await fork.pub.getCode({ address: b.target as Address, ...(b.version === 1 ? { blockNumber: pinned } : {}) });
  const targetMissing = !targetCode || targetCode === "0x";

  // Probe seeding mines its own blocks, so the clock starts before it. Without probes, deploy calls or a queued
  // operation, the order is version 1's.
  const probing = hasProbes(rules) && !deployFailed;
  let probes: Seeded[] | undefined;
  if (probing) {
    if (!deployed && !setup) await pinClock(fork);
    probes = await prepareProbes(fork, rules, RECEIPT_MS);
  }

  await fork.test.setBalance({ address: attacker, value: ATTACKER_ETH });
  const before = await evaluate(fork.pub, rules);
  const balancesBefore = await Promise.all(tokens.map((t) => balanceOf(fork, t, attacker)));
  const targetBefore = await Promise.all(tokens.map((t) => balanceOf(fork, t, b.target as Address)));

  // A chain accepts transactions only from accounts without code (EIP-3607), and nobody holds the key to an address a
  // contract was created at. An attacker that the deploy calls, the queued operation or the probe's seeding made a
  // contract, even one that destroyed itself, could never send its calls.
  const [codeNow, created] = await Promise.all([fork.pub.getCode({ address: attacker }), minedSince(fork, pinned).then((hashes) => createdBy(fork, hashes))]);
  const hadCode = Boolean(codeNow && codeNow !== "0x") || created.has(attacker);
  const attackerFresh = freshAtPin && !hadCode;

  if (!deployed && !setup && !probing) await pinClock(fork);
  const txs = deployFailed ? [] : (await send(fork, attacker, b.calls)).txs;
  const rejected = txs.findIndex((t) => t.status === "rejected");

  const after = await evaluate(fork.pub, rules);
  const touched = new Set<string>();
  if (HYPERCORE_CHAINS.has(fork.chainId)) {
    for (const tx of await minedSince(fork, pinned)) for (const a of await touchedByTx(fork, tx)) touched.add(a);
    // Traced: every mined transaction, and each rule read on the state after the bundle. Not traced yet: the rule
    // reads before the bundle, the balance reads of the attacker and the target, and the privilege and freshness
    // reads, so HyperCore reached only through one of those goes unflagged.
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
  if (!attackerFresh) reason = freshAtPin ? "attacker account has had code since the pinned block" : `attacker account is not fresh at the pinned block: ${stale.join("; ")}`;
  else if (deployed && !deployed.fresh) reason = `deployer account is not fresh at the pinned block: ${deployed.stale.join("; ")}`;
  else if (deployFailed) reason = `deploy call ${failedDeploy} ${deployed!.txs[failedDeploy]!.status === "rejected" ? "was rejected before it ran" : "reverted"}`;
  else if (targetMissing) reason = b.version === 1 ? "target has no code at the pinned block" : "target has no code before the attacker's calls";
  else if (privileged) reason = "attacker holds a privileged role on the target";
  else if (timelockRole) reason = "attacker holds a role on the timelock";
  else if (named) reason = "the deploy calls name the attacker or a contract it creates";
  else if (queuedNames) reason = "the queued operation names the attacker or a contract it creates";
  else if (rejected >= 0) reason = `call ${rejected} was rejected before it ran`;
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
    privileged: privileged || timelockRole || named || queuedNames,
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
