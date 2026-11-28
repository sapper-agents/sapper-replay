import { encodeAbiParameters, encodeFunctionData, keccak256, parseAbi, toBytes, toHex, zeroAddress, type Address, type Hex, type Log } from "viem";
import type { Setup } from "./bundle";
import { mined, type Fork } from "./anvil";
import { readView } from "./rules";

// OpenZeppelin TimelockController (v4.9 and v5). Older releases lack CallSalt and CANCELLER_ROLE;
// nothing here depends on either being present.
export const timelockAbi = parseAbi([
  "function getMinDelay() view returns (uint256)",
  "function getTimestamp(bytes32 id) view returns (uint256)",
  "function isOperationPending(bytes32 id) view returns (bool)",
  "function isOperationDone(bytes32 id) view returns (bool)",
  "function hasRole(bytes32 role, address account) view returns (bool)",
  "function PROPOSER_ROLE() view returns (bytes32)",
  "function EXECUTOR_ROLE() view returns (bytes32)",
  "function execute(address target, uint256 value, bytes payload, bytes32 predecessor, bytes32 salt) payable",
  "function executeBatch(address[] targets, uint256[] values, bytes[] payloads, bytes32 predecessor, bytes32 salt) payable",
  "function schedule(address target, uint256 value, bytes data, bytes32 predecessor, bytes32 salt, uint256 delay)",
  "function scheduleBatch(address[] targets, uint256[] values, bytes[] payloads, bytes32 predecessor, bytes32 salt, uint256 delay)",
  "function cancel(bytes32 id)",
]);

export const ROLES = {
  DEFAULT_ADMIN_ROLE: `0x${"00".repeat(32)}` as Hex,
  PROPOSER_ROLE: keccak256(toBytes("PROPOSER_ROLE")),
  EXECUTOR_ROLE: keccak256(toBytes("EXECUTOR_ROLE")),
  CANCELLER_ROLE: keccak256(toBytes("CANCELLER_ROLE")),
} as const;

// Executes the queued operation when EXECUTOR_ROLE is open to everyone. Nobody holds a key for it;
// the fork impersonates it, and it can never be the attacker.
export const SETUP_ACCOUNT = `0x${keccak256(toBytes("sapper.timelock.setup")).slice(-40)}` as Address;

export const hashOperation = (target: Address, value: bigint, data: Hex, predecessor: Hex, salt: Hex) =>
  keccak256(encodeAbiParameters([{ type: "address" }, { type: "uint256" }, { type: "bytes" }, { type: "bytes32" }, { type: "bytes32" }], [target, value, data, predecessor, salt]));

export const hashOperationBatch = (targets: Address[], values: bigint[], payloads: Hex[], predecessor: Hex, salt: Hex) =>
  keccak256(encodeAbiParameters([{ type: "address[]" }, { type: "uint256[]" }, { type: "bytes[]" }, { type: "bytes32" }, { type: "bytes32" }], [targets, values, payloads, predecessor, salt]));

// `schedule` and a one-call `scheduleBatch` hash differently, so a one-call setup can match either.
export function operationIds(s: Setup) {
  const values = s.values.map(BigInt);
  const single = s.targets.length === 1 ? hashOperation(s.targets[0]!, values[0]!, s.payloads[0]!, s.predecessor, s.salt) : null;
  const batch = hashOperationBatch(s.targets, values, s.payloads, s.predecessor, s.salt);
  return { single, batch };
}

export const cancelCalldata = (operationId: Hex) => encodeFunctionData({ abi: timelockAbi, functionName: "cancel", args: [operationId] });

async function hasRole(fork: Fork, timelock: Address, role: Hex, who: Address, blockNumber?: bigint) {
  return (await readView<boolean>(fork.pub, { address: timelock, abi: timelockAbi, functionName: "hasRole", args: [role, who], blockNumber })) ?? false;
}

// Roles an account holds on the timelock. A holder could queue, execute or cancel operations
// itself, so it never counts as an unprivileged attacker.
export async function timelockRoles(fork: Fork, timelock: Address, who: Address, blockNumber?: bigint) {
  const held: string[] = [];
  for (const [name, role] of Object.entries(ROLES)) if (await hasRole(fork, timelock, role, who, blockNumber)) held.push(name);
  return held;
}

export type SetupApplied = { ok: true; operationId: Hex; batch: boolean; readyAt: string; executedAt: string; executor: Address; block: number; logs: Log[] };
export type SetupResult = SetupApplied | { ok: false; reason: string };

// Executes the queued operation on a fork still at its base block, the way the timelock would once
// its delay has passed: time moves to the operation's ready timestamp and an account holding
// EXECUTOR_ROLE calls `execute` or `executeBatch`. Anything that does not match a pending operation
// at the pinned block is refused, so a setup can only apply what the timelock's proposers queued.
export async function applySetup(fork: Fork, s: Setup, attacker: Address, receiptMs = 600_000): Promise<SetupResult> {
  const at = BigInt(fork.base);
  const read = <T,>(functionName: "getTimestamp" | "isOperationDone", args: readonly [Hex], blockNumber?: bigint) =>
    fork.pub.readContract({ address: s.timelock, abi: timelockAbi, functionName, args, blockNumber }) as Promise<T>;

  const ids = operationIds(s);
  let operationId: Hex | null = null;
  for (const id of [ids.single, ids.batch]) {
    if (!id) continue;
    const pending = await readView<boolean>(fork.pub, { address: s.timelock, abi: timelockAbi, functionName: "isOperationPending", args: [id], blockNumber: at });
    if (pending === undefined) return { ok: false, reason: "setup timelock is not a TimelockController" };
    if (pending) {
      operationId = id;
      break;
    }
  }
  if (!operationId) return { ok: false, reason: "setup does not match an operation pending on the timelock at the pinned block" };
  const batch = operationId === ids.batch;

  const executor = (s.executor ?? SETUP_ACCOUNT).toLowerCase() as Address;
  if (executor === attacker.toLowerCase()) return { ok: false, reason: "setup executor is the attacker" };
  const open = await hasRole(fork, s.timelock, ROLES.EXECUTOR_ROLE, zeroAddress, at);
  if (!open && !(await hasRole(fork, s.timelock, ROLES.EXECUTOR_ROLE, executor, at))) {
    return { ok: false, reason: s.executor ? "setup executor does not hold EXECUTOR_ROLE" : "EXECUTOR_ROLE is not open, so the setup must name an executor" };
  }

  const readyAt = await read<bigint>("getTimestamp", [operationId], at);
  const base = await fork.pub.getBlock({ blockNumber: at });
  const executedAt = readyAt > base.timestamp + 1n ? readyAt : base.timestamp + 1n;

  // The timelock pays each call's value from its own balance; the executor tops it up only by what is missing.
  const total = s.values.reduce((sum, v) => sum + BigInt(v), 0n);
  const held = await fork.pub.getBalance({ address: s.timelock, blockNumber: at });
  const topUp = total > held ? total - held : 0n;
  if (topUp > 0n) await fork.test.setBalance({ address: executor, value: (await fork.pub.getBalance({ address: executor })) + topUp });

  const data = batch
    ? encodeFunctionData({ abi: timelockAbi, functionName: "executeBatch", args: [s.targets, s.values.map(BigInt), s.payloads, s.predecessor, s.salt] })
    : encodeFunctionData({ abi: timelockAbi, functionName: "execute", args: [s.targets[0]!, BigInt(s.values[0]!), s.payloads[0]!, s.predecessor, s.salt] });

  await fork.test.setNextBlockTimestamp({ timestamp: executedAt });
  await fork.test.impersonateAccount({ address: executor });
  let receipt;
  try {
    const hash = (await fork.test.request({
      method: "eth_sendTransaction" as never,
      params: [{ from: executor, to: s.timelock, data, value: toHex(topUp), gas: "0x1c9c380", gasPrice: "0x0" }] as never,
    })) as Hex;
    receipt = await mined(fork, hash, receiptMs);
  } finally {
    await fork.test.stopImpersonatingAccount({ address: executor });
  }
  if (receipt.status !== "success") return { ok: false, reason: "the queued operation reverted when executed" };
  if (!(await read<boolean>("isOperationDone", [operationId], receipt.blockNumber))) return { ok: false, reason: "the queued operation did not complete" };
  return { ok: true, operationId, batch, readyAt: readyAt.toString(), executedAt: executedAt.toString(), executor, block: Number(receipt.blockNumber), logs: receipt.logs };
}
