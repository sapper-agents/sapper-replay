import { encodeFunctionData, keccak256, parseEther, toHex, zeroAddress, type Abi, type Address, type Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import type { Setup } from "../src/bundle";
import type { Rule } from "../src/rules";
import { artifact, deploy, KEYS, send, type Chain } from "./chain";

export const DAY = 86_400n;
export const address = (i: number) => privateKeyToAccount(KEYS[i]!).address.toLowerCase() as Address;

export const floorRule = (proxy: Address): Rule => ({
  id: "assets-floor",
  description: "Vault assets never fall below the 12 ETH reserve",
  lhs: { call: { target: proxy, fn: "totalAssets() view returns (uint256)", args: [] } },
  op: ">=",
  rhs: { const: parseEther("12").toString() },
});

// A proxy vault holding 12 ETH whose upgrades go through an OpenZeppelin TimelockController.
export async function governedVault(chain: Chain, owner: number, opts: { proposers?: Address[]; executors?: Address[]; delay?: bigint } = {}) {
  const tl = await artifact("TimelockController.sol", "TimelockController");
  const v1 = await deploy(chain, "Vulnerable.sol", "VaultV1", [], { from: owner });
  const proxy = await deploy(chain, "Vulnerable.sol", "Proxy", [v1.address], { from: owner });
  await send(chain, owner, proxy.address, v1.abi, "init", [address(owner)]);
  await chain.wallet(owner).sendTransaction({ to: proxy.address, value: parseEther("12") });
  const timelock = await deploy(chain, "TimelockController.sol", "TimelockController", [opts.delay ?? 2n * DAY, opts.proposers ?? [address(owner)], opts.executors ?? [address(owner)], zeroAddress], { from: owner });
  await send(chain, owner, proxy.address, proxy.abi, "changeAdmin", [timelock.address]);
  return { v1, proxy, timelock: { address: timelock.address, abi: tl.abi as Abi } };
}

export type Governed = Awaited<ReturnType<typeof governedVault>>;

// The owner queues an upgrade to VaultV2, whose withdraw lost its owner check.
export async function queueBuggyUpgrade(chain: Chain, g: Governed, owner: number, opts: { salt?: Hex; batchWith?: { target: Address; data: Hex } } = {}) {
  const v2 = await deploy(chain, "Vulnerable.sol", "VaultV2", [], { from: owner });
  const upgrade = encodeFunctionData({ abi: g.proxy.abi, functionName: "upgradeTo", args: [v2.address] });
  const salt = opts.salt ?? keccak256(toHex("v2"));
  const delay = 2n * DAY;
  const calls = [{ target: g.proxy.address, data: upgrade }, ...(opts.batchWith ? [opts.batchWith] : [])];
  const receipt = opts.batchWith
    ? await send(chain, owner, g.timelock.address, g.timelock.abi, "scheduleBatch", [calls.map((c) => c.target), calls.map(() => 0n), calls.map((c) => c.data), `0x${"00".repeat(32)}`, salt, delay])
    : await send(chain, owner, g.timelock.address, g.timelock.abi, "schedule", [g.proxy.address, 0n, upgrade, `0x${"00".repeat(32)}`, salt, delay]);
  const setup: Setup = {
    timelock: g.timelock.address, targets: calls.map((c) => c.target), values: calls.map(() => "0"), payloads: calls.map((c) => c.data),
    predecessor: `0x${"00".repeat(32)}`, salt,
  };
  return { v2, setup, block: Number(receipt.blockNumber) };
}
