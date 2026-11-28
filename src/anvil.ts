import { tmpdir } from "node:os";
import { createPublicClient, createTestClient, http, TransactionReceiptNotFoundError, type Hex, type PublicClient, type TestClient, type TransactionReceipt } from "viem";

export type Fork = {
  url: string;
  block: number;
  // First locally mined block: same state as `block`. Reads and replays start here because some
  // chains (Arbitrum Orbit among them) serve headers without blob fields, which anvil rejects for
  // calls at the forked block itself.
  base: number;
  chainId: number;
  pub: PublicClient;
  test: TestClient<"anvil">;
  stop: () => Promise<void>;
};

// Block gas limits a fork must not take from its pinned block. HyperEVM and its testnet alternate small blocks with
// large 30M-gas ones; a fork pinned at a small block would refuse transactions the chain accepts.
export const FORK_GAS_LIMITS: Record<number, number> = { 998: 30_000_000, 999: 30_000_000 };

// How long anvil waits on each request to the upstream archive node, and how many times it retries one that timed
// out. A request that still fails reaches the replay as an error, and the replay stops instead of measuring it.
export const UPSTREAM_TIMEOUT_MS = 30_000;
export const UPSTREAM_RETRIES = 3;

// The Foundry release every Checker runs. Result hashes depend on how anvil executes and mines, so a replay on any
// other release could disagree with the Checkers' and is refused.
export const ANVIL_VERSION = "1.8.1";
const checked = new Map<string, Promise<void>>();

async function versionOf(bin: string) {
  const proc = Bun.spawn([bin, "--version"], { stdout: "pipe", stderr: "ignore", env: { PATH: process.env.PATH ?? "", HOME: tmpdir() } });
  const [out] = await Promise.all([new Response(proc.stdout).text(), proc.exited]);
  return /^anvil Version: (\S+)/m.exec(out)?.[1];
}

// Checked once per binary and process.
export function assertAnvil(bin = process.env.ANVIL_BIN ?? "anvil"): Promise<void> {
  let check = checked.get(bin);
  if (!check) {
    // A binary that cannot be run has no version.
    check = versionOf(bin)
      .catch(() => undefined)
      .then((found) => {
        if (found === ANVIL_VERSION || found === `${ANVIL_VERSION}-stable`) return;
        throw new Error(`replays need anvil from Foundry v${ANVIL_VERSION}, because result hashes depend on the Foundry release, and ${bin} is ${found ? `version ${found}` : "not an anvil that runs"}`);
      });
    checked.set(bin, check);
  }
  return check;
}

export async function freePort() {
  const server = Bun.listen({ hostname: "127.0.0.1", port: 0, socket: { data() {} } });
  const port = server.port;
  server.stop(true);
  return port;
}

const exited = (proc: Bun.Subprocess) => proc.exitCode !== null || proc.signalCode !== null;

// Waits until `url` answers with `chainId` while `proc` is still running. anvil binds its port only once a fork has
// fetched its starting state, and until then another process can take the port it was given, so an answer alone
// does not prove it came from `proc`.
export async function ready(url: string, proc: Bun.Subprocess, timeoutMs: number, chainId: number) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (exited(proc)) throw new Error(`anvil exited with ${proc.exitCode ?? proc.signalCode}`);
    let served: number | undefined;
    try {
      const signal = AbortSignal.timeout(Math.max(1, Math.min(1_000, deadline - Date.now())));
      const res = await fetch(url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_chainId", params: [] }), signal });
      if (res.ok) served = Number(((await res.json()) as { result?: string }).result);
    } catch {}
    if (served !== undefined) {
      if (exited(proc)) throw new Error(`anvil exited with ${proc.exitCode ?? proc.signalCode}`);
      if (served !== chainId) throw new Error(`${url} serves chain ${served}, not the fork's chain ${chainId}`);
      return;
    }
    await Bun.sleep(100);
  }
  throw new Error("anvil did not start in time");
}

// `signal` stops the fork whenever it fires, during startup or after: anvil is killed and startup stops retrying.
type ForkOpts = { upstream: string; block: number; chainId: number; timeoutMs?: number; signal?: AbortSignal };

// Startup fetches the pinned block from the upstream; public archive endpoints drop the odd request.
async function start(opts: ForkOpts, attempts = 3) {
  for (let i = 1; ; i++) {
    opts.signal?.throwIfAborted();
    try {
      return await launch(opts);
    } catch (err) {
      if (i >= attempts || opts.signal?.aborted) throw err;
      await Bun.sleep(1000 * i);
    }
  }
}

// Every fork runs with zero gas price and base fee so ETH balance deltas measure value moved, not gas burned.
async function launch(opts: ForkOpts) {
  const port = await freePort();
  const gasLimit = FORK_GAS_LIMITS[opts.chainId];
  const proc = Bun.spawn(
    [
      process.env.ANVIL_BIN ?? "anvil",
      "--fork-url", opts.upstream,
      "--fork-block-number", String(opts.block),
      "--chain-id", String(opts.chainId),
      "--port", String(port),
      "--host", "127.0.0.1",
      "--gas-price", "0",
      "--base-fee", "0",
      "--disable-min-priority-fee",
      ...(gasLimit ? ["--gas-limit", String(gasLimit)] : []),
      "--no-storage-caching",
      "--timeout", String(UPSTREAM_TIMEOUT_MS),
      "--retries", String(UPSTREAM_RETRIES),
      "--silent",
    ],
    // anvil gets nothing from the caller's environment, which may hold keys.
    { stdout: "ignore", stderr: "pipe", env: { PATH: process.env.PATH ?? "", HOME: tmpdir() } },
  );
  const kill = () => proc.kill();
  opts.signal?.addEventListener("abort", kill, { once: true });
  void proc.exited.then(() => opts.signal?.removeEventListener("abort", kill));
  if (opts.signal?.aborted) kill();
  const url = `http://127.0.0.1:${port}`;
  try {
    await ready(url, proc, opts.timeoutMs ?? 30_000, opts.chainId);
  } catch (err) {
    proc.kill();
    const stderr = (await new Response(proc.stderr).text()).trim().split("\n").at(-1) ?? "";
    throw new Error(`${(err as Error).message}${stderr ? `: ${stderr.slice(0, 300)}` : ""}`);
  }
  return { proc, url };
}

// A bundle names its chain and the hash covers it, so a fork of the wrong chain (a misconfigured RPC) must fail
// loudly instead of measuring another chain's state.
async function assertUpstreamChain(upstream: string, chainId: number) {
  const served = await createPublicClient({ transport: http(upstream, { timeout: 15_000, retryCount: 2 }) }).getChainId();
  if (served !== chainId) throw new Error(`upstream RPC serves chain ${served}, the fork needs chain ${chainId}`);
}

export async function fork(opts: ForkOpts): Promise<Fork> {
  await assertAnvil();
  await assertUpstreamChain(opts.upstream, opts.chainId);
  const { proc, url } = await start(opts);
  // anvil retries the upstream itself; a client retry would only resend a request whose failure must surface.
  const transport = http(url, { timeout: 60_000, retryCount: 0 });
  const chain = { id: opts.chainId, name: "fork", nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 }, rpcUrls: { default: { http: [url] } } } as const;
  const pub = createPublicClient({ chain, transport, pollingInterval: 50 }) as PublicClient;
  const test = createTestClient({ chain, mode: "anvil", transport });
  const stop = async () => {
    proc.kill();
    await proc.exited;
  };
  try {
    const pinned = await pub.getBlock({ blockNumber: BigInt(opts.block) });
    await test.setNextBlockTimestamp({ timestamp: pinned.timestamp + 1n });
    await test.mine({ blocks: 1 });
  } catch (err) {
    await stop();
    throw err;
  }
  return { url, block: opts.block, base: opts.block + 1, chainId: opts.chainId, pub, test, stop };
}

// Polls for the receipt of a transaction sent to the fork. A transaction that touches much remote state can stay
// pending for seconds while anvil fetches it, and viem's waitForTransactionReceipt then stops looking.
export async function mined(fork: Pick<Fork, "pub">, hash: Hex, timeoutMs = 600_000): Promise<TransactionReceipt> {
  const deadline = Date.now() + timeoutMs;
  while (true) {
    const receipt = await fork.pub.getTransactionReceipt({ hash }).catch((err) => {
      if (err instanceof TransactionReceiptNotFoundError) return null;
      throw new Error(`reading the receipt of ${hash} failed`, { cause: err });
    });
    if (receipt) return receipt;
    if (Date.now() > deadline) throw new Error(`transaction ${hash} was not mined within ${timeoutMs / 1000} s`);
    await Bun.sleep(50);
  }
}

// Methods a lab caller may send to a fork. Anything that could reach a real network or sign is absent.
export const READ_METHODS = new Set([
  "eth_call", "eth_getCode", "eth_getStorageAt", "eth_getBalance", "eth_blockNumber", "eth_getBlockByNumber",
  "eth_estimateGas", "eth_getTransactionReceipt", "eth_getLogs", "eth_chainId", "eth_getTransactionCount",
]);

export function assertForkUrl(url: string) {
  const { hostname } = new URL(url);
  if (hostname !== "127.0.0.1" && hostname !== "localhost") throw new Error(`refusing non-local RPC ${hostname}`);
}
