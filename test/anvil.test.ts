import { expect, test } from "bun:test";
import { createPublicClient, http } from "viem";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { assertAnvil, fork, mined, ready } from "../src/anvil";
import { CHAIN_ID, startChain } from "./chain";

test("forks of HyperEVM and its testnet take the large-block gas limit, not the pinned block's", async () => {
  for (const chainId of [998, 999]) {
    const upstream = await startChain(undefined, chainId, ["--gas-limit", "3000000"]);
    try {
      await upstream.test.mine({ blocks: 1 });
      const block = Number(await upstream.pub.getBlockNumber());
      const f = await fork({ upstream: upstream.url, block, chainId });
      try {
        expect({ chainId, gasLimit: (await f.pub.getBlock()).gasLimit }).toEqual({ chainId, gasLimit: 30_000_000n });
      } finally {
        await f.stop();
      }
    } finally {
      await upstream.stop();
    }
  }
}, 60_000);

test("a receipt read that fails is thrown with its cause, not polled until the deadline", async () => {
  const pub = createPublicClient({ transport: http("http://127.0.0.1:9", { retryCount: 0 }) });
  const started = Date.now();
  const err = await mined({ pub }, `0x${"11".repeat(32)}`, 60_000).catch((e: Error) => e);
  expect(Date.now() - started).toBeLessThan(5_000);
  expect((err as Error).message).toBe(`reading the receipt of 0x${"11".repeat(32)} failed`);
  expect((err as Error).cause).toBeDefined();
});

test("waiting for anvil gives up on time even when its port never answers", async () => {
  const silent = Bun.listen({ hostname: "127.0.0.1", port: 0, socket: { data() {} } });
  const proc = Bun.spawn(["sleep", "30"]);
  const started = Date.now();
  try {
    await expect(ready(`http://127.0.0.1:${silent.port}`, proc, 1_500, 1)).rejects.toThrow("anvil did not start in time");
    expect(Date.now() - started).toBeLessThan(4_000);
  } finally {
    silent.stop(true);
    proc.kill();
    await proc.exited;
  }
});

test("waiting for anvil refuses an answer from another chain or after the process exited", async () => {
  const other = await startChain(undefined, 8453);
  const proc = Bun.spawn(["sleep", "30"]);
  try {
    await expect(ready(other.url, proc, 5_000, CHAIN_ID)).rejects.toThrow(`${other.url} serves chain 8453, not the fork's chain ${CHAIN_ID}`);
    proc.kill();
    await proc.exited;
    await expect(ready(other.url, proc, 5_000, 8453)).rejects.toThrow("anvil exited");
  } finally {
    proc.kill();
    await other.stop();
  }
}, 30_000);

test("only anvil from Foundry v1.8.1 runs replays", async () => {
  await assertAnvil();
  const dir = await mkdtemp(join(tmpdir(), "sapper-anvil-"));
  try {
    const older = join(dir, "anvil-older");
    await writeFile(older, "#!/bin/sh\necho 'anvil Version: 1.7.0'\n", { mode: 0o755 });
    await expect(assertAnvil(older)).rejects.toThrow(`replays need anvil from Foundry v1.8.1, because result hashes depend on the Foundry release, and ${older} is version 1.7.0`);
    await expect(assertAnvil(join(dir, "missing"))).rejects.toThrow("is not an anvil that runs");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
