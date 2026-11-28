import { expect, test } from "bun:test";
import { fork } from "../src/anvil";
import { startChain } from "./chain";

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
      upstream.stop();
    }
  }
}, 60_000);
