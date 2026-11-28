// Uniswap v4's PoolManager and V4Quoter for the hook tests, read from Robinhood Chain. Their code is Uniswap's and
// stays out of this repository: each copy is checked against the code hash below and written to fixtures/out.
import { createPublicClient, http, keccak256, type Address } from "viem";

const CONTRACTS: Record<string, { address: Address; codeHash: string }> = {
  PoolManager: { address: "0x8366a39cc670b4001a1121b8f6a443a643e40951", codeHash: "0xbd3881180b547f5fe817545743cfb4343e96b1bc6640dcd70c106b0066e95626" },
  V4Quoter: { address: "0x8dc178efb8111bb0973dd9d722ebeff267c98f94", codeHash: "0xd707b1da8cb165e5ea35a3b4450d971eb562ec171e23492aa117036b78a868f6" },
};

const out = new URL("./out/v4/robinhood-chain.json", import.meta.url);
if (await Bun.file(out).exists()) process.exit(0);

const rpc = process.env.RPC_URL_4663 ?? "https://rpc.mainnet.chain.robinhood.com";
const client = createPublicClient({ transport: http(rpc, { timeout: 30_000, retryCount: 3 }) });
const contracts: Record<string, { address: Address; codeHash: string; runtime: string }> = {};
for (const [name, c] of Object.entries(CONTRACTS)) {
  const runtime = await client.getCode({ address: c.address });
  if (!runtime || keccak256(runtime) !== c.codeHash) throw new Error(`${name} at ${c.address} does not match its recorded code hash`);
  contracts[name] = { ...c, runtime };
}
await Bun.write(out, `${JSON.stringify({ chainId: 4663, contracts })}\n`);
console.log(`wrote ${Object.keys(contracts).join(" and ")} to ${out.pathname.split("/").slice(-3).join("/")}`);
