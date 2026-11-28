// Puts the version 1 example's target on a fresh local anvil: the OpenSetter fixture, funded with 3 ETH by anvil's
// first development account. On a fresh chain it lands at 0x5fbd…0aa3, and the funding is block 2, the block both
// example bundles pin.
//
//   bun examples/deploy.ts [rpc url]   (http://127.0.0.1:8545 by default)
import { createPublicClient, createWalletClient, http, parseEther, type Abi, type Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { foundry } from "viem/chains";

const url = Bun.argv[2] ?? "http://127.0.0.1:8545";
const stop = (message: string): never => {
  console.error(message);
  process.exit(1);
};

// anvil's first development account. Its key is public, so it only ever signs on a local chain.
const account = privateKeyToAccount("0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80");
const chain = { ...foundry, rpcUrls: { default: { http: [url] } } };
const pub = createPublicClient({ chain, transport: http(url) });
const wallet = createWalletClient({ account, chain, transport: http(url) });

const chainId = await pub.getChainId().catch(() => stop(`nothing answers at ${url}: start a local chain with \`anvil\``));
if (chainId !== foundry.id) stop(`${url} serves chain ${chainId}; the examples run on a fresh anvil, chain ${foundry.id}`);
if ((await pub.getTransactionCount({ address: account.address })) > 0) stop(`${url} has already been used; restart \`anvil\` and run this again`);

const artifact = new URL("../fixtures/out/Vulnerable.sol/OpenSetter.json", import.meta.url);
const setter = (await Bun.file(artifact).json().catch(() => stop("the fixtures are not built: run `forge build --root fixtures` first"))) as { abi: Abi; bytecode: { object: Hex } };
const created = await pub.waitForTransactionReceipt({ hash: await wallet.deployContract({ abi: setter.abi, bytecode: setter.bytecode.object }) });
const funded = await pub.waitForTransactionReceipt({ hash: await wallet.sendTransaction({ to: created.contractAddress!, value: parseEther("3") }) });
console.log(`OpenSetter at ${created.contractAddress!.toLowerCase()} holds 3 ETH from block ${funded.blockNumber}`);
