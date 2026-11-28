import { afterAll, beforeAll, expect, test } from "bun:test";
import { artifact, startChain, type Chain } from "./chain";

// The examples, replayed with the commands the README gives, so neither can drift from the engine.
let chain: Chain;
const root = new URL("..", import.meta.url).pathname;

beforeAll(async () => {
  chain = await startChain(undefined, 31337);
}, 30_000);
afterAll(() => chain?.stop());

async function run(...args: string[]) {
  const proc = Bun.spawn(["bun", ...args], { cwd: root, env: { PATH: process.env.PATH ?? "" }, stdout: "pipe", stderr: "pipe" });
  const [out, err, code] = await Promise.all([new Response(proc.stdout).text(), new Response(proc.stderr).text(), proc.exited]);
  return { out, err, code };
}

test("the examples confirm on a fresh local anvil", async () => {
  expect(await run("examples/deploy.ts", chain.url)).toMatchObject({ code: 0, out: "OpenSetter at 0x5fbdb2315678afecb367f032d93f642f64180aa3 holds 3 ETH from block 2\n" });
  const v1 = await run("src/cli.ts", "replay", "--bundle", "examples/v1-bundle.json", "--rules", "examples/rules.json", "--rpc", chain.url);
  expect({ code: v1.code, result: JSON.parse(v1.out) }).toMatchObject({ code: 0, result: { confirmed: true, passes: true, reason: "rule fees-to-owner broken" } });
  const v2 = await run("src/cli.ts", "replay", "--bundle", "examples/v2-bundle.json", "--rpc", chain.url);
  expect({ code: v2.code, result: JSON.parse(v2.out) }).toMatchObject({ code: 0, result: { confirmed: true, passes: true, reason: "attacker balance of eth increased" } });
}, 60_000);

test("the version 2 example deploys the fixture's code", async () => {
  const vault = await artifact("Vulnerable.sol", "ReinitVault");
  expect((await Bun.file(new URL("../examples/v2-bundle.json", import.meta.url)).json()).deploy[0].create).toBe(vault.bytecode.object);
});
