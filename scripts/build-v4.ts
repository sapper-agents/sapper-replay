// Compiles the engine's Uniswap v4 probe and router and writes src/v4/artifacts.json. The probe's runtime bytecode is part
// of the replay result, so the build has no metadata hash and must stay byte-identical: test/hooks.test.ts checks it.
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

const CONFIG = `[profile.default]
src = "src"
out = "out"
libs = []
solc = "0.8.24"
evm_version = "cancun"
optimizer = true
optimizer_runs = 200
bytecode_hash = "none"
cbor_metadata = false
offline = true
[lint]
lint_on_build = false
`;

const here = new URL("../src/v4/", import.meta.url).pathname;
const wanted: Record<string, string[]> = { "SapperV4Probe.sol": ["SapperV4Probe", "SapperTestToken"], "SapperV4Router.sol": ["SapperV4Router"] };

export async function buildV4() {
  const dir = await mkdtemp(join(tmpdir(), "sapper-v4-"));
  try {
    await Bun.$`mkdir -p ${join(dir, "src")}`.quiet();
    await writeFile(join(dir, "foundry.toml"), CONFIG);
    for (const file of Object.keys(wanted)) await writeFile(join(dir, "src", file), await Bun.file(join(here, file)).text());
    await Bun.$`forge build --root ${dir} --offline`.quiet();
    const out: Record<string, { abi: unknown[]; bytecode: string; runtime: string }> = {};
    for (const [file, names] of Object.entries(wanted)) {
      for (const name of names) {
        const a = await Bun.file(join(dir, "out", file, `${name}.json`)).json();
        out[name] = { abi: a.abi, bytecode: a.bytecode.object, runtime: a.deployedBytecode.object };
      }
    }
    return out;
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

if (import.meta.main) {
  const out = await buildV4();
  await Bun.write(join(here, "artifacts.json"), `${JSON.stringify(out, null, 1)}\n`);
  for (const [name, a] of Object.entries(out)) console.log(name, (a.runtime.length - 2) / 2, "bytes");
}
