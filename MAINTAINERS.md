# Maintainers

This repository mirrors the replay engine in Sapper's private monorepo. A fix made here goes back to the monorepo, and a change there comes here, in the same release.

Synced from monorepo commit `a092cbe` (branch `release/train`, the Elysium release). Tag `v0.1.0` matches what Sapper runs on Robinhood Chain today.

| Here | Monorepo | Differences |
|---|---|---|
| `src/bundle.ts` | `services/src/core/bundle.ts` | none |
| `src/rules.ts` | `services/src/core/invariants.ts` | none |
| `src/probe.ts` | `services/src/core/probe.ts` | none |
| `src/packs.ts` | `services/src/core/packs.ts` | chain names inline instead of the chain table |
| `src/receipts.ts` | `services/src/core/receipts.ts` | without `hashText`, which only the services use |
| `src/replay.ts` | `services/src/lab/replay.ts` | none |
| `src/seed.ts`, `src/v4/` | `services/src/lab/seed.ts`, `services/src/lab/v4/` | none |
| `src/timelock.ts` | `services/src/lab/timelock.ts` | none |
| `src/hypercore.ts` | `services/src/lab/hypercore.ts` | without the disclosure label helpers |
| `src/anvil.ts` | `services/src/lab/anvil.ts` | no upstream gateway or history client; fork gas limits inline |
| `src/rubric.ts`, `src/commitment.ts` | `integrations/operator/src/replay/` | none |
| `scripts/build-v4.ts` | `services/scripts/build-v4.ts` | writes `src/v4/` |
| `test/`, `fixtures/` | `services/test/`, `services/fixtures/` | engine tests only |
| `src/cli.ts`, `examples/` | none | exist only here |

Imports, comments and test names are the only other differences: paths are local, nothing here imports private code, and comments in `src/` name nothing that exists only in the monorepo. `integrations/operator/src/replay/` in the monorepo is a second standalone copy of the same engine; keep the three in step.

Anything that changes a measurement changes result hashes, so it ships here and in the monorepo together, and Checkers update before the change goes live. Version 1 bundle hashes never change: `test/bundle.test.ts` pins them.

## Releasing

The owner of the `@sapper-agents` npm scope publishes each release:

```sh
bun install --frozen-lockfile && bun run fixtures && bun run typecheck && bun test
npm publish --access public
git tag -s v0.2.0 -m "replay engine for the elysium release: bundle version 2" && git push origin v0.2.0
```
