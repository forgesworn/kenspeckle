# @forgesworn/kenspeckle

Protocol-neutral TypeScript library of pure functions for verified relationships across three social distances: `kin` (family), `kith` (mutually verified by ECDH bond and spoken words) and `ken` (one-way recognised keys). It covers the handshake, bond ceremony, ken trust-store, local presence discovery and invite flows. Needs: Node.js 22+ or a browser. Pure functions with no network and no storage of their own; works with Nostr keys. No money, no account. ESM only. It holds no storage, renders nothing and does no graph traversal; those are explicit non-goals. `nostr-tools` is a peer dependency.

## Build & Test

| Command | Purpose |
|---------|---------|
| `npm ci` | Install dependencies (also runs `prepare`, which builds) |
| `npm run build` | Compile with `tsc` to `dist/` |
| `npm test` | Run `vitest run` |
| `npm run typecheck` | `tsc --noEmit` |
| `npm run vectors:check` | Verify the frozen vector files |
| `npm run lint:package` | Package lint (publint and type-resolution checks) |
| `npm pack --dry-run` | Runs the `prepack` publishable-dependency guard |
| `npm run test:coverage` | Tests with coverage |

CI runs `npm ci`, `typecheck`, `build`, `vectors:check`, `test`, `lint:package` and `npm pack --dry-run` on Node 22 and 24. Releases are published by the `release` workflow, not from a workstation.

## Structure

```
src/        bond, handshake, ken, discovery, invite, companion-rail, grant-envelope, backup, model, types, validate (each with a .test.ts), index.ts
vectors/    frozen JSON vectors (bond, handshake, invite, companion-rail)
scripts/    check-vectors, check-publishable-deps, lint-package, gen-invite-escape-vectors
```

## Conventions

- British English in prose and comments.
- Pure functions and plain data. No storage, no I/O except where a caller passes in `fetch`.
- Subpath exports (`/bond`, `/ken`, `/discovery`, `/handshake`, `/invite`, `/companion-rail`) map to files in `src/`; add one to `exports` in `package.json` when adding a module.
- Every dependency must resolve from the npm registry. `check:publishable-deps` refuses git, file or http(s) specs.
- Tests sit beside sources as `*.test.ts`.

## Key Files

| File | Purpose |
|------|---------|
| `PROTOCOL.md` | Wire protocol description |
| `SECURITY.md` | Honest scope and threat limits |
| `src/bond.ts` | Byte-exact ECDH bond secret, directional spoken words |
| `src/ken.ts` | NIP-05 pinning, live key-control challenge |
| `src/discovery.ts` | Local contact test against a signed presence filter |
| `vectors/*.json` | Frozen cross-implementation vectors |

## Common Pitfalls

- The wire protocol keeps the historical `kindred` naming, frozen: `'kindred:bond'`, `'kindred:members:'`, kinds 30444 and 30445, and the `KINDRED_*`, `KindredEntry` and `KindredTier` identifiers. Renaming them changes every deployed bond word and filter.
- Vectors in `vectors/` are frozen. Do not edit expected values to make tests pass.
- `KenProvenance['source']` is a frozen union: adding a value makes older validators reject whole entries. Optional fields are safe; new enum values are not.
- `attributeSignature` is replayable. Live control needs `verifyKeyControl` with a fresh nonce.
- NIP-05 is trust on first use, not key continuity. Key changes are propose-only.
- Private annotations (`groupId`, `label`, `note`, `blocked`) must never be serialised onto a wire.
- `discoverPresent` throws on mixed-owner input by design (anti-correlation). `parseFilterPublication` requires `opts` (`namespace`, `serverId`).
- Never log or persist `sharedSecret` in clear.
- `nostr-tools` is a peer dependency pinned by range; do not move it into `dependencies`.
