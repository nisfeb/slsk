# slsk

A Soulseek client for Urbit, in pure Hoon, over the `%mach` TCP vane —
packaged as a **grubbery** app (`code/`), forked from
[mopfel-winrux/slsk](https://github.com/mopfel-winrux/slsk).

Search, download, share, browse users, private chat, rooms, wishlist, and
the distributed search tree. `%mach` cannot listen, so every peer
connection is one the ship opens; a peer who also cannot accept
connections is out of reach.

## Grubbery desk (`code/`)

- `code/nex/slsk/app.hoon`: the grubbery nexus (`/main.sig` engine fiber,
  `/web.sig` HTTP binder at `/apps/slsk`, `/requests/<id>` handlers,
  `/downloads/` and `/shares/` mirrored as ball MIME grubs, `/state.slsk-state`
  persisted state).
- `code/nex/slsk/index.html`: the web UI served at `/apps/slsk`.
- `code/lib/slsk-types.hoon`: protocol and engine types.
- `code/lib/slsk.hoon`: Soulseek wire format.
- `code/lib/slsk-engine.hoon`: pure state machine and JSON API (unit-tested
  offline via `hoon-test-kit`).
- `code/lib/slsk-md5.hoon`: RFC 1321 MD5.
- `code/lib/slsk-zlib.hoon`: resumable RFC 1950 inflate and store.
- `code/lib/slsk-unzip.hoon`, `code/lib/slsk-inflate-wasm.hoon`: optional
  urwasm inflate using grubbery's `wasm-lia`.
- `code/mar/`: `slsk-state`, `slsk/req`, `slsk/res`.
- `code/bill.json`, `code/tile.json`, `code/version.json`, `code/icon.svg`:
  grubbery desk manifest and home launcher tile.

## Needs

- A runtime and kernel with `%mach` (`urbit/vere#1149` and `urbit/urbit#7437`,
  UIP-91).
- A grubbery kernel with the `/sys/mach` service (`feat/sys-mach`).
- Grant `slsk`'s permissions (`/sys/bowl.sig`, `/sys/eyre/`, `/sys/behn/`,
  `/sys/iris/`, `/sys/mach/`) at `/apps/grubbery/permits`, then reload `slsk`.

## Testing and development

See [TESTING.md](TESTING.md) for offline unit tests (`scripts/offline-tests.sh`),
the `slsk` fleet set (`~dur`, port `8152`), and `scripts/dev-deploy.py`.

The original Gall desk from upstream remains under `desk/` for reference.
