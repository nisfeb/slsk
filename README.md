# slsk

A Soulseek client for Urbit, in pure Hoon, running as a grubbery app over the `%mach` TCP vane. Forked from [mopfel-winrux/slsk](https://github.com/mopfel-winrux/slsk).

Supports search, downloads, file sharing, user share browsing, private chat, rooms, wishlists, and the distributed search tree. Because `%mach` only opens outbound connections, a peer who also cannot accept inbound connections is out of reach.

## Needs

- A runtime and kernel with `%mach` (`urbit/vere#1149` and `urbit/urbit#7437`, UIP-91).
- A grubbery kernel with the `/sys/mach` service (`nisfeb/grubbery` branch `feat/sys-mach`).
- Optional: the runtime's `urwasm` jet for fast share list and search reply inflate. Without it, `slsk` falls back to pure Hoon inflate.

## Install

Deploy `code/` as a grubbery desk. See [TESTING.md](TESTING.md) for `scripts/dev-deploy.py` on a dev ship, or add the desk in `/apps/grubbery`.

Grant `slsk`'s permissions at `/apps/grubbery/permits`, then reload `slsk`:

- `/sys/bowl.sig`
- `/sys/eyre/`
- `/sys/behn/`
- `/sys/iris/`
- `/sys/mach/`

Open `/apps/slsk` on the ship's web interface, or click the `slsk` tile on the grubbery home launcher. Choose one of two login options:

- **Log in as my ship**: uses the ship's `@p` as the Soulseek username, shortened with `cite:title` when over 30 characters. The password is derived from the ship and a persisted seed stored in `/state.slsk-state`, and the account is created on first login.
- **Existing account**: enter a Soulseek username, password, server host, and port. A username that has never been used is registered on login.

The Soulseek server has no password reset.

## Layout

### Grubbery desk (`code/`)

- `code/nex/slsk/app.hoon`: the grubbery nexus. Its ball tree holds `/main.sig` for the engine fiber, `/web.sig` for the `/apps/slsk` HTTP binder, `/requests/<id>` for per-request handlers, `/state.slsk-state` for persisted state, `/downloads/` and `/shares/` for mirrored files, and `weir.json` for permissions.
- `code/nex/slsk/index.html`: web UI served at `/apps/slsk`.
- `code/lib/slsk-types.hoon`: protocol and state types.
- `code/lib/slsk.hoon`: Soulseek wire protocol encoder and decoder.
- `code/lib/slsk-engine.hoon`: pure state machine and JSON API.
- `code/lib/slsk-md5.hoon`: RFC 1321 MD5 implementation.
- `code/lib/slsk-zlib.hoon`: resumable RFC 1950 inflate and stored-block encoder.
- `code/lib/slsk-unzip.hoon` and `code/lib/slsk-inflate-wasm.hoon`: optional `urwasm` inflate using grubbery's `wasm-lia`. `tools/wasm/build.sh` compiles `tools/wasm/inflate.c` into `code/lib/slsk-inflate-wasm.hoon`.
- `code/mar/`: typed marks for `slsk-state`, `slsk/req`, and `slsk/res`.
- `code/bill.json`, `code/tile.json`, `code/version.json`, and `code/icon.svg`: grubbery desk manifest and home launcher tile.

### Scripts, tests, and tools

- `scripts/dev-deploy.py`: mirrors `code/` into `/slsk-dev/code` on a fake ship, stamps `version.json`, approves permits, and waits for reload.
- `scripts/permit.py` and `scripts/kernel.py`: helpers for managing grubbery weir permits and desk paths.
- `scripts/offline-tests.sh` and `scripts/hoon-test-kit/`: offline `vere eval` test runner and vendored on-ship test and mutation harness.
- `tests/`: unit and fuzz suites for `slsk-md5`, `slsk-zlib`, `slsk`, and `slsk-engine`.
- `tools/wasm/`: C source and build script for `code/lib/slsk-inflate-wasm.hoon`.
- `tools/ui.sh`: CLI wrapper for `/apps/slsk/state` and `/apps/slsk/cmd`.
- `tools/peer.py` and `tools/fake_parent.py`: `aioslsk` interop peer and distributed search tree test parent.

## HTTP endpoints

- `GET /apps/slsk`: web UI. Redirects unauthenticated requests to `/~/login?redirect=/apps/slsk`.
- `GET /apps/slsk/state`: JSON state snapshot. Accepts optional `search`, `browse`, and `dir` query parameters.
- `GET /apps/slsk/file?user=...&pid=...`: download a completed file by user and `@ux`-encoded path.
- `POST /apps/slsk/share?name=...`: upload raw file bytes to share under `name`.
- `POST /apps/slsk/cmd`: send a JSON command to the engine. Supported `cmd` values are `login`, `logout`, `login-ship`, `search`, `forget`, `download`, `unshare`, `reshare`, `say`, `browse`, `join`, `leave`, `say-room`, `rooms`, `wish`, `unwish`, `rate`, and `wasm`.

## Limits

- The Soulseek password is stored in `/state.slsk-state` and sent to the server in the clear, as the protocol requires.
- Shared and downloaded files are stored in `/state.slsk-state` and mirrored as MIME grubs under `/shares/` and `/downloads/` in the app's ball directory.
- Uploads are paced at a configurable fixed byte rate via the `rate` command, because `%mach` does not report send-queue drain.

## Testing and development

See [TESTING.md](TESTING.md) for offline unit tests, on-ship tests, mutation testing, the `slsk` fleet set, and `scripts/dev-deploy.py`.
