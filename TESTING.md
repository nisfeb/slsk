# Testing slsk

`slsk` is tested offline through `hoon-test-kit` using `vere eval`, and on the `slsk` fleet set. The fleet ship `~dur` listens on HTTP `8152` and is built from the `hoon-development` dev platform on the `mach` kernel with grubbery `/sys/mach`.

| | |
|---|---|
| set | `slsk` (`slsk  mach  8152  dur` in `hoon-development/fleet/sets.conf`) |
| ship | `~dur`, HTTP `8152`, pier `~/fleet/piers/dur`, dojo in tmux `fleet:dur` |
| runtime | `mach`: `~/software/vere-bm-mach-linux-x86_64` and `~/software/mach.pill` from `urbit/vere#1149` and `urbit/urbit#7437` |
| grubbery | `feat/sys-mach` at `~/software/personal/grubbery-wt-mach`, adding the `/sys/mach` service |
| slsk | `code/` as a grubbery dev desk at `/apps/shell/desks/slsk.desk`, following `/slsk-dev/code` in the ball, weir approved |
| test desk | `%slsk-test` on `~dur`, mounted and set up for `hoon-test.sh` and `hoon-mutate.py` |
| snapshots | `bare`, `golden` (platform and grubbery `/sys/mach`), and `compiled` (`slsk` installed, approved, `%slsk-test` set up) |

```sh
F=~/software/personal/hoon-development/fleet/fleet
export FLEET_WHO=<you>
```

## Reset, start, stop

```sh
$F reset slsk compiled   # back to slsk installed and approved
$F up slsk               # start ~dur as it was
$F down slsk             # stop it when done
```

Get an authenticated session cookie for scripts:

```sh
scripts/hoon-test-kit/ship-cookie.sh ~/fleet/piers/dur http://localhost:8152 /tmp/dur.jar
```

## Offline tests

Runs all 20 unit and fuzz tests across `slsk-md5`, `slsk-zlib`, `slsk`, and `slsk-engine` in `vere eval` without a running ship:

```sh
scripts/offline-tests.sh              # all 4 suites, ~7 s
scripts/offline-tests.sh slsk-engine  # one suite
```

## On-ship tests and mutation testing

```sh
VERE=~/software/vere-bm-mach-linux-x86_64 scripts/hoon-test-kit/hoon-test.sh ~/fleet/piers/dur
DOJO_PANE=fleet:dur VERE=~/software/vere-bm-mach-linux-x86_64 MUTANT_T=20 python3 scripts/hoon-test-kit/hoon-mutate.py ~/fleet/piers/dur
```

## Redeploying `code/`

```sh
scripts/dev-deploy.py http://localhost:8152 /tmp/dur.jar --approve --wait
```

On first deploy on a fresh `golden` ship, pass `--add --approve --wait`.

## Inspecting the grubbery ball

With a session cookie at `/tmp/dur.jar`, inspect `slsk` and `/sys/mach` state directly through the grubbery HTTP API:

- Check build and runtime errors: `GET /grubbery/api/bang/apps/shell/desks/slsk.desk/`
- Check fiber crash log: `GET /grubbery/api/peek/apps/shell/desks/slsk.desk/desk/data/slsk.slsk_app/rise.json`
- Check active TCP connections: `GET /grubbery/api/peek/sys/mach/main.mach-state`
- List mirrored downloads and shares: `/apps/shell/desks/slsk.desk/desk/data/slsk.slsk_app/downloads/` and `/apps/shell/desks/slsk.desk/desk/data/slsk.slsk_app/shares/`
