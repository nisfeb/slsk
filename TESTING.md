# Testing slsk on the fleet

`slsk` is tested offline through `hoon-test-kit` (`vere eval`) and on the
`slsk` fleet set (`~dur`, HTTP `8152`), built from the `hoon-development`
dev platform (`~/software/personal/hoon-development`) on the `mach` kernel
(`bm/mach` vere + pill) with grubbery `/sys/mach`.

| | |
|---|---|
| set | `slsk` (`slsk  mach  8152  dur` in `hoon-development/fleet/sets.conf`) |
| ship | `~dur`, HTTP `8152`, pier `~/fleet/piers/dur`, dojo in tmux `fleet:dur` |
| runtime | `mach` (`~/software/vere-bm-mach-linux-x86_64`, `~/software/mach.pill`, `bm/mach` PRs `urbit/vere#1149` + `urbit/urbit#7437`) |
| grubbery | `feat/sys-mach` (`~/software/personal/grubbery-wt-mach`, adds `/sys/mach` service) |
| slsk | `code/` as a dev desk at `/apps/shell/desks/slsk.desk`, following `/slsk-dev/code` in the ball, weir approved |
| test desk | `%slsk-test` on `~dur`, mounted and set up |
| snapshots | `bare`, `golden` (platform + grubbery `/sys/mach`), `compiled` (`slsk` installed, approved, `%slsk-test` set up) |

```sh
F=~/software/personal/hoon-development/fleet/fleet
U=~/software/personal/hoon-development/bridge/u
export FLEET_WHO=<you>
```

## Reset, start, stop

```sh
$F reset slsk compiled   # back to slsk installed and approved
$F up slsk               # start ~dur as it was
$F down slsk             # stop it (do this when done)
```

Log in for scripts (no dojo needed):

```sh
scripts/hoon-test-kit/ship-cookie.sh ~/fleet/piers/dur http://localhost:8152 /tmp/dur.jar
```

## Offline tests (no ship)

```sh
scripts/offline-tests.sh              # all 4 suites, ~10 s
scripts/offline-tests.sh slsk-engine  # one suite
```

## Ship tests

```sh
scripts/hoon-test-kit/hoon-test.sh ~/fleet/piers/dur
```

## Redeploying `code/`

```sh
scripts/dev-deploy.py http://localhost:8152 /tmp/dur.jar --approve --wait
```

On first deploy on a fresh golden ship, pass `--add --approve --wait`.
