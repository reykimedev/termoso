# Patched third-party modules

Copies of upstream modules with a security fix backported, wired in through
`replace` in `../go.mod`. Only the fix, a regression test and this note differ
from upstream (`cmd/`, `e2e/` and CI files are left out).

| Directory | Upstream | Fix |
|---|---|---|
| `pion-stun-v3` | github.com/pion/stun/v3 v3.1.0 (MIT) | GHSA-34rh-wp3j-6cxc: check the XOR-MAPPED-ADDRESS length before reading the family (`xoraddr.go`, test `xoraddr_short_test.go`) |
| `pion-stun-v2` | github.com/pion/stun/v2 v2.0.0 (MIT) | same |

Why a copy: upstream fixed this only in stun v3.1.5, which needs
pion/transport v4. NetBird (v0.83.2 and v0.84.0) still hands pion a
transport v3 network, so the newer release does not build here.

Remove a directory and its `replace` line once NetBird moves to a pion
release that has the fix.
