# Keeping up with Termoso

Labterm is a hard fork of [Termoso](https://github.com/termoso/termoso). The
[Upstream release watch](../.github/workflows/upstream-release.yml) workflow checks
Termoso's latest release once a day. When it is newer than the tag below, it opens
one issue (label `upstream-release`) with links to the release notes and to the
changes since the tag below. Running it again for the same release does nothing.

After taking a release in (or deciding to skip it), change the tag below in the
same pull request and close the issue. The workflow reads this line:

upstream-tag: v0.12.1

The fork started from Termoso v0.12.1; the workspace version in `Cargo.toml` is
still that release's.
