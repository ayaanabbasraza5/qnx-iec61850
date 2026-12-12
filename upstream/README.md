# Upstream drafts

Drafts for Syed Ayaan Abbas to review and send. Nothing here has been sent, posted or opened.

| File | What | Where it goes |
|---|---|---|
| `email-to-maintainers.md` | private email offering patches 0007 and 0008 and the open findings; no agreement signed or promised | info@libiec61850.com |
| `github-issue-vlan.md` | public issue for the VLAN priority/ID bug only (patch 0007); the memory-safety bug stays in the private email | github.com/mz-automation/libiec61850/issues |
| `qnx-ports/` | build files for qnx-ports/build-files in that repository's layout (`ports/libiec61850/`, workflow) and the pull request text (`PULL_REQUEST.md`) | a fork of github.com/qnx-ports/build-files |

`qnx-ports/ports/libiec61850/patches/` holds copies of `patches/` in this repository. After a
change to `patches/`, copy them again: `cp patches/*.patch upstream/qnx-ports/ports/libiec61850/patches/`.

Checked: the recipe builds the library and examples for x86_64 and aarch64le from a clean
v1.6.2.1 archive (`make all`, with the toolchain file of `ports/cJSON` copied in). Not checked:
`make install`, the workflow, and the README's test steps on a target.
