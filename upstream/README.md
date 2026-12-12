# Upstream build recipe

`qnx-ports/` holds build files for libiec61850 in the layout of github.com/qnx-ports/build-files (`ports/libiec61850/` and its workflow).
`qnx-ports/ports/libiec61850/patches/` holds copies of `patches/`; after a change to `patches/`, copy them again with `cp patches/*.patch upstream/qnx-ports/ports/libiec61850/patches/`.
