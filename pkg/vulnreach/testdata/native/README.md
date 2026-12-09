# Native (C and C++) fixture

`app/` is a C application that vendors lz4 1.9.3 under `third_party/lz4` and a zlib file under
`third_party/zlib`. `app.scan.json` is the SCANOSS scan result of it (`scan --format raw`): the two
copies by file match, and the advisories the scan lists for them. `cards/` holds the lz4 card
(CVE-2021-3520, sink `LZ4_decompress_generic` in `lib/lz4.c`); zlib has no card.

`programs/lz4cli.c` is part of the lz4 copy and calls the decoder from its own `main`: the copy is
a component, not project code, so that call never makes the project reach the flaw.
