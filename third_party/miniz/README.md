# miniz (vendored)

Used for: decompressing gzip responses in the fetch API
(`src/w9x_gunzip.c`). Only the inflate (decompression) and CRC-32 code is
built, through `src/w9x_miniz.c` / `src/w9x_miniz.h`, which set
`MINIZ_NO_DEFLATE_APIS`, `MINIZ_NO_ARCHIVE_APIS`, `MINIZ_NO_STDIO`,
`MINIZ_NO_TIME` and `MINIZ_NO_ZLIB_COMPATIBLE_NAMES`.

| | |
|---|---|
| Project | https://github.com/richgel999/miniz |
| Version | 3.1.2 (release amalgamation; `MZ_VERSION` "11.3.2") |
| License | MIT (see `LICENSE`), compatible with Win9XTLS's GPL-3.0 |
| Files | `miniz.c`, `miniz.h`, `LICENSE`, unmodified from the release zip |

SHA-256 of the files as released:

```
e2c1aeb66eef9191d8c3feb164db2def2335a61d039bf04ed849f6b042433b30  miniz.c
b53b62ed122e559b8f679e3cb787a0b0035fe87a58f909da0e44931678f4e85f  miniz.h
0115478d567121238cf6cc1c0c361926cf07a49d9e4c9e66da97fac6a01646b3  LICENSE
```

To update: download the newest release zip from the releases page (miniz
asks projects to use those files, not a git checkout), replace the three
files, update this table and the checksums, then run every test, including
`make fuzz-smoke` (the gzip decoder is fuzzed).
