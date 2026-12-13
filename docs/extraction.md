# PGC extraction record

Extracted on December 13, 2026, from the local `taihang-applications` directory.
That directory was not a Git repository, so no Git history was available to
preserve. The source header identifies PGC as a Taihang translation of Kunlun's
ADCP construction. The prior local benchmark namespace correction is included.

The public header retains its original include path; only its header guard was
renamed. The implementation, tests, and benchmark were relocated without code changes.
The original `taihang::cryptocurrency::pgc` namespace and behavior are retained.

Original paths, destination paths, and SHA-256 checksums before relocation:

```json
[
  {
    "original_path": "include/taihang/cryptocurrency/pgc.hpp",
    "new_path": "include/taihang/cryptocurrency/pgc.hpp",
    "original_sha256": "1829c66f4d455d313a945addd9f93a7a6354bd2a917a4427af3897580b3644a9"
  },
  {
    "original_path": "source/cryptocurrency/pgc.cpp",
    "new_path": "source/pgc/pgc.cpp",
    "original_sha256": "3232f4f3bf8dc7a0414481420f662ce0b6bbf02c5b5449a907b3a3505c8e3e17"
  },
  {
    "original_path": "tests/test_pgc.cpp",
    "new_path": "tests/pgc/test_pgc.cpp",
    "original_sha256": "1807b9a2b403549ea02f9094dadb1bd5efe36d80312a7e5060b596d9700c9afb"
  },
  {
    "original_path": "benchmarks/bench_pgc.cpp",
    "new_path": "benchmarks/pgc/bench_pgc.cpp",
    "original_sha256": "514062c0a964131f8e302884692fcbee15bdcee7a99eb870bdffcd5c7fefe280"
  }
]
```
