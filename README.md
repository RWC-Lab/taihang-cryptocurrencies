# Taihang Cryptocurrencies

A C++20 collection of cryptocurrency protocol constructions built on
Taihang Core and Taihang Primitives. The current module is **PGC**.
**Anonymous PGC is planned but not implemented.**

## Modules

| Module | Status | Namespace | CMake target |
| --- | --- | --- | --- |
| PGC | Implemented | `taihang::cryptocurrency::pgc` | `taihang::pgc` |
| Anonymous PGC | Planned | `taihang::cryptocurrency::anonymous_pgc` (planned) | Not yet provided |

PGC implements confidential one-recipient and multi-recipient transfers,
account operations, supervision, and open/rate/limit policy proofs. It composes
twisted ElGamal encryption and zero-knowledge proofs from Taihang Primitives.
Replay protection, transaction ordering, and ledger consensus are outside this
module. This repository is a protocol library, not a complete blockchain node.

## Layout

```text
taihang-cryptocurrencies/
├── include/taihang/cryptocurrency/pgc.hpp
├── source/pgc/pgc.cpp
├── tests/pgc/test_pgc.cpp
├── benchmarks/pgc/bench_pgc.cpp
└── docs/extraction.md
```

Future anonymous PGC will expose `include/taihang/cryptocurrency/anonymous_pgc.hpp`,
with sibling `anonymous_pgc/` directories under source, tests, and benchmarks.
No placeholder implementation or empty directories are created now. Common
construction-specific helpers can be extracted when actual sharing emerges;
general encryption and proof primitives remain in Taihang Primitives.

## Dependencies and build

Requirements: CMake 3.21+, a C++20 compiler, OpenSSL, OpenMP, and xxHash.
GoogleTest is required when tests are enabled. Use the companion
`taihang-primitives` checkout that exports `taihang::primitives`.
The default local layout is:

```text
parent-directory/
├── taihang-core/
├── taihang-primitives/
└── taihang-cryptocurrencies/
```

From this repository:

```sh
cmake -S . -B build
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

`TAIHANG_CRYPTOCURRENCIES_BUILD_TESTS` and
`TAIHANG_CRYPTOCURRENCIES_BUILD_BENCHMARKS` default to ON for standalone builds
and OFF when embedded. Dependency tests and benchmarks default to OFF.
Set `TAIHANG_PRIMITIVES_DIR` and `TAIHANG_CORE_DIR` to override checkout paths.
Existing `taihang::primitives` and core targets are reused. Installed-package
consumption is not implemented yet.

For benchmark measurements:

```sh
cmake -S . -B build-release -DCMAKE_BUILD_TYPE=Release \
  -DTAIHANG_CRYPTOCURRENCIES_BUILD_TESTS=OFF
cmake --build build-release --parallel
./build-release/bench_pgc 10 1
```

The benchmark accepts iteration and warm-up counts, and measures account
creation plus transaction proving and verification. It does not measure a ledger.

## Use from CMake and C++

```cmake
add_subdirectory(path/to/taihang-cryptocurrencies)
target_link_libraries(my_target PRIVATE taihang::pgc)
# Alternatively link taihang::cryptocurrencies for all implemented modules.
```

```cpp
#include <taihang/cryptocurrency/pgc.hpp>
namespace pgc = taihang::cryptocurrency::pgc;
```

Consumers migrating from `taihang-applications` should update the source-tree
path and replace `taihang_applications` with `taihang::pgc` (or the umbrella target).
The `<taihang/cryptocurrency/pgc.hpp>` include and PGC namespace are unchanged.

## Scope and provenance

This extraction preserves the existing PGC algorithm and API behavior. The
inherited tests cover setup/account creation, single-recipient transfers and
serialization, and multi-recipient transfers; they are not exhaustive coverage
of every public API. No new security claim or audit is implied by the extraction.

See [the extraction record](docs/extraction.md) for original paths and checksums.
The project follows the Taihang family MIT license; see [LICENSE](LICENSE).
