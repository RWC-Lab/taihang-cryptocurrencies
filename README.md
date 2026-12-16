# Taihang Cryptocurrencies

A C++20 collection of cryptocurrency protocol constructions built on
Taihang Core and Taihang Primitives. The current modules are **PGC** and
**Anonymous PGC**.

## Modules

| Module | Status | Namespace | CMake target |
| --- | --- | --- | --- |
| PGC | Implemented | `taihang::cryptocurrency::pgc` | `taihang::pgc` |
| Anonymous PGC | Implemented | `taihang::cryptocurrency::anonymous_pgc` | `taihang::anonymous_pgc` |

PGC implements confidential one-recipient and multi-recipient transfers,
account operations, supervision, and open/rate/limit policy proofs. It composes
twisted ElGamal encryption and zero-knowledge proofs from Taihang Primitives.

Anonymous PGC implements privacy-preserving one-sender and multi-receivers transfers,
The transaction discloses the anonymity set and the number of receivers.
The legality proof establishes balance, decoy integrity, receiver validity, and sender solvency 
without revealing the sender, the receivers, or the transfer amounts.

## Layout

```text
taihang-cryptocurrencies/
├── include/taihang/cryptocurrency/pgc.hpp
├── include/taihang/cryptocurrency/anonymous_pgc.hpp
├── source/pgc/pgc.cpp
├── source/anonymous_pgc/anonymous_pgc.cpp
├── tests/pgc/test_pgc.cpp
├── tests/anonymous_pgc/test_anonymous_pgc.cpp
├── benchmarks/pgc/bench_pgc.cpp
├── benchmarks/anonymous_pgc/bench_anonymous_pgc.cpp
└── docs/extraction.md
```

## Dependencies and build

Requirements: CMake 3.21+, a C++20 compiler, OpenSSL, OpenMP, and xxHash.
GoogleTest is required when tests are enabled. Use the companion
`taihang-primitives` checkout that exports `taihang::primitives` and includes
the k-out-of-n proofs and the proof of well-formedness for twisted-ElGamal
ciphertexts.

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
./build-release/bench_anonymous_pgc 1 0 64 8 1 256
```

Both benchmarks accept iteration and warm-up counts. The PGC benchmark
measures account creation and transaction proving and verification.

The Anonymous PGC benchmark also accepts the anonymity set size, number of
receivers, thread count, and ledger size. It measures transaction generation
and verification both for a given anonymity set and for an anonymity set
sampled from the ledger. The time to apply a transaction includes verification.

## Use from CMake and C++

```cmake
add_subdirectory(path/to/taihang-cryptocurrencies)
target_link_libraries(my_target PRIVATE taihang::pgc)
# Use taihang::anonymous_pgc for Anonymous PGC.
# Alternatively link taihang::cryptocurrencies for all implemented modules.
```

```cpp
#include <taihang/cryptocurrency/pgc.hpp>
#include <taihang/cryptocurrency/anonymous_pgc.hpp>

namespace pgc = taihang::cryptocurrency::pgc;
namespace apgc = taihang::cryptocurrency::anonymous_pgc;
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
