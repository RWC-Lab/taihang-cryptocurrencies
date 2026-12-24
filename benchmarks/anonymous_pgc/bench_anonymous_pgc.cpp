/****************************************************************************
 * @file      bench_anonymous_pgc.cpp
 * @brief     Benchmark suite for Anonymous PGC confidential transactions.
 *
 * Setup and account construction are outside the timed regions.
 * Transaction generation and verification are measured
 * both for a given anonymity set and for one sampled from the ledger.
 * The two versions use the same ledger, sender and payment amounts.
 * Applying a transaction includes verification and excludes copying the ledger.
 ****************************************************************************/

#include <omp.h>
#include <openssl/obj_mac.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#include <taihang/common/config.hpp>
#include <taihang/cryptocurrency/anonymous_pgc.hpp>

namespace {

using namespace taihang;
namespace apgc = cryptocurrency::anonymous_pgc;
using Clock = std::chrono::steady_clock;
using Milliseconds = std::chrono::duration<double, std::milli>;

constexpr int kCurveId = NID_X9_62_prime256v1;
constexpr std::array<std::pair<std::size_t, std::size_t>, 17> kConfigurations = {{
    {16, 1}, {16, 4}, {16, 8},
    {32, 1}, {32, 4}, {32, 8},
    {64, 1}, {64, 4}, {64, 8},
    {256, 1}, {256, 2}, {256, 4}, {256, 8},
    {256, 16}, {256, 32}, {256, 64}, {256, 128}
}};

struct Elements {
    std::size_t points = 0;
    std::size_t scalars = 0;
    std::size_t counts = 0;

    void add(std::size_t group, std::size_t field, std::size_t lengths = 0) {
        points += group;
        scalars += field;
        counts += lengths;
    }

    void ipa(const zkp::range_proofs::inner_product::Proof& proof) {
        add(proof.left.size() + proof.right.size(), 2, 1);
    }

    void range(const zkp::range_proofs::aggregate_range::Proof& proof) {
        add(4, 3);
        ipa(proof.inner_product);
    }

    void range(const zkp::range_proofs::bulletproof_plus_plus::Proof& proof) {
        const auto& norm = proof.norm;
        add(4 + norm.x.size() + norm.r.size(), norm.l.size() + norm.n.size());
    }

    // A single Bulletproofs++ argument contains both digit decompositions.
    void positive(const auto& proof) {
        range(proof.range);
        if constexpr (requires { proof.shifted; }) {
            range(proof.shifted.value());
        }
    }

    void evaluation(const zkp::nizk::homomorphism_evaluation::Proof& proof) {
        const auto& eq = proof.equality_proof;
        add(2 + eq.left_g.size() + eq.right_g.size() + eq.left_p.size() + eq.right_p.size(),
            2, 1);
    }
};

// Count the points, scalars, and length fields separately
// so the same check applies to compressed and uncompressed points.
Elements count_elements(const auto& proof) {
    Elements result;
    result.add(2, 1); // Commitment P and the discrete-log proof for the sum.
    result.evaluation(proof.balance.well_formedness.evaluation);

    // The proof of zero openings contributes A, S, T1, T2, E and four scalar responses
    // before its inner-product proof.
    result.add(5, 4);
    result.ipa(proof.zero.inner_product);

    const auto& sender = proof.solvent.sender;
    result.add(4, 1); // S, P, V, A_x, and f.
    result.add(3, 3);
    result.ipa(sender.binary.inner_product);
    result.add(sender.representation.left.size() + sender.representation.right.size(), 1, 1);
    result.evaluation(sender.homomorphism);
    result.range(sender.range);

    // S was counted with the sender proof. The debit proof has only the commitment B,
    // the three bit commitments and the two correction lists before its range proof.
    const auto& debit = proof.solvent.debit;
    result.add(4 + debit.c_c.size() + debit.c_s.size(), debit.linear_binary.f.size() + 3, 1);
    result.positive(debit);

    // At t = 1 no receiver proof is transmitted.
    // For t > 1 count both bit proofs of the selection before adding the range argument.
    if (proof.positive) {
        const auto& subset = proof.positive->subset;
        result.add(5 + subset.c_c.size() + subset.c_p.size(),
                   subset.linear_binary.f.size() + 3, 2);
        result.add(3, 3);
        result.ipa(subset.logarithmic_binary.inner_product);
        result.positive(*proof.positive);
    }
    return result;
}

struct Workload {
    dlog::BSGSSolver solver;
    apgc::Account sender;
    std::vector<apgc::LedgerEntry> ledger;
    std::vector<BigInt> amounts;
    std::vector<std::size_t> indices;
    std::vector<ECPoint> receivers;
};

Workload make_workload(const auto& pp, std::size_t ledger_size) {
    const auto n = pp.participant_count;
    const auto t = pp.receiver_count;
    if (ledger_size < n) {
        throw std::invalid_argument("the ledger must contain at least n accounts");
    }
    const auto& enc = pp.encryption;
    // Pay two coins per receiver whenever the total fits in the message interval.
    const auto limit = std::uint64_t{1} << enc.msg_len_bits;
    const std::uint64_t credit = t < limit / 2 ? 2 : 1;
    const BigInt initial(std::min(limit - 1, std::max<std::uint64_t>(1024, credit * t)));
    Workload workload{apgc::make_balance_solver(pp), apgc::create_account(pp, "sender", initial),
                      {}, std::vector<BigInt>(t, BigInt(credit)), {}, {}};
    workload.ledger.reserve(ledger_size);
    workload.ledger.push_back(apgc::ledger_entry(workload.sender));
    for (std::size_t j = 1; j < ledger_size; ++j) {
        const auto wallet = apgc::create_account(pp, std::to_string(j), kBigIntZero);
        workload.ledger.push_back(apgc::ledger_entry(wallet));
    }
    for (std::size_t i = 1; i <= t; ++i) {
        workload.indices.push_back(i);
        workload.receivers.push_back(workload.ledger[i].public_key);
    }
    return workload;
}

void run(const auto& pp, const Workload& workload, std::size_t iterations,
         std::size_t warmups, std::string_view protocol) {
    const auto n = pp.participant_count;
    const auto t = pp.receiver_count;
    const auto& enc = pp.encryption;
    const auto& [solver, sender, ledger, amounts, indices, receivers] = workload;
    const std::vector<apgc::Participant> ordered(ledger.data(), ledger.data() + n);

    double create_ms = 0;
    double verify_ms = 0;
    double sampled_create_ms = 0;
    double sampled_verify_ms = 0;
    double apply_ms = 0;
    auto tx = apgc::initialize_transaction(pp);

    // The first two measurements use just the n accounts in the anonymity set.
    // Sampling and application use the entire ledger.
    auto measure = [&](bool record) {
        const auto start = Clock::now();
        tx = apgc::create_transaction(pp, sender, amounts, ordered, 0, indices, solver);
        const auto generated = Clock::now();
        if (!apgc::verify_transaction(pp, tx, ordered)) {
            throw std::runtime_error("transaction verification failed");
        }
        const auto verified = Clock::now();
        const auto sampled = apgc::create_transaction(
            pp, sender, receivers, amounts, ledger, solver);
        const auto selected = Clock::now();
        if (!apgc::verify_transaction(pp, sampled, ledger)) {
            throw std::runtime_error("sampled transaction verification failed");
        }
        const auto sampled_verified = Clock::now();

        // Each application starts from the same encrypted balances.
        auto updated = ledger;

        // Copy the ledger before starting the clock.
        // Application includes verification and the homomorphic update of the selected balances.
        const auto applying = Clock::now();
        if (!apgc::apply_transaction(pp, sampled, updated)) {
            throw std::runtime_error("sampled transaction application failed");
        }
        const auto applied = Clock::now();
        if (record) {
            create_ms += Milliseconds(generated - start).count();
            verify_ms += Milliseconds(verified - generated).count();
            sampled_create_ms += Milliseconds(selected - verified).count();
            sampled_verify_ms += Milliseconds(sampled_verified - selected).count();
            apply_ms += Milliseconds(applied - applying).count();
        }
    };
    for (std::size_t i = 0; i < warmups; ++i) {
        measure(false);
    }
    for (std::size_t i = 0; i < iterations; ++i) {
        measure(true);
    }

    // The transaction header consists of "APGC" and one version byte.
    // The counts n and t occupy eight bytes each.
    // Each account contributes its public key and the two points of its transfer ciphertext.
    std::ostringstream proof, transaction;
    proof << tx.proof;
    transaction << tx;
    const auto elements = count_elements(tx.proof);
    const auto point_bytes = enc.group_ctx->get_point_byte_len();
    const auto field_bytes = enc.ring_ctx->element_byte_len;

    // Separate the point and scalar encodings from the length fields of the nested proofs.
    // The outer header and counts are included only in tx_bytes.
    const auto payload = elements.points * point_bytes + elements.scalars * field_bytes;
    const auto framing = elements.counts * sizeof(std::uint64_t);
    const auto proof_bytes = proof.view().size();
    const auto tx_bytes = transaction.view().size();
    auto decoded = apgc::initialize_transaction(pp);
    if (!proof || !transaction || payload + framing != proof_bytes ||
        tx_bytes != 21 + 3 * n * point_bytes + proof_bytes ||
        !apgc::decode_transaction(pp, transaction.view(), decoded) ||
        !apgc::verify_transaction(pp, decoded, ledger)) {
        throw std::runtime_error("anonymous PGC encoding or element count mismatch");
    }
    const auto samples = static_cast<double>(iterations);
    if (!protocol.empty()) {
        std::cout << protocol << ',' << enc.msg_len_bits << ',';
    }
    std::cout << n << ',' << t << ',' << config::thread_num << ','
              << create_ms / samples << ',' << verify_ms / samples << ','
              << elements.points << ',' << elements.scalars << ',' << payload << ','
              << framing << ',' << proof_bytes << ',' << tx_bytes << ',' << ledger.size() << ','
              << sampled_create_ms / samples << ',' << sampled_verify_ms / samples << ','
              << apply_ms / samples << ','
              << elements.points + 3 * n << ',' << elements.scalars << ",PASS" << std::endl;
}

std::size_t number(std::string_view text, bool allow_zero = false) {
    std::size_t result = 0;
    const auto end = text.data() + text.size();
    const auto parsed = std::from_chars(text.data(), end, result);
    if (parsed.ec != std::errc{} || parsed.ptr != end || (!allow_zero && result == 0)) {
        throw std::invalid_argument("invalid benchmark argument");
    }
    return result;
}

} // namespace

int main(int argc, char** argv) {
    try {
        // Keep the original positional arguments and CSV columns for existing scripts.
        bool original = true;
        bool plus = false;
        std::size_t bits = 32;
        int first = 1;
        if (first < argc && std::string_view(argv[first]) == "--bp-plus-plus") {
            original = false;
            plus = true;
            ++first;
        } else if (first < argc && std::string_view(argv[first]) == "--both") {
            plus = true;
            ++first;
        }
        if (first + 1 < argc && std::string_view(argv[first]) == "--bits") {
            bits = number(argv[first + 1]);
            first += 2;
        }
        const int count = argc - first;
        if (count == 3 || count > 6) {
            throw std::invalid_argument("Usage: bench_anonymous_pgc [--bp-plus-plus|--both] "
                "[--bits 8|16|32] [iterations] [warmups] [n t [threads [ledger_size]]]");
        }
        const auto iterations = count > 0 ? number(argv[first]) : 1;
        const auto warmups = count > 1 ? number(argv[first + 1], true) : 0;
        const auto threads = count > 4 ? number(argv[first + 4]) : 1;
        if (threads > static_cast<std::size_t>(omp_get_num_procs())) {
            throw std::invalid_argument("thread count exceeds available processors");
        }
        config::thread_num = static_cast<int>(threads);
        omp_set_dynamic(0);
        omp_set_num_threads(config::thread_num);
        if (first > 1) {
            std::cout << "protocol,bits,";
        }
        std::cout << std::fixed << std::setprecision(3)
                  << "n,t,threads,create_ms,verify_ms,points,scalars,element_bytes,"
                     "proof_framing_bytes,proof_bytes,tx_bytes,ledger_size,sampled_create_ms,"
                     "sampled_verify_ms,apply_ms,tx_points,tx_scalars,result\n";

        const auto measure = [&](std::size_t n, std::size_t t, std::size_t ledger_size) {
            if (!original) {
                const auto pp = apgc::setup_bp_plus_plus(kCurveId, n, t, bits);
                run(pp, make_workload(pp, ledger_size), iterations, warmups, "BP++");
                return;
            }
            const auto pp = apgc::setup(kCurveId, n, t, bits);
            const auto workload = make_workload(pp, ledger_size);
            run(pp, workload, iterations, warmups, first > 1 ? "BP" : "");
            if (plus) {
                // Use the same keys, balances and payment amounts for the two versions.
                // Each transaction still uses fresh encryption and proof randomness.
                const auto bpp = apgc::setup_bp_plus_plus(pp, n, t);
                run(bpp, workload, iterations, warmups, "BP++");
            }
        };
        if (count >= 4) {
            const auto n = number(argv[first + 2]);
            measure(n, number(argv[first + 3]), count > 5 ? number(argv[first + 5]) : n);
        } else {
            for (const auto& [n, t] : kConfigurations) {
                measure(n, t, n);
            }
        }
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
    return 0;
}
