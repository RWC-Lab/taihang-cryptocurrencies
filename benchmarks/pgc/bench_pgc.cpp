/****************************************************************************
 * @file      bench_pgc.cpp
 * @brief     Benchmark suite for PGC confidential transactions.
 *
 * Setup and account construction are deliberately outside the timed regions.
 * Each measured operation uses the same valid public state and fresh proof
 * randomness where applicable. The benchmark reports cryptographic operation
 * costs only; ledger I/O, replay checks, and transaction ordering are outside
 * the PGC module.
 ****************************************************************************/

#include <openssl/obj_mac.h>

#include <chrono>
#include <cstdlib>
#include <iomanip>
#include <iostream>
#include <string>
#include <vector>

#include <taihang/cryptocurrency/pgc.hpp>

namespace {

using namespace taihang;
using Clock = std::chrono::steady_clock;

constexpr int kCurveId = NID_X9_62_prime256v1;
constexpr std::size_t kRangeBits = 32;
constexpr std::size_t kReceiverCount = 3;
constexpr std::size_t kDefaultIterations = 10;
constexpr std::size_t kDefaultWarmups = 1;

std::size_t parse_positive(const char* value, const char* name) {
    char* end = nullptr;
    const unsigned long long parsed = std::strtoull(value, &end, 10);
    if (*value == '\0' || *end != '\0' || parsed == 0) {
        std::cerr << name << " must be a positive integer\n";
        std::exit(EXIT_FAILURE);
    }
    return static_cast<std::size_t>(parsed);
}

template <typename Function>
double average_ms(std::size_t warmups, std::size_t iterations,
                  Function&& function) {
    for (std::size_t i = 0; i < warmups; ++i) function();
    const auto begin = Clock::now();
    for (std::size_t i = 0; i < iterations; ++i) function();
    return std::chrono::duration<double, std::milli>(Clock::now() - begin).count() /
           static_cast<double>(iterations);
}

void print_result(const char* label, double milliseconds) {
    std::cout << std::left << std::setw(34) << label
              << std::right << std::fixed << std::setprecision(3)
              << milliseconds << " ms/op\n";
}

} // namespace

int main(int argc, char** argv) {
    if (argc > 3) {
        std::cerr << "Usage: " << argv[0] << " [iterations] [warmups]\n";
        return EXIT_FAILURE;
    }
    const std::size_t iterations =
        argc > 1 ? parse_positive(argv[1], "iterations") : kDefaultIterations;
    const std::size_t warmups =
        argc > 2 ? parse_positive(argv[2], "warmups") : kDefaultWarmups;

    std::cout << "============================================================\n"
              << "                 Taihang PGC Benchmark\n"
              << "============================================================\n"
              << "Curve               : Secp256r1\n"
              << "Range bits          : " << kRangeBits << "\n"
              << "Recipients          : 1 and " << kReceiverCount << "\n"
              << "Warmup calls        : " << warmups << " per operation\n"
              << "Measured calls      : " << iterations << " per operation\n"
              << "============================================================\n";

    const auto [pp, supervisor] =
        taihang::cryptocurrency::pgc::setup_with_supervisor(kCurveId, kRangeBits, kReceiverCount);
    const ZnElement sender_balance(pp.encryption.ring_ctx, BigInt(1'000));
    const ZnElement one_to_one_amount(pp.encryption.ring_ctx, BigInt(17));
    const std::vector<ZnElement> multi_amounts{
        ZnElement(pp.encryption.ring_ctx, BigInt(3)),
        ZnElement(pp.encryption.ring_ctx, BigInt(5)),
        ZnElement(pp.encryption.ring_ctx, BigInt(7))};

    const double account_ms = average_ms(warmups, iterations, [&] {
        static std::size_t id = 0;
        (void)taihang::cryptocurrency::pgc::create_account(pp, "benchmark-" + std::to_string(id++),
                                  sender_balance);
    });
    print_result("Account creation", account_ms);

    const taihang::cryptocurrency::pgc::Account sender =
        taihang::cryptocurrency::pgc::create_account(pp, "sender", sender_balance);
    const taihang::cryptocurrency::pgc::Account receiver =
        taihang::cryptocurrency::pgc::create_account(
            pp, "receiver", pp.encryption.ring_ctx->get_zero());

    taihang::cryptocurrency::pgc::Transaction one_to_one;
    const double one_to_one_prove_ms = average_ms(warmups, iterations, [&] {
        one_to_one = taihang::cryptocurrency::pgc::create_transaction(
            pp, sender, receiver.public_key, one_to_one_amount);
    });
    print_result("1-to-1 transaction prove", one_to_one_prove_ms);

    // Verify the last proof once before timing repeated public verification.
    if (!taihang::cryptocurrency::pgc::verify_transaction(pp, one_to_one)) {
        std::cerr << "PGC 1-to-1 proof failed its pre-benchmark verification\n";
        return EXIT_FAILURE;
    }
    const double one_to_one_verify_ms = average_ms(warmups, iterations, [&] {
        if (!taihang::cryptocurrency::pgc::verify_transaction(pp, one_to_one))
            std::exit(EXIT_FAILURE);
    });
    print_result("1-to-1 transaction verify", one_to_one_verify_ms);

    const std::vector<pke::twisted_elgamal::PublicKey> receivers{
        taihang::cryptocurrency::pgc::create_account(
            pp, "receiver-1", pp.encryption.ring_ctx->get_zero()).public_key,
        taihang::cryptocurrency::pgc::create_account(
            pp, "receiver-2", pp.encryption.ring_ctx->get_zero()).public_key,
        taihang::cryptocurrency::pgc::create_account(
            pp, "receiver-3", pp.encryption.ring_ctx->get_zero()).public_key};
    taihang::cryptocurrency::pgc::MultiRecipientTransaction multi;
    const double multi_prove_ms = average_ms(warmups, iterations, [&] {
        multi = taihang::cryptocurrency::pgc::create_multi_recipient_transaction(
            pp, sender, receivers, multi_amounts);
    });
    print_result("1-to-3 transaction prove", multi_prove_ms);

    if (!taihang::cryptocurrency::pgc::verify_multi_recipient_transaction(pp, multi)) {
        std::cerr << "PGC 1-to-3 proof failed its pre-benchmark verification\n";
        return EXIT_FAILURE;
    }
    const double multi_verify_ms = average_ms(warmups, iterations, [&] {
        if (!taihang::cryptocurrency::pgc::verify_multi_recipient_transaction(pp, multi))
            std::exit(EXIT_FAILURE);
    });
    print_result("1-to-3 transaction verify", multi_verify_ms);

    std::cout << "============================================================\n";
    return 0;
}
