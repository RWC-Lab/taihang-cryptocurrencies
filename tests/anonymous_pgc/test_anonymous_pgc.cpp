#include <gtest/gtest.h>

#include <openssl/obj_mac.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <locale>
#include <numeric>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <taihang/common/config.hpp>
#include <taihang/cryptocurrency/anonymous_pgc.hpp>

namespace {

using namespace taihang;
namespace apgc = cryptocurrency::anonymous_pgc;
namespace solvency = apgc::solvency;
namespace encryption = pke::twisted_elgamal;

constexpr int kCurve = NID_X9_62_prime256v1;

BigInt coins(std::uint64_t value) {
    return BigInt(value);
}

// Keep the private accounts separate from the public ledger.
// Applying a transaction changes the ledger, and each owner must refresh the local copy.
struct Wallets {
    apgc::PublicParameters pp;
    dlog::BSGSSolver solver;
    std::vector<apgc::Account> accounts;
    std::vector<apgc::LedgerEntry> ledger;

    Wallets(std::size_t n, std::size_t t, std::size_t bits, std::uint64_t initial = 100)
        : pp(apgc::setup(kCurve, n, t, bits)),
          solver(apgc::make_balance_solver(pp)) {
        for (std::size_t j = 0; j < n; ++j) {
            add(initial);
        }
    }

    void add(std::uint64_t initial) {
        const auto name = std::to_string(accounts.size());
        accounts.push_back(apgc::create_account(pp, name, coins(initial)));
        ledger.push_back(apgc::ledger_entry(accounts.back()));
    }

    void check_balances(const std::vector<std::uint64_t>& expected) {
        ASSERT_EQ(expected.size(), ledger.size());
        for (std::size_t j = 0; j < expected.size(); ++j) {
            apgc::refresh_account(pp, accounts[j], ledger[j], solver);
            EXPECT_EQ(accounts[j].amount, coins(expected[j]));
            EXPECT_EQ(apgc::reveal_balance(pp, accounts[j], solver), coins(expected[j]));
        }
    }
};

class AnonymousPGCTest : public ::testing::Test, protected Wallets {
protected:
    AnonymousPGCTest() : Wallets(4, 2, 8) {}

    // Account 0 pays 4 and 5 coins to accounts 2 and 3.
    // Position 1 is the only decoy, so the expected changes in ledger order are (-9, 0, 4, 5).
    apgc::Transaction create(std::string_view context = {}) const {
        return apgc::create_transaction(pp, accounts[0], {coins(4), coins(5)},
                                        ledger, 0, {2, 3}, solver, context);
    }
};

TEST_F(AnonymousPGCTest, AppliesOnPublicLedgerAndRefreshesOnlyAtOwner) {
    const auto tx = create("invoice");
    ASSERT_TRUE(apgc::verify_transaction(pp, tx, ledger, "invoice"));
    EXPECT_FALSE(apgc::verify_transaction(pp, tx, ledger, "different"));
    const auto previous = ledger;
    ASSERT_TRUE(apgc::apply_transaction(pp, tx, ledger, "invoice"));
    EXPECT_FALSE(apgc::verify_transaction(pp, tx, ledger, "invoice"));
    for (std::size_t j = 0; j < ledger.size(); ++j) {
        EXPECT_EQ(ledger[j].balance, previous[j].balance + tx.transfers[j]);
        EXPECT_EQ(accounts[j].balance, previous[j].balance);
    }
    check_balances({91, 100, 104, 105});
    EXPECT_TRUE(apgc::verify_transaction(pp, create(), ledger));
}

TEST_F(AnonymousPGCTest, VerifiesAcrossNumericLocalesAndBindsEmbeddedNullBytes) {
    struct GroupDigits : std::numpunct<char> {
        std::string do_grouping() const override { return "\1"; }
        char do_thousands_sep() const override { return '_'; }
    };
    const std::string memo("invoice\0with-binary-suffix", 26);
    const auto tx = create(memo);
    const auto previous = std::locale::global(std::locale(std::locale::classic(), new GroupDigits));
    struct Restore {
        std::locale locale;
        ~Restore() { std::locale::global(locale); }
    } restore{previous};
    EXPECT_TRUE(apgc::verify_transaction(pp, tx, ledger, memo));
    EXPECT_FALSE(apgc::verify_transaction(pp, tx, ledger, "invoice"));
}

TEST_F(AnonymousPGCTest, UsesAuthoritativeCiphertextDespiteStaleWallet) {
    // The first payment leaves 91 coins on the ledger.
    // Neither a cached zero nor a cached 255 should affect which payments are affordable.
    accounts[0].amount = coins(0);
    const auto first = create();
    ASSERT_TRUE(apgc::apply_transaction(pp, first, ledger));
    accounts[0].amount = coins(255);
    EXPECT_THROW(apgc::create_transaction(pp, accounts[0], {coins(90), coins(2)},
                 ledger, 0, {1, 3}, solver), std::invalid_argument);
    const auto second = create();
    EXPECT_TRUE(apgc::apply_transaction(pp, second, ledger));
    check_balances({82, 100, 108, 110});
}

TEST_F(AnonymousPGCTest, AllowsSpendingTheEntireBalance) {
    const auto tx = apgc::create_transaction(pp, accounts[0], {coins(99), coins(1)},
                                             ledger, 0, {2, 3}, solver);
    ASSERT_TRUE(apgc::apply_transaction(pp, tx, ledger));
    check_balances({0, 100, 199, 101});
    EXPECT_THROW(create(), std::invalid_argument);
}

TEST_F(AnonymousPGCTest, ValidatesWalletAndSolver) {
    auto wrong = accounts[0];
    wrong.secret_key = accounts[1].secret_key;
    EXPECT_THROW(apgc::reveal_balance(pp, wrong, solver), std::invalid_argument);
    EXPECT_THROW(apgc::refresh_account(pp, accounts[0], ledger[2], solver), std::invalid_argument);
    EXPECT_EQ(apgc::ledger_entry(accounts[0]), ledger[0]);
    dlog::BSGSSolver empty(*pp.encryption.group_ctx, pp.encryption.h, {8, 0, 1});
    EXPECT_THROW(apgc::reveal_balance(pp, accounts[0], empty), std::invalid_argument);
    auto other = solver;
    other.g = pp.encryption.g;
    EXPECT_THROW(apgc::reveal_balance(pp, accounts[0], other), std::invalid_argument);
}

TEST_F(AnonymousPGCTest, RejectsIncompleteAccountAndLedgerContexts) {
    auto bpp = apgc::setup_bp_plus_plus(pp, 4, 2);
    auto wallet = accounts[0];
    auto balance = std::move(wallet.balance);
    EXPECT_THROW(apgc::ledger_entry(wallet), std::invalid_argument);
    EXPECT_THROW(apgc::reveal_balance(bpp, wallet, solver), std::invalid_argument);
    std::ostringstream invalid;
    EXPECT_FALSE(invalid << wallet);
    wallet.balance = std::move(balance);
    EXPECT_EQ(apgc::reveal_balance(bpp, wallet, solver), coins(100));

    const auto independent = apgc::setup(kCurve, 4, 2, 8);
    auto entry = ledger[1];
    entry.balance.c1 = independent.encryption.g;
    std::stringstream entries;
    ASSERT_TRUE(entries << ledger[0]);
    EXPECT_FALSE(entries >> entry);
    EXPECT_EQ(entry.public_key, ledger[1].public_key);
    std::ostringstream output;
    EXPECT_FALSE(output << entry);

    bpp.encryption.group_ctx.reset();
    EXPECT_THROW(apgc::initialize_account(bpp), std::invalid_argument);
    EXPECT_THROW(apgc::initialize_ledger_entry(bpp), std::invalid_argument);
    EXPECT_THROW(apgc::make_balance_solver(bpp), std::invalid_argument);
}

TEST_F(AnonymousPGCTest, ChecksInitialBalanceAndUsesFreshEncryption) {
    EXPECT_THROW(apgc::create_account(pp, "negative", -coins(1)), std::invalid_argument);
    EXPECT_THROW(apgc::create_account(pp, "upper", coins(256)), std::invalid_argument);
    const auto first = apgc::create_account(pp, "wallet", coins(255));
    const auto second = apgc::create_account(pp, "wallet", coins(255));
    EXPECT_NE(first.balance.c2, second.balance.c2);
    EXPECT_EQ(apgc::reveal_balance(pp, first, solver), coins(255));
    const auto empty = apgc::create_account(pp, "wallet", coins(0));
    EXPECT_EQ(apgc::reveal_balance(pp, empty, solver), coins(0));
}

TEST_F(AnonymousPGCTest, WalletRoundTripAndTruncation) {
    std::stringstream stream;
    stream << accounts[0];
    auto decoded = apgc::initialize_account(pp);
    ASSERT_TRUE(stream >> decoded);
    EXPECT_EQ(decoded.identity, accounts[0].identity);
    EXPECT_EQ(decoded.secret_key.x, accounts[0].secret_key.x);
    EXPECT_EQ(apgc::ledger_entry(decoded), ledger[0]);
    EXPECT_EQ(decoded.amount, accounts[0].amount);
    std::istringstream truncated(stream.str().substr(0, stream.str().size() - 1));
    EXPECT_FALSE(truncated >> decoded);
    EXPECT_EQ(apgc::ledger_entry(decoded), ledger[0]);
}

TEST_F(AnonymousPGCTest, RestoresAWalletWithIndependentParameters) {
    std::ostringstream local;
    local << accounts[0];

    // Change n and t while preserving the curve and amount width.
    // A wallet has no parameters specific to a particular anonymity set.
    const auto reader = apgc::setup(kCurve, 2, 1, 8);
    auto restored = apgc::initialize_account(reader);
    ASSERT_TRUE(apgc::decode_account(reader, local.view(), restored));
    EXPECT_EQ(restored.identity, accounts[0].identity);
    EXPECT_EQ(restored.amount, coins(100));
    EXPECT_EQ(restored.public_key.y.group_ctx, reader.encryption.group_ctx.get());
    EXPECT_EQ(restored.secret_key.x.ring_ctx, reader.encryption.ring_ctx.get());

    std::stringstream data;
    data << apgc::ledger_entry(restored);
    auto copy = apgc::initialize_ledger_entry(pp);
    ASSERT_TRUE(data >> copy);
    EXPECT_EQ(copy, ledger[0]);
    std::istringstream partial(data.str().substr(0, data.str().size() - 1));
    auto previous = ledger[1];
    EXPECT_FALSE(partial >> previous);
    EXPECT_EQ(previous, ledger[1]);
}

TEST_F(AnonymousPGCTest, RejectsIncompatibleWalletBeforePublishingTheSnapshot) {
    const auto wide = apgc::setup(kCurve, 4, 1, 16);
    const auto other_curve = apgc::setup(NID_secp256k1, 4, 1, 8);
    auto target = accounts[0];
    for (const auto& wallet : {apgc::create_account(wide, "small", coins(42)),
                               apgc::create_account(wide, "large", coins(300)),
                               apgc::create_account(other_curve, "other", coins(42))}) {
        std::stringstream local;
        ASSERT_TRUE(local << wallet);
        EXPECT_FALSE(local >> target);
        EXPECT_FALSE(apgc::decode_account(pp, local.view(), target));
        EXPECT_EQ(target.identity, accounts[0].identity);
        EXPECT_EQ(target.secret_key.x, accounts[0].secret_key.x);
        EXPECT_EQ(apgc::ledger_entry(target), ledger[0]);
        EXPECT_EQ(target.amount, coins(100));
    }
}

TEST_F(AnonymousPGCTest, ChecksWalletVersionAmountAndEndOfInput) {
    auto target = accounts[1];
    std::ostringstream local;
    ASSERT_TRUE(local << accounts[0]);
    std::string bytes = local.str();
    ASSERT_EQ(bytes.substr(0, 5), "APGW\x02");
    EXPECT_FALSE(apgc::decode_account(pp, bytes + "extra", target));
    EXPECT_FALSE(apgc::decode_account(pp, bytes.substr(0, bytes.size() - 1), target));
    bytes[4] = '\x01';
    EXPECT_FALSE(apgc::decode_account(pp, bytes, target));

    // The substituted amount is in range but disagrees with the balance ciphertext.
    auto stale = accounts[0];
    stale.amount = coins(99);
    std::ostringstream inconsistent;
    ASSERT_TRUE(inconsistent << stale);
    EXPECT_FALSE(apgc::decode_account(pp, inconsistent.view(), target));
    EXPECT_EQ(apgc::ledger_entry(target), ledger[1]);
    EXPECT_EQ(target.identity, accounts[1].identity);
    stale.amount = coins(256);
    std::ostringstream outside;
    EXPECT_FALSE(outside << stale);

    auto too_large = local.str();
    too_large[too_large.size() - 2] = '\x01';
    std::istringstream input(too_large);
    EXPECT_FALSE(input >> target);
    EXPECT_EQ(apgc::ledger_entry(target), ledger[1]);
}

TEST_F(AnonymousPGCTest, ChecksIdentityLimitAtCreationAndExport) {
    const std::string name(1U << 20, 'a');
    auto wallet = apgc::create_account(pp, name, coins(0));
    std::ostringstream local;
    ASSERT_TRUE(local << wallet);
    auto restored = apgc::initialize_account(pp);
    ASSERT_TRUE(apgc::decode_account(pp, local.view(), restored));
    EXPECT_EQ(restored.identity, name);
    wallet.identity.push_back('b');
    EXPECT_THROW(apgc::create_account(pp, wallet.identity, coins(0)), std::invalid_argument);
    EXPECT_FALSE(local << wallet);
}

TEST_F(AnonymousPGCTest, ReusesLedgerAndSolverAcrossSetSizesAndReceiverCounts) {
    const auto single = apgc::setup(pp, 2, 1);
    EXPECT_EQ(single.encryption.group_ctx, pp.encryption.group_ctx);
    EXPECT_EQ(single.encryption.ring_ctx, pp.encryption.ring_ctx);
    const auto first = apgc::create_transaction(single, accounts[0],
        {ledger[1].public_key}, {coins(2)}, ledger, solver);
    ASSERT_TRUE(apgc::apply_transaction(single, first, ledger));
    // The sender's cached balance predates the incoming payment.
    EXPECT_EQ(apgc::reveal_balance(pp, accounts[1], solver), coins(100));
    const auto second = apgc::create_transaction(pp, accounts[1], {coins(5), coins(3)},
                                                 ledger, 1, {2, 3}, solver);
    ASSERT_TRUE(apgc::apply_transaction(pp, second, ledger));
    check_balances({98, 94, 105, 103});
    const auto last = apgc::create_transaction(single, accounts[1],
        {ledger[0].public_key}, {coins(94)}, ledger, solver);
    ASSERT_TRUE(apgc::apply_transaction(single, last, ledger));
    check_balances({192, 0, 105, 103});
}

TEST_F(AnonymousPGCTest, ChecksCreditAtTheWalletLimitBeforeApplyingEitherVersion) {
    const auto receiver = apgc::create_account(pp, "receiver", coins(250));

    const auto check = [&](const auto& single, unsigned credit) {
        auto wallet = receiver;
        std::vector<apgc::LedgerEntry> entries{ledger[0], apgc::ledger_entry(wallet)};
        const auto tx = apgc::create_transaction(single, accounts[0], {coins(credit)},
                                                  entries, 0, {1}, solver);
        const auto previous = entries;
        // The wallet can recover 250 + 5. The next credit would give 256.
        EXPECT_EQ(apgc::can_receive(single, wallet, tx, entries, solver), credit == 5);
        EXPECT_EQ(entries, previous);
        EXPECT_EQ(wallet.amount, coins(250));
        EXPECT_EQ(wallet.balance, receiver.balance);

        // The public proof bounds only the sender's updated balance.
        // If the application omits the wallet check, refresh must preserve the old snapshot.
        ASSERT_TRUE(apgc::apply_transaction(single, tx, entries));
        if (credit == 5) {
            apgc::refresh_account(single, wallet, entries[1], solver);
            EXPECT_EQ(wallet.amount, coins(255));
        } else {
            EXPECT_THROW(apgc::refresh_account(single, wallet, entries[1], solver),
                         std::invalid_argument);
            EXPECT_EQ(wallet.amount, coins(250));
            EXPECT_EQ(wallet.balance, receiver.balance);
        }
    };
    const auto single = apgc::setup(pp, 2, 1);
    const auto plus = apgc::setup_bp_plus_plus(pp, 2, 1);
    for (const auto credit : {5U, 6U}) {
        check(single, credit);
        check(plus, credit);
    }
}

TEST_F(AnonymousPGCTest, ChecksTheReceiversAgainstTheCurrentLedgerAndContext) {
    const auto check = [&](const auto& params) {
        const auto tx = apgc::create_transaction(params, accounts[0], {coins(4), coins(5)},
                                                  ledger, 0, {2, 3}, solver, "invoice");
        auto entries = ledger;
        std::reverse(entries.begin(), entries.end());
        auto stale = accounts[2];
        stale.amount = coins(255);
        stale.balance = accounts[1].balance;
        EXPECT_TRUE(apgc::can_receive(params, stale, tx, entries, solver, "invoice"));
        EXPECT_TRUE(apgc::can_receive(params, accounts[3], tx, entries, solver, "invoice"));
        EXPECT_FALSE(apgc::can_receive(params, accounts[0], tx, entries, solver, "invoice"));
        EXPECT_FALSE(apgc::can_receive(params, accounts[1], tx, entries, solver, "invoice"));
        EXPECT_FALSE(apgc::can_receive(params, stale, tx, entries, solver, "other"));
        auto wrong = stale;
        wrong.secret_key = accounts[1].secret_key;
        EXPECT_FALSE(apgc::can_receive(params, wrong, tx, entries, solver, "invoice"));
        dlog::BSGSSolver unprepared(*pp.encryption.group_ctx, pp.encryption.h, {8, 0, 1});
        EXPECT_FALSE(apgc::can_receive(params, stale, tx, entries, unprepared, "invoice"));
        ASSERT_TRUE(apgc::apply_transaction(params, tx, entries, "invoice"));
        EXPECT_FALSE(apgc::can_receive(params, stale, tx, entries, solver, "invoice"));
    };
    check(pp);
    check(apgc::setup_bp_plus_plus(pp, 4, 2));
}

TEST_F(AnonymousPGCTest, RejectsInvalidAmountsIndicesAndKeys) {
    auto attempt = [&](const std::vector<BigInt>& values,
                       const std::vector<std::size_t>& receivers) {
        return apgc::create_transaction(pp, accounts[0], values, ledger, 0, receivers, solver);
    };
    for (const auto& amount : {coins(0), -coins(1), coins(100), coins(256)}) {
        EXPECT_THROW(attempt({amount, coins(1)}, {1, 2}), std::invalid_argument);
    }
    EXPECT_THROW(attempt({coins(1)}, {1}), std::invalid_argument);
    EXPECT_THROW(attempt({coins(1), coins(1)}, {1, 1}), std::invalid_argument);
    EXPECT_THROW(attempt({coins(1), coins(1)}, {0, 3}), std::invalid_argument);
    EXPECT_THROW(attempt({coins(1), coins(1)}, {1, 4}), std::invalid_argument);
    std::swap(ledger[0], ledger[1]);
    EXPECT_THROW(create(), std::invalid_argument);
    std::swap(ledger[0], ledger[1]);
    ledger[2].public_key = ledger[3].public_key;
    EXPECT_THROW(create(), std::invalid_argument);
    ledger[2].public_key = pp.encryption.group_ctx->get_infinity();
    EXPECT_THROW(create(), std::invalid_argument);
}

TEST_F(AnonymousPGCTest, ResolvesKeysIndependentlyOfLedgerOrder) {
    const auto tx = create();

    // Reversing the ledger moves the entries while preserving each key and its balance.
    // The order in the transaction stays fixed.
    std::reverse(ledger.begin(), ledger.end());
    ASSERT_TRUE(apgc::apply_transaction(pp, tx, ledger));
    std::reverse(ledger.begin(), ledger.end());
    check_balances({91, 100, 104, 105});
}

TEST_F(AnonymousPGCTest, BindsAllExternalBalancesKeysAndTransfers) {
    const auto tx = create();
    for (std::size_t i = 0; i < ledger.size(); ++i) {
        for (auto field : {&encryption::Ciphertext::c1, &encryption::Ciphertext::c2}) {
            auto changed = tx;
            auto& component = changed.transfers[i].*field;
            component = component + pp.encryption.g;
            EXPECT_FALSE(apgc::verify_transaction(pp, changed, ledger));
            auto external = ledger;
            auto& balance = external[i].balance.*field;
            balance = balance + pp.encryption.h;
            EXPECT_FALSE(apgc::verify_transaction(pp, tx, external));
        }
    }
    auto other = tx;
    std::swap(other.public_keys[0], other.public_keys[1]);
    std::swap(other.transfers[0], other.transfers[1]);
    EXPECT_FALSE(apgc::verify_transaction(pp, other, ledger));
    other.public_keys[0] = other.public_keys[1];
    EXPECT_FALSE(apgc::verify_transaction(pp, other, ledger));
    ledger[1] = ledger[0];
    EXPECT_FALSE(apgc::verify_transaction(pp, tx, ledger));
}

TEST_F(AnonymousPGCTest, RejectsSplicingAndLeavesLedgerIntact) {
    const auto valid = create();
    const auto second = create();
    EXPECT_NE(valid.transfers, second.transfers);
    const auto before = ledger;
    for (int part = 0; part < 5; ++part) {
        auto changed = valid;
        switch (part) {
            case 0:
                changed.proof.balance.well_formedness = second.proof.balance.well_formedness;
                break;
            case 1: changed.proof.balance.zero_sum = second.proof.balance.zero_sum; break;
            case 2: changed.proof.zero = second.proof.zero; break;
            case 3: changed.proof.positive = second.proof.positive; break;
            case 4: changed.proof.solvent = second.proof.solvent; break;
        }
        EXPECT_FALSE(apgc::apply_transaction(pp, changed, ledger));
        EXPECT_EQ(ledger, before);
    }
}

TEST_F(AnonymousPGCTest, RejectsMalformedTransactionsBeforeApplying) {
    const auto valid = create();
    auto changed = valid;
    changed.receiver_count = 1;
    EXPECT_FALSE(apgc::verify_transaction(pp, changed, ledger));
    changed = valid;
    changed.proof.positive.reset();
    EXPECT_FALSE(apgc::verify_transaction(pp, changed, ledger));
    changed = valid;
    changed.transfers.pop_back();
    EXPECT_FALSE(apgc::verify_transaction(pp, changed, ledger));
    changed = valid;
    changed.public_keys.pop_back();
    EXPECT_FALSE(apgc::verify_transaction(pp, changed, ledger));
    changed = valid;
    changed.proof.solvent.debit.c_c.pop_back();
    EXPECT_FALSE(apgc::verify_transaction(pp, changed, ledger));
}

TEST_F(AnonymousPGCTest, SelectsDecoysAndPreservesRecipientAmountOrder) {
    for (int i = 0; i < 5; ++i) {
        add(100);
    }

    // Pay 6 to position 7 and 11 to position 3.
    // Check their balances in ledger order after the anonymity set has been shuffled.
    const std::vector<ECPoint> receivers{ledger[7].public_key, ledger[3].public_key};
    const auto tx = apgc::create_transaction(pp, accounts[5], receivers, {coins(6), coins(11)},
                                             ledger, solver, "memo");
    EXPECT_EQ(tx.public_keys.size(), 4U);
    const auto previous = ledger;
    ASSERT_TRUE(apgc::apply_transaction(pp, tx, ledger, "memo"));
    for (std::size_t j = 0; j < ledger.size(); ++j) {
        if (std::find(tx.public_keys.begin(), tx.public_keys.end(), ledger[j].public_key)
                == tx.public_keys.end()) {
            EXPECT_EQ(ledger[j], previous[j]);
        }
    }
    check_balances({100, 100, 100, 111, 100, 83, 100, 106, 100});
}

TEST_F(AnonymousPGCTest, RejectsDuplicateUnknownOrSelfRecipients) {
    const auto missing = apgc::create_account(pp, "other", coins(0));
    for (const auto& invalid : {ledger[0].public_key, ledger[1].public_key, missing.public_key.y}) {
        const std::vector<ECPoint> receivers{ledger[1].public_key, invalid};
        EXPECT_THROW(apgc::create_transaction(pp, accounts[0], receivers, {coins(1), coins(2)},
                     ledger, solver), std::invalid_argument);
    }
    ledger.pop_back();
    const std::vector<ECPoint> receivers{ledger[1].public_key, ledger[2].public_key};
    EXPECT_THROW(apgc::create_transaction(pp, accounts[0], receivers, {coins(1), coins(2)},
                 ledger, solver), std::invalid_argument);
}

TEST_F(AnonymousPGCTest, RoundTripCarriesEachTransferOnceAndNoLedgerBalance) {
    apgc::GenerationMetrics metrics;
    const auto tx = apgc::create_transaction(pp, accounts[0], {coins(4), coins(5)},
                                             ledger, 0, {2, 3}, solver, "encoded", &metrics);
    std::ostringstream out;
    out << tx;
    const auto bytes = out.str();
    EXPECT_EQ(bytes.size(), metrics.transaction_bytes);
    std::ostringstream proof;
    proof << tx.proof;
    EXPECT_EQ(proof.view().size(), metrics.proof_bytes);

    // The five-byte header and the two eight-byte counts occur once per transaction.
    // Each account contributes three points, the public key
    // and the two components of the transfer ciphertext.
    const auto point_size = pp.encryption.group_ctx->get_point_byte_len();
    EXPECT_EQ(bytes.size(), 21 + 3 * pp.participant_count * point_size + metrics.proof_bytes);
    for (std::size_t j = 0; j < ledger.size(); ++j) {
        std::ostringstream transfer;
        transfer << tx.transfers[j];
        ASSERT_NE(bytes.find(transfer.str()), std::string::npos);
        EXPECT_EQ(bytes.find(transfer.str()), bytes.rfind(transfer.str()));
        std::ostringstream balance;
        balance << ledger[j].balance;
        EXPECT_EQ(bytes.find(balance.str()), std::string::npos);
    }
    auto decoded = apgc::initialize_transaction(pp);
    ASSERT_TRUE(apgc::decode_transaction(pp, bytes, decoded));
    EXPECT_EQ(decoded, tx);
    EXPECT_TRUE(apgc::verify_transaction(pp, decoded, ledger, "encoded"));
}

TEST_F(AnonymousPGCTest, IndependentVerifierUsesOnlyPublicLedgerAndTransactionBytes) {
    // The verifier constructs independent group and scalar-ring contexts.
    std::ostringstream wire;
    wire << create("session");
    const auto verifier = apgc::setup(kCurve, 4, 2, 8);
    std::vector<apgc::LedgerEntry> entries;
    for (const auto& entry : ledger) {
        std::stringstream public_state;
        public_state << entry;
        auto copy = apgc::initialize_ledger_entry(verifier);
        ASSERT_TRUE(public_state >> copy);
        entries.push_back(std::move(copy));
    }
    auto received = apgc::initialize_transaction(verifier);
    ASSERT_TRUE(apgc::decode_transaction(verifier, wire.view(), received));
    EXPECT_FALSE(apgc::verify_transaction(verifier, received, ledger, "session"));
    ASSERT_TRUE(apgc::apply_transaction(verifier, received, entries, "session"));
    EXPECT_FALSE(apgc::verify_transaction(verifier, received, entries, "session"));

    // Only the receiver needs the secret key to recover the updated balance.
    std::stringstream balance;
    balance << entries[2].balance;
    ASSERT_TRUE(balance >> ledger[2].balance);
    apgc::refresh_account(pp, accounts[2], ledger[2], solver);
    EXPECT_EQ(accounts[2].amount, coins(104));
}

TEST_F(AnonymousPGCTest, RejectsBadHeaderCountsTruncationAndTrailingBytes) {
    const auto tx = create();
    std::ostringstream out;
    out << tx;
    const auto bytes = out.str();
    auto decoded = create();
    const auto before = decoded;
    for (const auto offset : {0U, 4U, 5U, 12U, 13U, 20U, 21U}) {
        auto changed = bytes;
        changed[offset] = static_cast<char>(0xff);
        EXPECT_FALSE(apgc::decode_transaction(pp, changed, decoded));
        EXPECT_EQ(decoded, before);
    }
    for (std::size_t length = 0; length < bytes.size(); length += 119) {
        EXPECT_FALSE(apgc::decode_transaction(pp, bytes.substr(0, length), decoded));
    }
    EXPECT_FALSE(apgc::decode_transaction(pp, bytes.substr(0, bytes.size() - 1), decoded));
    EXPECT_FALSE(apgc::decode_transaction(pp, bytes + "x", decoded));
    auto infinity = bytes;
    infinity[21] = 0;
    infinity[22] = 1;
    EXPECT_FALSE(apgc::decode_transaction(pp, infinity, decoded));
    EXPECT_EQ(decoded, before);
}

TEST_F(AnonymousPGCTest, RejectsWrongNestedCountAndNoncanonicalScalar) {
    const auto tx = create();
    std::ostringstream out;
    out << tx;
    const auto point = pp.encryption.group_ctx->get_point_byte_len();
    const auto scalar = pp.encryption.ring_ctx->element_byte_len;

    // The first homomorphism proof follows the public keys, transfer ciphertexts, and commitment P.
    // Skip A_P and A_Q to replace its first scalar by the group order.
    const std::size_t evaluation = 21 + 3 * pp.participant_count * point + 3 * point;
    auto bytes = out.str();
    const auto modulus = pp.encryption.ring_ctx->modulus.to_bytes();
    bytes.replace(evaluation, scalar, reinterpret_cast<const char*>(modulus.data()),
                  modulus.size());
    auto decoded = apgc::initialize_transaction(pp);
    EXPECT_FALSE(apgc::decode_transaction(pp, bytes, decoded));
    bytes = out.str();
    bytes.replace(evaluation + scalar, 8, 8, static_cast<char>(0xff));
    EXPECT_FALSE(apgc::decode_transaction(pp, bytes, decoded));
}

TEST_F(AnonymousPGCTest, RejectsInconsistentTransactionParametersBeforeUse) {
    const auto check = [&](const auto& parameters) {
        const std::vector<BigInt> amounts{coins(4), coins(5)};
        const std::vector<ECPoint> receivers{ledger[2].public_key, ledger[3].public_key};
        const auto tx = apgc::create_transaction(
            parameters, accounts[0], amounts, ledger, 0, {2, 3}, solver);
        const auto before = ledger;
        std::ostringstream wire;
        ASSERT_TRUE(wire << tx);
        auto target = tx;
        const auto reject = [&](const auto& invalid) {
            EXPECT_THROW(apgc::create_transaction(
                invalid, accounts[0], amounts, ledger, 0, {2, 3}, solver), std::invalid_argument);
            EXPECT_THROW(apgc::create_transaction(
                invalid, accounts[0], receivers, amounts, ledger, solver), std::invalid_argument);
            EXPECT_FALSE(apgc::decode_transaction(invalid, wire.view(), target));
            EXPECT_EQ(target, tx);
            EXPECT_FALSE(apgc::verify_transaction(invalid, tx, ledger));
            EXPECT_FALSE(apgc::apply_transaction(invalid, tx, ledger));
            EXPECT_EQ(ledger, before);
        };

        auto invalid = parameters;
        invalid.positive.reset();
        reject(invalid);
        invalid = parameters;
        invalid.positive->subset.threshold = 1;
        reject(invalid);
        invalid = parameters;
        invalid.positive->interval = zkp::koon::homogeneous_range::Interval::Nonnegative;
        reject(invalid);
        invalid = parameters;
        invalid.solvent.sender.range.range_bits = 16;
        reject(invalid);
        invalid = parameters;
        invalid.receiver_count = invalid.participant_count;
        reject(invalid);
        invalid = parameters;
        invalid.maximum_coins = coins(1024);
        reject(invalid);
        invalid = parameters;
        invalid.zero_sum.ring_ctx.reset();
        reject(invalid);
    };
    check(pp);
    check(apgc::setup_bp_plus_plus(pp, 4, 2));
}

TEST_F(AnonymousPGCTest, ChecksNestedProofContextsBeforeUpdatingTheLedger) {
    const auto bpp = apgc::setup_bp_plus_plus(pp, 4, 2);
    const auto other = apgc::setup_bp_plus_plus(kCurve, 4, 2, 8);
    const auto tx = apgc::create_transaction(
        bpp, accounts[0], {coins(4), coins(5)}, ledger, 0, {2, 3}, solver);
    const auto before = ledger;
    auto changed = tx;
    const auto reject = [&](ZnElement& scalar) {
        const auto saved = scalar;
        // The same integer in a different ring object is not a local proof element.
        scalar = ZnElement(other.encryption.ring_ctx, saved.value);
        EXPECT_FALSE(apgc::apply_transaction(bpp, changed, ledger));
        scalar = saved;
        scalar.value = bpp.encryption.ring_ctx->modulus;
        EXPECT_FALSE(apgc::apply_transaction(bpp, changed, ledger));
        EXPECT_EQ(ledger, before);
        scalar = saved;
    };
    reject(changed.proof.balance.zero_sum.z);
    reject(changed.proof.balance.well_formedness.evaluation.f);
    reject(changed.proof.balance.well_formedness.evaluation.equality_proof.a);
    reject(changed.proof.zero.inner_product.a);
    reject(changed.proof.positive->subset.logarithmic_binary.t);
    reject(changed.proof.solvent.sender.binary.inner_product.b);
    reject(changed.proof.solvent.sender.representation.a);
    reject(changed.proof.solvent.sender.homomorphism.f);
    reject(changed.proof.solvent.debit.linear_binary.z_c);
    EXPECT_TRUE(apgc::verify_transaction(bpp, changed, ledger));
}

TEST_F(AnonymousPGCTest, ChecksTheFullEncodingOfZeroBalances) {
    const auto bpp = apgc::setup_bp_plus_plus(pp, 4, 2);
    auto wallet = accounts[0];
    const auto zero = pp.encryption.group_ctx->get_infinity();
    wallet.balance = {zero, zero};
    wallet.amount = kBigIntZero;
    std::ostringstream output;
    ASSERT_TRUE(output << wallet);
    auto target = apgc::initialize_account(bpp);
    ASSERT_TRUE(apgc::decode_account(bpp, output.view(), target));
    EXPECT_EQ(target.amount, kBigIntZero);

    // C2 is followed only by the eight-byte cached amount in the wallet.
    auto bytes = output.str();
    bytes[bytes.size() - 9] = 1;
    target = accounts[1];
    EXPECT_FALSE(apgc::decode_account(bpp, bytes, target));
    EXPECT_EQ(apgc::ledger_entry(target), ledger[1]);

    auto entry = ledger[1];
    std::ostringstream encoded;
    ASSERT_TRUE(encoded << apgc::ledger_entry(wallet));
    auto invalid = encoded.str();
    invalid.back() = 1;
    std::istringstream input(invalid);
    EXPECT_FALSE(input >> entry);
    EXPECT_EQ(entry, ledger[1]);
}

TEST_F(AnonymousPGCTest, BulletproofsPlusPlusReusesWalletsAndLedger) {
    const auto bpp = apgc::setup_bp_plus_plus(pp, 4, 2);
    const auto first = create("first");
    ASSERT_TRUE(apgc::apply_transaction(pp, first, ledger, "first"));
    // The original wallet still records 100. The public balance is now 91.
    EXPECT_THROW(apgc::create_transaction(bpp, accounts[0], {coins(90), coins(2)},
        ledger, 0, {1, 3}, solver), std::invalid_argument);
    apgc::GenerationMetrics metrics;
    const std::string_view context("second\0invoice", 14);
    const auto tx = apgc::create_transaction(bpp, accounts[0], {coins(90), coins(1)},
        ledger, 0, {1, 3}, solver, context, &metrics);
    EXPECT_FALSE(apgc::verify_transaction(bpp, tx, ledger, "second"));
    EXPECT_TRUE(apgc::verify_transaction(bpp, tx, ledger, context));
    std::ostringstream wire, proof;
    wire << tx;
    proof << tx.proof;
    EXPECT_EQ(metrics.proof_bytes, proof.view().size());
    EXPECT_EQ(metrics.transaction_bytes, wire.view().size());
    EXPECT_EQ(metrics.transaction_bytes, 21 + 3 * 4 * bpp.encryption.group_ctx->get_point_byte_len()
                                             + metrics.proof_bytes);
    ASSERT_TRUE(apgc::apply_transaction(bpp, tx, ledger, context));
    EXPECT_FALSE(apgc::verify_transaction(bpp, tx, ledger, context));
    check_balances({0, 190, 104, 106});

    const auto back = apgc::create_transaction(pp, accounts[1], {coins(2), coins(3)},
        ledger, 1, {0, 2}, solver);
    ASSERT_TRUE(apgc::apply_transaction(pp, back, ledger));
    check_balances({2, 185, 107, 106});

    const auto one = apgc::setup_bp_plus_plus(bpp, 2, 1);
    const std::vector<apgc::Participant> pair{ledger[1], ledger[0]};
    const auto last = apgc::create_transaction(one, accounts[1], {coins(5)}, pair, 0, {1}, solver);
    EXPECT_FALSE(last.proof.positive.has_value());
    ASSERT_TRUE(apgc::apply_transaction(one, last, ledger));
    check_balances({7, 180, 107, 106});
}

TEST_F(AnonymousPGCTest, BulletproofsPlusPlusRejectsWrongVersionAndMalformedEncodings) {
    const auto bpp = apgc::setup_bp_plus_plus(pp, 4, 2);
    const auto tx = apgc::create_transaction(bpp, accounts[0], {coins(4), coins(5)},
                                             ledger, 0, {2, 3}, solver);
    const auto old = create();
    std::ostringstream wire, original;
    wire << tx;
    original << old;
    // The two versions share the account format.
    // Their transaction headers distinguish the layouts of the nested range proofs.
    ASSERT_EQ(original.view().substr(0, 5), "APGC\x01");
    ASSERT_EQ(wire.view().substr(0, 5), "APGC\x02");
    auto legacy = old;
    EXPECT_FALSE(apgc::decode_transaction(pp, wire.view(), legacy));
    EXPECT_EQ(legacy, old);
    auto decoded = apgc::initialize_transaction(bpp);
    ASSERT_TRUE(apgc::decode_transaction(bpp, wire.view(), decoded));
    EXPECT_EQ(decoded, tx);
    EXPECT_FALSE(apgc::decode_transaction(bpp, original.view(), decoded));
    EXPECT_EQ(decoded, tx);
    for (const auto offset : {4U, 12U, 20U}) {
        auto bytes = wire.str();
        bytes[offset] ^= 1;
        EXPECT_FALSE(apgc::decode_transaction(bpp, bytes, decoded));
        EXPECT_EQ(decoded, tx);
    }
    EXPECT_FALSE(apgc::decode_transaction(
        bpp, wire.view().substr(0, wire.view().size() - 1), decoded));
    EXPECT_FALSE(apgc::decode_transaction(bpp, wire.str() + "x", decoded));
    auto noncanonical = wire.str();
    std::fill_n(noncanonical.rbegin(), bpp.encryption.ring_ctx->element_byte_len, '\xff');
    EXPECT_FALSE(apgc::decode_transaction(bpp, noncanonical, decoded));
    EXPECT_EQ(decoded, tx);
}

TEST_F(AnonymousPGCTest, BulletproofsPlusPlusBindsEverySubproofToTheLedger) {
    const auto bpp = apgc::setup_bp_plus_plus(pp, 4, 2);
    const auto tx = apgc::create_transaction(bpp, accounts[0], {coins(4), coins(5)},
                                             ledger, 0, {2, 3}, solver);
    const auto original = ledger;
    const auto other = apgc::create_transaction(bpp, accounts[0], {coins(4), coins(5)},
                                                ledger, 0, {2, 3}, solver);

    // The two transactions have identical amounts and different encryptions.
    // A failed substitution must also leave every ledger entry unchanged.
    auto reject = [&](const apgc::BPPlusPlusTransaction& changed) {
        EXPECT_FALSE(apgc::apply_transaction(bpp, changed, ledger));
        EXPECT_EQ(ledger, original);
    };
    auto changed = tx;
    changed.proof.positive.reset();
    reject(changed);
    changed = tx;
    changed.proof.positive = other.proof.positive;
    reject(changed);
    changed = tx;
    changed.proof.solvent.sender = other.proof.solvent.sender;
    reject(changed);
    changed = tx;
    changed.proof.solvent.debit.range.norm.l.front() += bpp.encryption.ring_ctx->get_one();
    reject(changed);
    changed = tx;
    changed.proof.zero = other.proof.zero;
    reject(changed);
    changed = tx;
    changed.proof.balance = other.proof.balance;
    reject(changed);
    changed = tx;
    std::swap(changed.public_keys[0], changed.public_keys[3]);
    std::swap(changed.transfers[0], changed.transfers[3]);
    reject(changed);
    ledger[1].balance = ledger[0].balance;
    EXPECT_FALSE(apgc::verify_transaction(bpp, tx, ledger));
}

TEST_F(AnonymousPGCTest, BulletproofsPlusPlusVerifiesInAnIndependentContext) {
    const auto bpp = apgc::setup_bp_plus_plus(pp, 4, 2);
    const auto tx = apgc::create_transaction(
        bpp, accounts[0], {ledger[3].public_key, ledger[1].public_key},
        {coins(2), coins(5)}, ledger, solver, "order");
    const auto verifier = apgc::setup_bp_plus_plus(kCurve, 4, 2, 8);
    std::vector<apgc::LedgerEntry> entries;
    for (const auto& entry : ledger) {
        std::stringstream stream;
        auto decoded = apgc::initialize_ledger_entry(verifier);
        ASSERT_TRUE((stream << entry) && (stream >> decoded));
        entries.push_back(std::move(decoded));
    }
    std::ostringstream wire;
    wire << tx;
    auto received = apgc::initialize_transaction(verifier);
    ASSERT_TRUE(apgc::decode_transaction(verifier, wire.view(), received));
    EXPECT_FALSE(apgc::verify_transaction(verifier, received, ledger, "order"));
    ASSERT_TRUE(apgc::apply_transaction(verifier, received, entries, "order"));
    for (std::size_t i = 0; i < ledger.size(); ++i) {
        std::stringstream stream;
        ASSERT_TRUE((stream << entries[i]) && (stream >> ledger[i]));
    }
    check_balances({93, 105, 100, 102});
}

// Restore the process-wide setting even if an assertion returns early.
struct RestoreCompression {
    bool previous = config::use_point_compression;
    ~RestoreCompression() { config::use_point_compression = previous; }
};

TEST(AnonymousPGCStandaloneTest, ChecksPointEncodingAndCountsInBothTransactionVersions) {
    RestoreCompression restore;
    for (const bool compressed : {true, false}) {
        config::use_point_compression = compressed;
        const Wallets wallets(4, 2, 8);
        const auto& [original, solver, accounts, ledger] = wallets;
        const auto check = [&](const auto& params) {
            const auto tx = apgc::create_transaction(params, accounts[0], {coins(4), coins(5)},
                                                      ledger, 0, {2, 3}, solver);
            std::ostringstream wire;
            ASSERT_TRUE(wire << tx);
            auto decoded = apgc::initialize_transaction(params);
            ASSERT_TRUE(apgc::decode_transaction(params, wire.view(), decoded));
            ASSERT_TRUE(apgc::verify_transaction(params, decoded, ledger));

            // The transaction carries n = 4 and t = 2 in big-endian order.
            // The equality proof for 2n bases has three rounds in little-endian order.
            const auto point = params.encryption.group_ctx->get_point_byte_len();
            const auto scalar = params.encryption.ring_ctx->element_byte_len;
            const auto offset = 21 + (3 * params.participant_count + 3) * point + scalar;
            auto bytes = wire.str();
            ASSERT_GE(bytes.size(), offset + 8);
            EXPECT_EQ(bytes.substr(5, 8), std::string("\0\0\0\0\0\0\0\x04", 8));
            EXPECT_EQ(bytes.substr(13, 8), std::string("\0\0\0\0\0\0\0\x02", 8));
            EXPECT_EQ(bytes.substr(offset, 8), std::string("\x03\0\0\0\0\0\0\0", 8));
            std::swap(bytes[offset], bytes[offset + 7]);
            EXPECT_FALSE(apgc::decode_transaction(params, bytes, decoded));
            EXPECT_EQ(decoded, tx);

            // The point format also determines the Fiat-Shamir input.
            std::ostringstream wallet, entry;
            ASSERT_TRUE(wallet << accounts[0]);
            ASSERT_TRUE(entry << ledger[0]);
            auto owner = accounts[1];
            auto destination = ledger[1];
            std::istringstream input(entry.str());
            config::use_point_compression = !compressed;
            EXPECT_FALSE(apgc::decode_transaction(params, wire.view(), decoded));
            EXPECT_FALSE(apgc::decode_account(params, wallet.view(), owner));
            EXPECT_FALSE(input >> destination);
            config::use_point_compression = compressed;
            EXPECT_EQ(decoded, tx);
            EXPECT_EQ(apgc::ledger_entry(owner), ledger[1]);
            EXPECT_EQ(destination, ledger[1]);
        };
        check(original);
        check(apgc::setup_bp_plus_plus(original, 4, 2));
    }
}

TEST(AnonymousPGCStandaloneTest, BulletproofsPlusPlusReadsAnExistingWalletWithUncompressedPoints) {
    // Both the original wallet and the new reader use uncompressed points here.
    RestoreCompression restore;
    config::use_point_compression = false;
    const auto old = apgc::setup(kCurve, 4, 2, 8);
    const auto pp = apgc::setup_bp_plus_plus(kCurve, 4, 2, 8);
    const auto solver = apgc::make_balance_solver(pp);
    const auto original = apgc::create_account(old, "sender", coins(80));
    std::ostringstream wallet;
    wallet << original;
    auto payer = apgc::initialize_account(pp);
    ASSERT_TRUE(apgc::decode_account(pp, wallet.view(), payer));
    EXPECT_EQ(apgc::reveal_balance(pp, payer, solver), coins(80));

    std::vector<apgc::LedgerEntry> ledger{apgc::ledger_entry(payer)};
    for (std::size_t i = 1; i < 4; ++i) {
        ledger.push_back(apgc::ledger_entry(apgc::create_account(pp, std::to_string(i), coins(0))));
    }
    const auto tx = apgc::create_transaction(
        pp, payer, {coins(6), coins(8)}, ledger, 0, {3, 1}, solver);
    auto decoded = apgc::initialize_transaction(pp);
    std::ostringstream wire;
    wire << tx;
    ASSERT_TRUE(apgc::decode_transaction(pp, wire.view(), decoded));
    ASSERT_TRUE(apgc::apply_transaction(pp, decoded, ledger));
    apgc::refresh_account(pp, payer, ledger.front(), solver);
    EXPECT_EQ(payer.amount, coins(66));
    std::ostringstream updated;
    updated << payer;
    auto restored = apgc::initialize_account(old);
    ASSERT_TRUE(apgc::decode_account(old, updated.view(), restored));
    EXPECT_EQ(restored.amount, coins(66));
}

TEST(AnonymousPGCStandaloneTest, RecoversUncompressedP521BalancesInMemory) {
    // An uncompressed P-521 point needs 266 hexadecimal digits.
    // A filename of that length exceeds the usual 255-byte limit.
    RestoreCompression restore;
    config::use_point_compression = false;
    const auto pp = apgc::setup(NID_secp521r1, 2, 1, 8);
    const auto solver = apgc::make_balance_solver(pp);
    for (const auto amount : {0U, 15U, 16U, 255U}) {
        const auto owner = apgc::create_account(pp, "owner", coins(amount));
        EXPECT_EQ(apgc::reveal_balance(pp, owner, solver), coins(amount));
    }
}

TEST(AnonymousPGCStandaloneTest, RequiresPowerOfTwoSetAndArbitraryValidReceiverCount) {
    for (const auto n : {0U, 1U, 3U, 6U}) {
        EXPECT_THROW(apgc::setup(kCurve, n, 1), std::invalid_argument);
    }
    EXPECT_THROW(apgc::setup(kCurve, 8, 0), std::invalid_argument);
    EXPECT_THROW(apgc::setup(kCurve, 8, 8), std::invalid_argument);
    EXPECT_THROW(apgc::setup(kCurve, 8, 9), std::invalid_argument);
    EXPECT_THROW(apgc::setup(kCurve, 8, 2, 64), std::invalid_argument);
}

TEST(AnonymousPGCStandaloneTest, RequiresEnoughCoinsToPayEveryReceiver) {
    const auto pp = apgc::setup(kCurve, 512, 255, 8);
    EXPECT_EQ(pp.receiver_count, 255U);
    for (const auto t : {256U, 257U}) {
        EXPECT_THROW(apgc::setup(kCurve, 512, t, 8), std::invalid_argument);
        EXPECT_THROW(apgc::setup(pp, 512, t), std::invalid_argument);
    }
    EXPECT_THROW(apgc::setup(kCurve, 131072, 65536, 16), std::invalid_argument);
}

TEST(AnonymousPGCStandaloneTest, SingleReceiverOmitsPositiveEvenWithoutDecoys) {
    // With two accounts there are no decoys.
    // The indication bit vector has weight zero and the proof for L_positive is omitted.
    Wallets w(2, 1, 8);
    const auto tx = apgc::create_transaction(w.pp, w.accounts[0], {coins(100)}, w.ledger,
                                             0, {1}, w.solver);
    EXPECT_FALSE(tx.proof.positive);
    EXPECT_FALSE(w.pp.positive);
    std::stringstream stream;
    stream << tx;
    auto decoded = apgc::initialize_transaction(w.pp);
    ASSERT_TRUE(stream >> decoded);
    EXPECT_EQ(decoded, tx);
    EXPECT_FALSE(decoded.proof.positive);
    ASSERT_TRUE(apgc::apply_transaction(w.pp, decoded, w.ledger));
    w.check_balances({0, 200});
}

TEST(AnonymousPGCStandaloneTest, SupportsArbitraryReceiverCountsAndNoDecoys) {
    // Keep n fixed while t varies.
    // At t = 7 the indication vector for the zero openings has weight zero
    // and the receiver proof is still required.
    for (const auto t : {1U, 3U, 5U, 7U}) {
        SCOPED_TRACE(t);
        Wallets w(8, t, 8);
        std::vector<BigInt> amounts;
        std::vector<ECPoint> receivers;
        std::vector<std::uint64_t> expected(8, 100);
        for (std::size_t i = 0; i < t; ++i) {
            receivers.push_back(w.ledger[i].public_key);
            amounts.push_back(coins(i + 1));
            expected[i] += i + 1;
            expected[7] -= i + 1;
        }
        auto tx = apgc::create_transaction(w.pp, w.accounts[7], receivers, amounts, w.ledger,
                                           w.solver, "arbitrary");
        ASSERT_EQ(tx.proof.positive.has_value(), t > 1);
        std::ostringstream out;
        out << tx;
        auto decoded = apgc::initialize_transaction(w.pp);
        ASSERT_TRUE(apgc::decode_transaction(w.pp, out.str(), decoded));
        ASSERT_TRUE(apgc::apply_transaction(w.pp, decoded, w.ledger, "arbitrary"));
        w.check_balances(expected);
    }
}

TEST(AnonymousPGCStandaloneTest, PreservesSixteenAndThirtyTwoBitAmounts) {
    for (const std::size_t bits : {16U, 32U}) {
        const std::uint64_t unit = bits == 16 ? 5000 : 100000000;
        Wallets w(8, 4, bits, 10 * unit);
        std::vector<BigInt> amounts(4, coins(unit));
        const auto tx = apgc::create_transaction(w.pp, w.accounts[3], amounts, w.ledger,
                                                 3, {0, 2, 4, 7}, w.solver);
        ASSERT_TRUE(apgc::apply_transaction(w.pp, tx, w.ledger));
        apgc::refresh_account(w.pp, w.accounts[3], w.ledger[3], w.solver);
        EXPECT_EQ(w.accounts[3].amount, coins(6 * unit));
    }
}

TEST(AnonymousPGCStandaloneTest, BulletproofsPlusPlusSingleReceiverAndNoDecoys) {
    for (const auto n : {2U, 4U}) {
        Wallets w(n, n - 1, 8);
        const auto bpp = apgc::setup_bp_plus_plus(w.pp, n, n - 1);
        EXPECT_EQ(bpp.positive.has_value(), n > 2);
        std::vector<std::size_t> indices(n - 1);
        std::iota(indices.begin(), indices.end(), 0);
        const auto tx = apgc::create_transaction(bpp, w.accounts.back(),
            std::vector<BigInt>(n - 1, coins(1)), w.ledger, n - 1, indices, w.solver);
        EXPECT_EQ(tx.proof.positive.has_value(), n > 2);
        std::ostringstream wire;
        wire << tx;
        auto copy = apgc::initialize_transaction(bpp);
        ASSERT_TRUE(apgc::decode_transaction(bpp, wire.view(), copy));
        ASSERT_TRUE(apgc::apply_transaction(bpp, copy, w.ledger));
        std::vector<std::uint64_t> balances(n, 101);
        balances.back() = 100 - (n - 1);
        w.check_balances(balances);
    }
}

TEST(AnonymousPGCStandaloneTest, BulletproofsPlusPlusPreservesFullWidthAmounts) {
    // Move 2^bits - 1 coins in one transfer.
    // Both endpoint balances occur before and after the transaction, in opposite accounts.
    for (const auto bits : {8U, 16U, 32U}) {
        const auto pp = apgc::setup_bp_plus_plus(kCurve, 2, 1, bits);
        const auto maximum = coins((std::uint64_t{1} << bits) - 1);
        const auto solver = apgc::make_balance_solver(pp);
        auto payer = apgc::create_account(pp, "payer", maximum);
        auto payee = apgc::create_account(pp, "payee", coins(0));
        std::vector<apgc::LedgerEntry> entries{
            apgc::ledger_entry(payer), apgc::ledger_entry(payee)};
        const auto tx = apgc::create_transaction(pp, payer, {maximum}, entries, 0, {1}, solver);
        ASSERT_TRUE(apgc::apply_transaction(pp, tx, entries));
        apgc::refresh_account(pp, payer, entries[0], solver);
        apgc::refresh_account(pp, payee, entries[1], solver);
        EXPECT_EQ(payer.amount, coins(0));
        EXPECT_EQ(payee.amount, maximum);
    }
    EXPECT_THROW(apgc::setup_bp_plus_plus(kCurve, 3, 1), std::invalid_argument);
    EXPECT_THROW(apgc::setup_bp_plus_plus(kCurve, 4, 0), std::invalid_argument);
    EXPECT_THROW(apgc::setup_bp_plus_plus(kCurve, 4, 4), std::invalid_argument);
    EXPECT_THROW(apgc::setup_bp_plus_plus(kCurve, 4, 1, 12), std::invalid_argument);
    EXPECT_THROW(apgc::setup_bp_plus_plus(NID_secp256k1, 4, 1), std::invalid_argument);
    const auto other = apgc::setup(NID_secp256k1, 4, 1, 8);
    EXPECT_THROW(apgc::setup_bp_plus_plus(other, 4, 1), std::invalid_argument);
}

class SolvencyProofTest : public ::testing::Test {
protected:
    SolvencyProofTest() : enc(encryption::setup(NID_X9_62_prime256v1, 8)),
        pp(solvency::setup(enc, 4)) {
        // All four accounts start with 100 coins.
        // For position zero the authorization proof bounds 100 - 9, and the debit proof bounds 9.
        for (std::size_t j = 0; j < 4; ++j) {
            const std::pair<encryption::PublicKey, encryption::SecretKey> key =
                encryption::keygen(enc);
            keys.push_back(key.first.y);
            secrets.push_back(key.second.x);
            randomness.push_back(enc.ring_ctx->gen_random());
            const ZnElement amount = j == 0 ? -ZnElement(enc.ring_ctx, BigInt(uint64_t{9})) :
                ZnElement(enc.ring_ctx, BigInt(uint64_t{j == 1 ? 0 : j + 2}));
            values.push_back(amount);
            transfers.push_back(encryption::encrypt(enc, key.first, amount, randomness.back()));
            balances.push_back(encryption::encrypt(enc, key.first, ZnElement(enc.ring_ctx,
                BigInt(uint64_t{100}))));
        }
        statement = {keys, balances, transfers};
        witness = {secrets[0], 0, ZnElement(enc.ring_ctx, BigInt(uint64_t{91})), values[0],
            randomness[0]};
    }
    encryption::PublicParameters enc;
    solvency::PublicParameters pp;
    std::vector<ECPoint> keys;
    std::vector<ZnElement> secrets, randomness, values;
    std::vector<encryption::Ciphertext> transfers, balances;
    solvency::Statement statement;
    solvency::Witness witness;
};

TEST_F(SolvencyProofTest, AcceptsValidRelationAndAssociatedContext) {
    const solvency::Proof proof = solvency::prove(pp, statement, witness, "payment");
    EXPECT_TRUE(solvency::verify(pp, statement, proof, "payment"));
    EXPECT_FALSE(solvency::verify(pp, statement, proof, "other-payment"));
}

TEST_F(SolvencyProofTest, RejectsChangedPublicInput) {
    const solvency::Proof proof = solvency::prove(pp, statement, witness);
    statement.transfers[0].c2 = statement.transfers[0].c2 + enc.h;
    EXPECT_FALSE(solvency::verify(pp, statement, proof));
}

TEST_F(SolvencyProofTest, RejectsWrongWitness) {
    witness.post_balance += enc.ring_ctx->get_one();
    const solvency::Proof proof = solvency::prove(pp, statement, witness);
    EXPECT_FALSE(solvency::verify(pp, statement, proof));
}

TEST_F(SolvencyProofTest, FreshMasksAndResponseTampering) {
    solvency::Proof proof = solvency::prove(pp, statement, witness);
    const solvency::Proof other = solvency::prove(pp, statement, witness);
    EXPECT_NE(proof, other);
    proof.debit.z_s += enc.ring_ctx->get_one();
    EXPECT_FALSE(solvency::verify(pp, statement, proof));
}

TEST_F(SolvencyProofTest, SerializationRoundTripAndTruncation) {
    const solvency::Proof proof = solvency::prove(pp, statement, witness);
    std::ostringstream output;
    output << proof;
    solvency::Proof decoded = solvency::initialize_proof(pp);
    std::istringstream input(output.str());
    input >> decoded;
    ASSERT_TRUE(input);
    EXPECT_EQ(proof, decoded);
    EXPECT_TRUE(solvency::verify(pp, statement, decoded));
    for (const std::size_t length : {std::size_t{0}, output.str().size() / 2,
        output.str().size() - 1}) {
        std::istringstream truncated(output.str().substr(0, length));
        decoded = solvency::initialize_proof(pp);
        truncated >> decoded;
        EXPECT_TRUE(truncated.fail());
    }
}

TEST_F(SolvencyProofTest, RejectsMalformedDimensions) {
    const solvency::Proof proof = solvency::prove(pp, statement, witness);
    statement.transfers.pop_back();
    EXPECT_FALSE(solvency::verify(pp, statement, proof));
}

TEST_F(SolvencyProofTest, ChecksConfiguredDebitWidth) {
    // Fix the updated balance and vary the payment across the endpoints of [1, 255].
    for (const std::uint64_t amount : {uint64_t{0}, uint64_t{1}, uint64_t{255},
        uint64_t{256}}) {
        witness.transfer_value = -ZnElement(enc.ring_ctx, BigInt(amount));
        statement.transfers[0] = encryption::encrypt(enc, {keys[0]}, witness.transfer_value,
            witness.transfer_randomness);
        statement.balances[0] = encryption::encrypt(enc, {keys[0]},
            witness.post_balance - witness.transfer_value);
        EXPECT_EQ(solvency::verify(pp, statement, solvency::prove(pp, statement, witness)),
            amount > 0 && amount < 256ULL);
    }
}

TEST_F(SolvencyProofTest, RequiresAuthorizationForTheDebitedPosition) {
    witness.secret_key = secrets[1];
    EXPECT_FALSE(solvency::verify(pp, statement, solvency::prove(pp, statement, witness)));
    witness.secret_key = secrets[0];
    witness.transfer_randomness = randomness[1];
    EXPECT_FALSE(solvency::verify(pp, statement, solvency::prove(pp, statement, witness)));
}

TEST_F(SolvencyProofTest, RejectsTwoValidProofsAtDifferentPositions) {
    // Both positions have a negative transfer.
    // The two proofs must still refer to the same sender through S.
    statement.transfers[1] = encryption::encrypt(enc, {keys[1]}, values[0], randomness[1]);
    const auto first = solvency::prove(pp, statement, witness);
    witness.index = 1;
    witness.secret_key = secrets[1];
    witness.transfer_randomness = randomness[1];
    const auto second = solvency::prove(pp, statement, witness);
    ASSERT_TRUE(solvency::verify(pp, statement, first));
    ASSERT_TRUE(solvency::verify(pp, statement, second));
    auto mixed = first;
    mixed.debit = second.debit;
    EXPECT_FALSE(solvency::verify(pp, statement, mixed));
    mixed.selector = second.selector;
    EXPECT_FALSE(solvency::verify(pp, statement, mixed));
}

TEST_F(SolvencyProofTest, AcceptsZeroPostBalanceAndRejectsUnderflow) {
    // Spending the entire balance gives the identity h*0.
    statement.balances[0] = encryption::encrypt(enc, {keys[0]}, -witness.transfer_value);
    witness.post_balance = enc.ring_ctx->get_zero();
    EXPECT_TRUE(solvency::verify(pp, statement, solvency::prove(pp, statement, witness)));
    witness.post_balance = -enc.ring_ctx->get_one();
    statement.balances[0] = encryption::encrypt(
        enc, {keys[0]}, witness.post_balance - witness.transfer_value);
    EXPECT_FALSE(solvency::verify(pp, statement, solvency::prove(pp, statement, witness)));
}

TEST_F(SolvencyProofTest, ChecksTheCommonSelectorAndAmountWidth) {
    const auto bpp = solvency::setup_bp_plus_plus(enc, 4);
    const auto proof = solvency::prove(bpp, statement, witness);
    auto changed = bpp;
    std::swap(changed.debit.selector.vector_g[1], changed.debit.selector.vector_g[2]);
    EXPECT_FALSE(solvency::verify(changed, statement, proof));
    EXPECT_THROW(solvency::prove(changed, statement, witness), std::invalid_argument);
    changed = bpp;
    changed.debit.range.circuit.range_bits = 16;
    EXPECT_FALSE(solvency::verify(changed, statement, proof));
    EXPECT_THROW(solvency::prove(changed, statement, witness), std::invalid_argument);
    EXPECT_THROW(solvency::initialize_proof(changed), std::invalid_argument);
    changed = bpp;
    changed.sender.selector.group_ctx.reset();
    EXPECT_THROW(solvency::initialize_proof(changed), std::invalid_argument);
    pp.debit.selector.ring_ctx.reset();
    EXPECT_THROW(solvency::initialize_proof(pp), std::invalid_argument);
}

TEST_F(SolvencyProofTest, BulletproofsPlusPlusRequiresTheSameSender) {
    const auto bpp = solvency::setup_bp_plus_plus(enc, 4);
    // Give two positions the same debit and resulting balance.
    // Each has a valid solvency witness, so the combined proof must also check the common index.
    statement.transfers[1] = encryption::encrypt(enc, {keys[1]}, values[0], randomness[1]);
    const auto first = solvency::prove(bpp, statement, witness);
    witness.index = 1;
    witness.secret_key = secrets[1];
    witness.transfer_randomness = randomness[1];
    const auto second = solvency::prove(bpp, statement, witness);
    ASSERT_TRUE(solvency::verify(bpp, statement, first));
    ASSERT_TRUE(solvency::verify(bpp, statement, second));

    // Each debit proof is bound to its own authorization proof.
    // Changing S as well as the debit still leaves the wrong authorization proof.
    auto mixed = first;
    mixed.debit = second.debit;
    EXPECT_FALSE(solvency::verify(bpp, statement, mixed));
    mixed.selector = second.selector;
    EXPECT_FALSE(solvency::verify(bpp, statement, mixed));
    witness.post_balance = -enc.ring_ctx->get_one();
    EXPECT_THROW(solvency::prove(bpp, statement, witness), std::invalid_argument);
    witness.post_balance = enc.ring_ctx->get_zero();
    witness.transfer_value = enc.ring_ctx->get_zero();
    EXPECT_THROW(solvency::prove(bpp, statement, witness), std::invalid_argument);
}

} // namespace
