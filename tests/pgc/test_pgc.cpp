#include <gtest/gtest.h>

#include <taihang/cryptocurrency/pgc.hpp>

#include <cstdio>
#include <openssl/obj_mac.h>

namespace {

using taihang::BigInt;
using taihang::ZnElement;
using taihang::cryptocurrency::pgc::Account;
using taihang::cryptocurrency::pgc::PublicParameters;

TEST(Pgc, SetupAndAccountCreation) {
    const auto [pp, supervisor] =
        taihang::cryptocurrency::pgc::setup_with_supervisor(NID_X9_62_prime256v1, 8, 1);
    EXPECT_EQ(pp.range_bits, 8U);
    EXPECT_EQ(pp.max_receivers, 1U);
    EXPECT_FALSE(pp.supervisor_public_key.y.is_at_infinity());
    const ZnElement balance = pp.encryption.ring_ctx->get_one() +
                              pp.encryption.ring_ctx->get_one();
    const Account account = taihang::cryptocurrency::pgc::create_account(pp, "alice", balance);
    EXPECT_EQ(account.identity, "alice");
    EXPECT_TRUE(account.balance.has_value());
}

TEST(Pgc, OneToOneTransactionAndSerialization) {
    const auto [pp, supervisor] =
        taihang::cryptocurrency::pgc::setup_with_supervisor(NID_X9_62_prime256v1, 8, 1);
    Account sender = taihang::cryptocurrency::pgc::create_account(
        pp, "alice", ZnElement(pp.encryption.ring_ctx, BigInt(16)));
    Account receiver = taihang::cryptocurrency::pgc::create_account(
        pp, "bob", pp.encryption.ring_ctx->get_zero());
    const auto tx = taihang::cryptocurrency::pgc::create_transaction(
        pp, sender, receiver.public_key, ZnElement(pp.encryption.ring_ctx, BigInt(3)));
    ASSERT_TRUE(taihang::cryptocurrency::pgc::verify_transaction(pp, tx));

    const std::string tx_file = "pgc_test_transaction.bin";
    ASSERT_TRUE(taihang::cryptocurrency::pgc::save_transaction(tx, tx_file));
    taihang::cryptocurrency::pgc::Transaction recovered;
    ASSERT_TRUE(taihang::cryptocurrency::pgc::load_transaction(recovered, pp, tx_file));
    EXPECT_TRUE(taihang::cryptocurrency::pgc::verify_transaction(pp, recovered));
    std::remove(tx_file.c_str());

    EXPECT_TRUE(taihang::cryptocurrency::pgc::apply_transaction(pp, tx, sender, receiver));
    EXPECT_FALSE(sender.balance.has_value());
    EXPECT_FALSE(receiver.balance.has_value());
}

TEST(Pgc, MultiRecipientTransaction) {
    const auto [pp, supervisor] =
        taihang::cryptocurrency::pgc::setup_with_supervisor(NID_X9_62_prime256v1, 8, 3);
    Account sender = taihang::cryptocurrency::pgc::create_account(
        pp, "alice", ZnElement(pp.encryption.ring_ctx, BigInt(32)));
    Account first = taihang::cryptocurrency::pgc::create_account(
        pp, "bob", pp.encryption.ring_ctx->get_zero());
    Account second = taihang::cryptocurrency::pgc::create_account(
        pp, "carol", pp.encryption.ring_ctx->get_zero());
    Account third = taihang::cryptocurrency::pgc::create_account(
        pp, "dave", pp.encryption.ring_ctx->get_zero());
    const std::vector<ZnElement> amounts{
        ZnElement(pp.encryption.ring_ctx, BigInt(3)),
        ZnElement(pp.encryption.ring_ctx, BigInt(5)),
        ZnElement(pp.encryption.ring_ctx, BigInt(7))};
    const auto tx = taihang::cryptocurrency::pgc::create_multi_recipient_transaction(
        pp, sender, {first.public_key, second.public_key, third.public_key}, amounts);
    EXPECT_TRUE(taihang::cryptocurrency::pgc::verify_multi_recipient_transaction(pp, tx));
    std::vector<Account> receivers{first, second, third};
    EXPECT_TRUE(taihang::cryptocurrency::pgc::apply_multi_recipient_transaction(
        pp, tx, sender, receivers));
}

} // namespace
