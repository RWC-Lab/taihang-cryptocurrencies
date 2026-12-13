/****************************************************************************
 * @file      pgc.cpp
 * @brief     PGC confidential-transaction implementation.
 *
 * PGC is the application-layer successor of Kunlun's ADCP construction.
 * A transaction carries the encrypted sender state, recipient ciphertexts,
 * and the proofs needed by a ledger to validate the state transition.  The
 * ledger, rather than this cryptographic module, is responsible for replay
 * protection and ordering; consequently no serial number is part of a PGC
 * transaction.
 ****************************************************************************/

#include <taihang/cryptocurrency/pgc.hpp>

#include <taihang/common/check.hpp>

#include <algorithm>
#include <bit>
#include <cstdint>
#include <fstream>
#include <limits>
#include <sstream>
#include <utility>

namespace taihang::cryptocurrency::pgc {
namespace {

bool is_power_of_two(std::size_t n) { return n != 0 && (n & (n - 1)) == 0; }

std::size_t next_power_of_two(std::size_t n) {
    std::size_t result = 1;
    while (result < n) {
        TAIHANG_ASSERT(result <= std::numeric_limits<std::size_t>::max() / 2,
                       "pgc: aggregation size overflows");
        result <<= 1;
    }
    return result;
}

void write_size(std::ostream& os, std::size_t n) {
    const std::uint64_t value = static_cast<std::uint64_t>(n);
    os.write(reinterpret_cast<const char*>(&value), sizeof(value));
}

bool read_size(std::istream& is, std::size_t& n) {
    std::uint64_t value = 0;
    if (!is.read(reinterpret_cast<char*>(&value), sizeof(value)) ||
        value > std::numeric_limits<std::size_t>::max()) {
        is.setstate(std::ios::failbit);
        return false;
    }
    n = static_cast<std::size_t>(value);
    return true;
}

void write_string(std::ostream& os, std::string_view value) {
    write_size(os, value.size());
    os.write(value.data(), static_cast<std::streamsize>(value.size()));
}

bool read_string(std::istream& is, std::string& value) {
    std::size_t size = 0;
    if (!read_size(is, size)) return false;
    value.resize(size);
    return static_cast<bool>(is.read(value.data(), static_cast<std::streamsize>(size)));
}

void initialize_ciphertext(pke::twisted_elgamal::Ciphertext& ct,
                           const std::shared_ptr<ECGroup>& group) {
    ct.c1 = ECPoint(group);
    ct.c2 = ECPoint(group);
}

void initialize_mr_ciphertext(pke::twisted_elgamal::MrCiphertext& ct,
                              const std::shared_ptr<ECGroup>& group,
                              std::size_t recipients) {
    ct.vec_c1.assign(recipients, ECPoint(group));
    ct.c2 = ECPoint(group);
}

void initialize_plaintext_equality(zkp::nizk::twisted_elgamal_plaintext_equality::Proof& proof,
                                  const std::shared_ptr<ECGroup>& group,
                                  const std::shared_ptr<Zn>& ring,
                                  std::size_t recipients) {
    proof.vec_c1.assign(recipients, ECPoint(group));
    proof.c2 = ECPoint(group);
    proof.z = ZnElement(ring);
    proof.t = ZnElement(ring);
}

void initialize_plaintext_knowledge(zkp::nizk::twisted_elgamal_plaintext_knowledge::Proof& proof,
                                    const std::shared_ptr<ECGroup>& group,
                                    const std::shared_ptr<Zn>& ring) {
    proof.c1 = ECPoint(group);
    proof.c2 = ECPoint(group);
    proof.z1 = ZnElement(ring);
    proof.z2 = ZnElement(ring);
}

void initialize_dlog_equality(zkp::nizk::dlog_equality::Proof& proof,
                             const std::shared_ptr<ECGroup>& group,
                             const std::shared_ptr<Zn>& ring) {
    proof.c1 = ECPoint(group);
    proof.c2 = ECPoint(group);
    proof.z = ZnElement(ring);
}

void initialize_dlog_knowledge(zkp::nizk::dlog_knowledge::Proof& proof,
                               const std::shared_ptr<ECGroup>& group,
                               const std::shared_ptr<Zn>& ring) {
    proof.c = ECPoint(group);
    proof.z = ZnElement(ring);
}

void initialize_bulletproof(zkp::range_proofs::bulletproof::Proof& proof,
                            const PublicParameters& pp) {
    const auto& group = pp.encryption.group_ctx;
    const auto& ring = pp.encryption.ring_ctx;
    proof.a = ECPoint(group);
    proof.s = ECPoint(group);
    proof.t1 = ECPoint(group);
    proof.t2 = ECPoint(group);
    proof.taux = ZnElement(ring);
    proof.mu = ZnElement(ring);
    proof.t = ZnElement(ring);
    const std::size_t rounds = static_cast<std::size_t>(
        std::countr_zero(pp.range.vector_length));
    proof.inner_product.left.assign(rounds, ECPoint(group));
    proof.inner_product.right.assign(rounds, ECPoint(group));
    proof.inner_product.a = ZnElement(ring);
    proof.inner_product.b = ZnElement(ring);
}

void initialize_transaction(Transaction& tx, const PublicParameters& pp) {
    const auto& group = pp.encryption.group_ctx;
    const auto& ring = pp.encryption.ring_ctx;
    initialize_ciphertext(tx.sender_balance_ciphertext, group);
    tx.sender.y = ECPoint(group);
    tx.receiver.y = ECPoint(group);
    initialize_mr_ciphertext(tx.transfer_ciphertext, group, 3);
    initialize_plaintext_equality(tx.transfer_plaintext_equality, group, ring, 3);
    initialize_bulletproof(tx.balance_range, pp);
    initialize_ciphertext(tx.refreshed_sender_balance_ciphertext, group);
    initialize_plaintext_knowledge(tx.refreshed_balance_knowledge, group, ring);
    initialize_dlog_equality(tx.refresh_correctness, group, ring);
}

void initialize_multi_transaction(MultiRecipientTransaction& tx,
                                  const PublicParameters& pp,
                                  std::size_t recipients) {
    const auto& group = pp.encryption.group_ctx;
    const auto& ring = pp.encryption.ring_ctx;
    initialize_ciphertext(tx.sender_balance_ciphertext, group);
    tx.sender.y = ECPoint(group);
    initialize_ciphertext(tx.sender_transfer_ciphertext, group);
    tx.receivers.assign(recipients, pke::twisted_elgamal::PublicKey{ECPoint(group)});
    tx.receiver_transfer_ciphertexts.resize(recipients);
    for (auto& ct : tx.receiver_transfer_ciphertexts)
        initialize_mr_ciphertext(ct, group, 2);
    tx.transfer_plaintext_equalities.resize(recipients);
    for (auto& proof : tx.transfer_plaintext_equalities)
        initialize_plaintext_equality(proof, group, ring, 2);
    initialize_bulletproof(tx.balance_range, pp);
    initialize_ciphertext(tx.refreshed_sender_balance_ciphertext, group);
    initialize_plaintext_knowledge(tx.refreshed_balance_knowledge, group, ring);
    initialize_dlog_knowledge(tx.balance_conservation, group, ring);
    initialize_dlog_equality(tx.refresh_correctness, group, ring);
}

zkp::range_proofs::bulletproof::PublicParameters make_range_parameters(
    const pke::twisted_elgamal::PublicParameters& encryption_pp,
    std::size_t range_bits,
    std::size_t max_receivers) {
    auto range = zkp::range_proofs::bulletproof::setup(encryption_pp.curve_id, range_bits,
                                    next_power_of_two(max_receivers + 1));
    // In exponential twisted ElGamal, c2 = g*r + h*v is already a Pedersen
    // commitment. Reusing g and h lets the Bulletproof operate directly on
    // ciphertext components without an additional commitment or link proof.
    // zkp::range_proofs::bulletproof::setup creates its own ECGroup. Rebind every generated
    // point to the encryption group before replacing the contexts; copying an
    // ECPoint alone would leave its OpenSSL point attached to the old group.
    const auto rebind = [&](const ECPoint& point) {
        ECPoint result(encryption_pp.group_ctx);
        result.from_bytes(point.to_bytes());
        return result;
    };
    for (auto& point : range.vector_g) point = rebind(point);
    for (auto& point : range.vector_h) point = rebind(point);
    range.u = rebind(range.u);
    range.group_ctx = encryption_pp.group_ctx;
    range.ring_ctx = encryption_pp.ring_ctx;
    range.g = encryption_pp.g;
    range.h = encryption_pp.h;
    return range;
}

std::string parameter_context(const PublicParameters& pp) {
    std::ostringstream out;
    out << "TAIHANG-PGC-V1" << pp.curve_id << pp.range_bits
        << pp.max_receivers << pp.encryption.g << pp.encryption.h
        << pp.supervisor_public_key.y;
    return out.str();
}

std::string transaction_memo_context(const PublicParameters& pp,
                                     const Transaction& tx) {
    std::ostringstream out;
    out << parameter_context(pp) << tx.sender_balance_ciphertext
        << tx.sender.y << tx.receiver.y << tx.transfer_ciphertext;
    return out.str();
}

std::string multi_memo_context(const PublicParameters& pp,
                               const MultiRecipientTransaction& tx) {
    std::ostringstream out;
    out << parameter_context(pp) << tx.sender_balance_ciphertext << tx.sender.y
        << tx.sender_transfer_ciphertext << tx.receivers.size();
    for (const auto& receiver : tx.receivers) out << receiver.y;
    for (const auto& transfer : tx.receiver_transfer_ciphertexts) out << transfer;
    return out.str();
}

std::string full_transaction_context(const PublicParameters& pp,
                                     const Transaction& tx) {
    std::ostringstream out;
    out << transaction_memo_context(pp, tx) << tx.transfer_plaintext_equality
        << tx.balance_range << tx.refreshed_sender_balance_ciphertext
        << tx.refreshed_balance_knowledge;
    return out.str();
}

std::string full_multi_context(const PublicParameters& pp,
                               const MultiRecipientTransaction& tx) {
    std::ostringstream out;
    out << multi_memo_context(pp, tx);
    for (const auto& proof : tx.transfer_plaintext_equalities) out << proof;
    out << tx.balance_range << tx.refreshed_sender_balance_ciphertext
        << tx.refreshed_balance_knowledge << tx.balance_conservation;
    return out.str();
}

pke::twisted_elgamal::Ciphertext subtract_transfer(const pke::twisted_elgamal::Ciphertext& balance,
                                         const pke::twisted_elgamal::MrCiphertext& transfer,
                                         std::size_t index) {
    return {balance.c1 - transfer.vec_c1.at(index), balance.c2 - transfer.c2};
}

void validate_amount(const PublicParameters& pp, const ZnElement& amount) {
    TAIHANG_ASSERT(amount.value < pp.maximum_coins,
                   "pgc: amount is outside the configured range");
}

void validate_receivers(const PublicParameters& pp, std::size_t count) {
    TAIHANG_ASSERT(count != 0 && is_power_of_two(count + 1),
                   "pgc: receiver count plus one must be a power of two");
    TAIHANG_ASSERT(count <= pp.max_receivers,
                   "pgc: receiver count exceeds setup capacity");
}

zkp::nizk::dlog_equality::PublicParameters dlog_equality_parameters(const PublicParameters& pp) {
    auto parameters = zkp::nizk::dlog_equality::setup(pp.curve_id);
    parameters.group_ctx = pp.encryption.group_ctx;
    parameters.ring_ctx = pp.encryption.ring_ctx;
    return parameters;
}

zkp::nizk::dlog_knowledge::PublicParameters dlog_knowledge_parameters(const PublicParameters& pp) {
    auto parameters = zkp::nizk::dlog_knowledge::setup(pp.curve_id);
    parameters.group_ctx = pp.encryption.group_ctx;
    parameters.ring_ctx = pp.encryption.ring_ctx;
    return parameters;
}

} // namespace

PublicParameters setup(int curve_id, std::size_t range_bits,
                       std::size_t max_receivers) {
    TAIHANG_ASSERT(range_bits > 0 && range_bits < 63 && is_power_of_two(range_bits),
                   "pgc: range_bits must be a positive power of two below 63");
    TAIHANG_ASSERT(max_receivers > 0 && is_power_of_two(max_receivers + 1),
                   "pgc: max_receivers + 1 must be a power of two");
    PublicParameters pp;
    pp.curve_id = curve_id;
    pp.range_bits = range_bits;
    pp.max_receivers = max_receivers;
    pp.maximum_coins = BigInt(uint64_t{1} << range_bits);
    pp.encryption = pke::twisted_elgamal::setup(curve_id, range_bits);
    pp.range = make_range_parameters(pp.encryption, range_bits, max_receivers);
    pp.supervisor_public_key.y = ECPoint(pp.encryption.group_ctx);
    pp.supervisor_public_key.y.set_infinity();
    return pp;
}

std::pair<PublicParameters, SupervisorParameters> setup_with_supervisor(
    int curve_id, std::size_t range_bits, std::size_t max_receivers) {
    auto pp = setup(curve_id, range_bits, max_receivers);
    auto keys = pke::twisted_elgamal::keygen(pp.encryption);
    pp.supervisor_public_key = keys.first;
    return {std::move(pp), SupervisorParameters{std::move(keys.second)}};
}

void initialize(const PublicParameters& pp) {
    TAIHANG_ASSERT(pp.encryption.group_ctx && pp.encryption.ring_ctx,
                   "pgc: public parameters are not initialized");
}

Account create_account(const PublicParameters& pp, std::string identity,
                       const ZnElement& initial_balance) {
    validate_amount(pp, initial_balance);
    auto keys = pke::twisted_elgamal::keygen(pp.encryption);
    const ZnElement randomness = pp.encryption.ring_ctx->gen_random();
    return {std::move(identity), keys.first, keys.second,
            pke::twisted_elgamal::encrypt(pp.encryption, keys.first, initial_balance, randomness),
            initial_balance};
}

ZnElement reveal_balance(const PublicParameters& pp, const Account& account,
                         const dlog::BSGSSolver& solver) {
    return pke::twisted_elgamal::decrypt_exp(pp.encryption, account.secret_key,
                                   account.balance_ciphertext, solver);
}

Transaction create_transaction(const PublicParameters& pp, const Account& sender,
                               const pke::twisted_elgamal::PublicKey& receiver,
                               const ZnElement& amount, std::string_view context) {
    validate_amount(pp, amount);
    TAIHANG_ASSERT(sender.balance.has_value(),
                   "pgc: sender balance cache is required for proving");
    TAIHANG_ASSERT(amount.value <= sender.balance->value,
                   "pgc: sender balance is insufficient");
    Transaction tx;
    tx.sender_balance_ciphertext = sender.balance_ciphertext;
    tx.sender = sender.public_key;
    tx.receiver = receiver;
    const ZnElement transfer_randomness = pp.encryption.ring_ctx->gen_random();
    tx.transfer_ciphertext = pke::twisted_elgamal::encrypt(
        pp.encryption, {sender.public_key, receiver, pp.supervisor_public_key},
        amount, transfer_randomness);
    const std::string proof_context = std::string(context) + transaction_memo_context(pp, tx);
    tx.transfer_plaintext_equality = zkp::nizk::twisted_elgamal_plaintext_equality::prove(
        zkp::nizk::twisted_elgamal_plaintext_equality::setup(pp.encryption),
        {{sender.public_key.y, receiver.y, pp.supervisor_public_key.y}, tx.transfer_ciphertext},
        {amount, transfer_randomness}, proof_context);

    const pke::twisted_elgamal::Ciphertext updated = subtract_transfer(
        sender.balance_ciphertext, tx.transfer_ciphertext, 0);
    const ZnElement remaining = *sender.balance - amount;
    const ZnElement refresh_randomness = pp.encryption.ring_ctx->gen_random();
    tx.refreshed_sender_balance_ciphertext = pke::twisted_elgamal::re_enc(
        pp.encryption, sender.public_key, sender.secret_key, updated, refresh_randomness);
    tx.refreshed_balance_knowledge = zkp::nizk::twisted_elgamal_plaintext_knowledge::prove(
        zkp::nizk::twisted_elgamal_plaintext_knowledge::setup(pp.encryption),
        {sender.public_key.y, tx.refreshed_sender_balance_ciphertext},
        {remaining, refresh_randomness}, proof_context);
    tx.balance_range = zkp::range_proofs::bulletproof::prove(
        pp.range,
        {{tx.transfer_ciphertext.c2, tx.refreshed_sender_balance_ciphertext.c2}},
        {{transfer_randomness, refresh_randomness}, {amount, remaining}}, proof_context);

    const pke::twisted_elgamal::Ciphertext delta = updated - tx.refreshed_sender_balance_ciphertext;
    tx.refresh_correctness = zkp::nizk::dlog_equality::prove(
        dlog_equality_parameters(pp),
        {delta.c2, delta.c1, pp.encryption.g, sender.public_key.y},
        {sender.secret_key.x}, std::string(context) + full_transaction_context(pp, tx));
    return tx;
}

bool verify_transaction(const PublicParameters& pp, const Transaction& tx,
                        std::string_view context) {
    const std::string proof_context = std::string(context) + transaction_memo_context(pp, tx);
    const bool equality = zkp::nizk::twisted_elgamal_plaintext_equality::verify(
        zkp::nizk::twisted_elgamal_plaintext_equality::setup(pp.encryption),
        {{tx.sender.y, tx.receiver.y, pp.supervisor_public_key.y}, tx.transfer_ciphertext},
        tx.transfer_plaintext_equality, proof_context);
    const bool knowledge = zkp::nizk::twisted_elgamal_plaintext_knowledge::verify(
        zkp::nizk::twisted_elgamal_plaintext_knowledge::setup(pp.encryption),
        {tx.sender.y, tx.refreshed_sender_balance_ciphertext},
        tx.refreshed_balance_knowledge, proof_context);
    const bool range = zkp::range_proofs::bulletproof::verify(
        pp.range, {{tx.transfer_ciphertext.c2, tx.refreshed_sender_balance_ciphertext.c2}},
        tx.balance_range, proof_context);
    const pke::twisted_elgamal::Ciphertext updated = subtract_transfer(
        tx.sender_balance_ciphertext, tx.transfer_ciphertext, 0);
    const pke::twisted_elgamal::Ciphertext delta = updated - tx.refreshed_sender_balance_ciphertext;
    const bool refresh = zkp::nizk::dlog_equality::verify(
        dlog_equality_parameters(pp),
        {delta.c2, delta.c1, pp.encryption.g, tx.sender.y}, tx.refresh_correctness,
        std::string(context) + full_transaction_context(pp, tx));
    return equality && knowledge && range && refresh;
}

bool apply_transaction(const PublicParameters& pp, const Transaction& tx,
                       Account& sender, Account& receiver, std::string_view context) {
    if (tx.sender.y != sender.public_key.y || tx.receiver.y != receiver.public_key.y ||
        !verify_transaction(pp, tx, context)) return false;
    sender.balance_ciphertext = subtract_transfer(sender.balance_ciphertext,
                                                   tx.transfer_ciphertext, 0);
    sender.balance.reset();
    receiver.balance_ciphertext = receiver.balance_ciphertext +
        pke::twisted_elgamal::Ciphertext{tx.transfer_ciphertext.vec_c1.at(1), tx.transfer_ciphertext.c2};
    receiver.balance.reset();
    return true;
}

ZnElement supervise_transaction(const PublicParameters& pp,
                                const SupervisorParameters& supervisor,
                                const Transaction& tx,
                                const dlog::BSGSSolver& solver) {
    return pke::twisted_elgamal::decrypt_exp(
        pp.encryption, supervisor.supervisor_secret_key,
        {tx.transfer_ciphertext.vec_c1.at(2), tx.transfer_ciphertext.c2}, solver);
}

MultiRecipientTransaction create_multi_recipient_transaction(
    const PublicParameters& pp, const Account& sender,
    const std::vector<pke::twisted_elgamal::PublicKey>& receivers,
    const std::vector<ZnElement>& amounts, std::string_view context) {
    validate_receivers(pp, receivers.size());
    TAIHANG_ASSERT(receivers.size() == amounts.size(),
                   "pgc: receiver and amount vectors differ in length");
    TAIHANG_ASSERT(sender.balance.has_value(), "pgc: sender balance cache is required");
    ZnElement total = pp.encryption.ring_ctx->get_zero();
    for (const auto& amount : amounts) { validate_amount(pp, amount); total += amount; }
    TAIHANG_ASSERT(total.value <= sender.balance->value,
                   "pgc: sender balance is insufficient");

    MultiRecipientTransaction tx;
    tx.sender_balance_ciphertext = sender.balance_ciphertext;
    tx.sender = sender.public_key;
    tx.receivers = receivers;
    const ZnElement sender_r = pp.encryption.ring_ctx->gen_random();
    tx.sender_transfer_ciphertext = pke::twisted_elgamal::encrypt(
        pp.encryption, sender.public_key, total, sender_r);
    tx.receiver_transfer_ciphertexts.resize(receivers.size());
    tx.transfer_plaintext_equalities.resize(receivers.size());
    std::vector<ZnElement> receiver_randomness;
    receiver_randomness.reserve(receivers.size());
    for (std::size_t i = 0; i < receivers.size(); ++i) {
        const ZnElement r = pp.encryption.ring_ctx->gen_random();
        receiver_randomness.push_back(r);
        tx.receiver_transfer_ciphertexts[i] = pke::twisted_elgamal::encrypt(
            pp.encryption, {receivers[i], pp.supervisor_public_key}, amounts[i], r);
    }

    // Bind every proof to the completed public memo. In particular, compute
    // this only after all recipient ciphertexts have been populated.
    const std::string memo = std::string(context) + multi_memo_context(pp, tx);
    for (std::size_t i = 0; i < receivers.size(); ++i) {
        tx.transfer_plaintext_equalities[i] = zkp::nizk::twisted_elgamal_plaintext_equality::prove(
            zkp::nizk::twisted_elgamal_plaintext_equality::setup(pp.encryption),
            {{receivers[i].y, pp.supervisor_public_key.y}, tx.receiver_transfer_ciphertexts[i]},
            {amounts[i], receiver_randomness[i]}, memo);
    }

    const pke::twisted_elgamal::Ciphertext updated =
        sender.balance_ciphertext - tx.sender_transfer_ciphertext;
    const ZnElement remaining = *sender.balance - total;
    const ZnElement refresh_r = pp.encryption.ring_ctx->gen_random();
    tx.refreshed_sender_balance_ciphertext = pke::twisted_elgamal::re_enc(
        pp.encryption, sender.public_key, sender.secret_key, updated, refresh_r);
    tx.refreshed_balance_knowledge = zkp::nizk::twisted_elgamal_plaintext_knowledge::prove(
        zkp::nizk::twisted_elgamal_plaintext_knowledge::setup(pp.encryption),
        {sender.public_key.y, tx.refreshed_sender_balance_ciphertext},
        {remaining, refresh_r}, memo);

    zkp::range_proofs::bulletproof::Statement range_statement;
    zkp::range_proofs::bulletproof::Witness range_witness;
    range_statement.commitments.reserve(receivers.size() + 1);
    range_witness.randomness.reserve(receivers.size() + 1);
    range_witness.values.reserve(receivers.size() + 1);
    for (std::size_t i = 0; i < receivers.size(); ++i) {
        range_statement.commitments.push_back(tx.receiver_transfer_ciphertexts[i].c2);
        range_witness.randomness.push_back(receiver_randomness[i]);
        range_witness.values.push_back(amounts[i]);
    }
    range_statement.commitments.push_back(tx.refreshed_sender_balance_ciphertext.c2);
    range_witness.randomness.push_back(refresh_r);
    range_witness.values.push_back(remaining);
    tx.balance_range = zkp::range_proofs::bulletproof::prove(pp.range, range_statement,
                                         range_witness, memo);

    ECPoint difference = tx.sender_transfer_ciphertext.c2;
    ZnElement difference_randomness = sender_r;
    for (std::size_t i = 0; i < receivers.size(); ++i) {
        difference = difference - tx.receiver_transfer_ciphertexts[i].c2;
        difference_randomness -= receiver_randomness[i];
    }
    tx.balance_conservation = zkp::nizk::dlog_knowledge::prove(
        dlog_knowledge_parameters(pp), {pp.encryption.g, difference},
        {difference_randomness}, memo);

    const pke::twisted_elgamal::Ciphertext delta = updated - tx.refreshed_sender_balance_ciphertext;
    tx.refresh_correctness = zkp::nizk::dlog_equality::prove(
        dlog_equality_parameters(pp),
        {delta.c2, delta.c1, pp.encryption.g, sender.public_key.y},
        {sender.secret_key.x}, std::string(context) + full_multi_context(pp, tx));
    return tx;
}

bool verify_multi_recipient_transaction(const PublicParameters& pp,
                                       const MultiRecipientTransaction& tx,
                                       std::string_view context) {
    validate_receivers(pp, tx.receivers.size());
    if (tx.receiver_transfer_ciphertexts.size() != tx.receivers.size() ||
        tx.transfer_plaintext_equalities.size() != tx.receivers.size()) return false;
    const std::string memo = std::string(context) + multi_memo_context(pp, tx);
    bool valid = true;
    for (std::size_t i = 0; i < tx.receivers.size(); ++i) {
        valid = valid && zkp::nizk::twisted_elgamal_plaintext_equality::verify(
            zkp::nizk::twisted_elgamal_plaintext_equality::setup(pp.encryption),
            {{tx.receivers[i].y, pp.supervisor_public_key.y},
             tx.receiver_transfer_ciphertexts[i]},
            tx.transfer_plaintext_equalities[i], memo);
    }
    zkp::range_proofs::bulletproof::Statement range_statement;
    for (const auto& transfer : tx.receiver_transfer_ciphertexts)
        range_statement.commitments.push_back(transfer.c2);
    range_statement.commitments.push_back(tx.refreshed_sender_balance_ciphertext.c2);
    valid = valid && zkp::nizk::twisted_elgamal_plaintext_knowledge::verify(
        zkp::nizk::twisted_elgamal_plaintext_knowledge::setup(pp.encryption),
        {tx.sender.y, tx.refreshed_sender_balance_ciphertext},
        tx.refreshed_balance_knowledge, memo);
    valid = valid && zkp::range_proofs::bulletproof::verify(pp.range, range_statement,
                                         tx.balance_range, memo);
    ECPoint difference = tx.sender_transfer_ciphertext.c2;
    for (const auto& transfer : tx.receiver_transfer_ciphertexts)
        difference = difference - transfer.c2;
    valid = valid && zkp::nizk::dlog_knowledge::verify(
        dlog_knowledge_parameters(pp), {pp.encryption.g, difference},
        tx.balance_conservation, memo);
    const pke::twisted_elgamal::Ciphertext updated =
        tx.sender_balance_ciphertext - tx.sender_transfer_ciphertext;
    const pke::twisted_elgamal::Ciphertext delta = updated - tx.refreshed_sender_balance_ciphertext;
    valid = valid && zkp::nizk::dlog_equality::verify(
        dlog_equality_parameters(pp),
        {delta.c2, delta.c1, pp.encryption.g, tx.sender.y}, tx.refresh_correctness,
        std::string(context) + full_multi_context(pp, tx));
    return valid;
}

bool apply_multi_recipient_transaction(const PublicParameters& pp,
                                       const MultiRecipientTransaction& tx,
                                       Account& sender,
                                       std::vector<Account>& receivers,
                                       std::string_view context) {
    if (receivers.size() != tx.receivers.size() || tx.sender.y != sender.public_key.y)
        return false;
    for (std::size_t i = 0; i < receivers.size(); ++i)
        if (receivers[i].public_key.y != tx.receivers[i].y) return false;
    if (!verify_multi_recipient_transaction(pp, tx, context)) return false;
    sender.balance_ciphertext = sender.balance_ciphertext - tx.sender_transfer_ciphertext;
    sender.balance.reset();
    for (std::size_t i = 0; i < receivers.size(); ++i) {
        receivers[i].balance_ciphertext = receivers[i].balance_ciphertext +
            pke::twisted_elgamal::Ciphertext{tx.receiver_transfer_ciphertexts[i].vec_c1.at(0),
                                    tx.receiver_transfer_ciphertexts[i].c2};
        receivers[i].balance.reset();
    }
    return true;
}

std::vector<ZnElement> supervise_multi_recipient_transaction(
    const PublicParameters& pp, const SupervisorParameters& supervisor,
    const MultiRecipientTransaction& tx, const dlog::BSGSSolver& solver) {
    std::vector<ZnElement> values;
    values.reserve(tx.receiver_transfer_ciphertexts.size());
    for (const auto& transfer : tx.receiver_transfer_ciphertexts)
        values.push_back(pke::twisted_elgamal::decrypt_exp(
            pp.encryption, supervisor.supervisor_secret_key,
            {transfer.vec_c1.at(1), transfer.c2}, solver));
    return values;
}

std::string transaction_context(const PublicParameters& pp, const Transaction& tx) {
    return full_transaction_context(pp, tx);
}

std::string multi_recipient_transaction_context(
    const PublicParameters& pp, const MultiRecipientTransaction& tx) {
    return full_multi_context(pp, tx);
}

bool save_account(const Account& account, const std::string& filename) {
    std::ofstream out(filename, std::ios::binary);
    if (!out) return false;
    write_string(out, account.identity);
    out << account.public_key.y << account.secret_key.x << account.balance_ciphertext;
    const std::uint8_t has_balance = account.balance.has_value() ? 1 : 0;
    out.write(reinterpret_cast<const char*>(&has_balance), sizeof(has_balance));
    if (has_balance) out << *account.balance;
    return static_cast<bool>(out);
}

bool load_account(Account& account, const PublicParameters& pp,
                  const std::string& filename) {
    std::ifstream in(filename, std::ios::binary);
    if (!in) return false;
    account.public_key.y = ECPoint(pp.encryption.group_ctx);
    account.secret_key.x = ZnElement(pp.encryption.ring_ctx);
    initialize_ciphertext(account.balance_ciphertext, pp.encryption.group_ctx);
    if (!read_string(in, account.identity) || !(in >> account.public_key.y >> account.secret_key.x >> account.balance_ciphertext)) return false;
    std::uint8_t has_balance = 0;
    if (!in.read(reinterpret_cast<char*>(&has_balance), sizeof(has_balance))) return false;
    if (has_balance) { account.balance = ZnElement(pp.encryption.ring_ctx); in >> *account.balance; }
    else account.balance.reset();
    return static_cast<bool>(in);
}

bool save_transaction(const Transaction& tx, const std::string& filename) {
    std::ofstream out(filename, std::ios::binary);
    if (!out) return false;
    out << tx.sender_balance_ciphertext << tx.sender.y << tx.receiver.y
        << tx.transfer_ciphertext << tx.transfer_plaintext_equality
        << tx.balance_range << tx.refreshed_sender_balance_ciphertext
        << tx.refreshed_balance_knowledge << tx.refresh_correctness;
    return static_cast<bool>(out);
}

bool load_transaction(Transaction& tx, const PublicParameters& pp,
                      const std::string& filename) {
    std::ifstream in(filename, std::ios::binary);
    if (!in) return false;
    initialize_transaction(tx, pp);
    in >> tx.sender_balance_ciphertext >> tx.sender.y >> tx.receiver.y
       >> tx.transfer_ciphertext >> tx.transfer_plaintext_equality
       >> tx.balance_range >> tx.refreshed_sender_balance_ciphertext
       >> tx.refreshed_balance_knowledge >> tx.refresh_correctness;
    return static_cast<bool>(in);
}

bool save_multi_recipient_transaction(const MultiRecipientTransaction& tx,
                                      const std::string& filename) {
    std::ofstream out(filename, std::ios::binary);
    if (!out) return false;
    write_size(out, tx.receivers.size());
    out << tx.sender_balance_ciphertext << tx.sender.y << tx.sender_transfer_ciphertext;
    for (const auto& receiver : tx.receivers) out << receiver.y;
    for (const auto& transfer : tx.receiver_transfer_ciphertexts) out << transfer;
    for (const auto& proof : tx.transfer_plaintext_equalities) out << proof;
    out << tx.balance_range << tx.refreshed_sender_balance_ciphertext
        << tx.refreshed_balance_knowledge << tx.balance_conservation
        << tx.refresh_correctness;
    return static_cast<bool>(out);
}

bool load_multi_recipient_transaction(MultiRecipientTransaction& tx,
                                      const PublicParameters& pp,
                                      const std::string& filename) {
    std::ifstream in(filename, std::ios::binary);
    if (!in) return false;
    std::size_t recipients = 0;
    if (!read_size(in, recipients)) return false;
    validate_receivers(pp, recipients);
    initialize_multi_transaction(tx, pp, recipients);
    in >> tx.sender_balance_ciphertext >> tx.sender.y >> tx.sender_transfer_ciphertext;
    for (auto& receiver : tx.receivers) in >> receiver.y;
    for (auto& transfer : tx.receiver_transfer_ciphertexts) in >> transfer;
    for (auto& proof : tx.transfer_plaintext_equalities) in >> proof;
    in >> tx.balance_range >> tx.refreshed_sender_balance_ciphertext
       >> tx.refreshed_balance_knowledge >> tx.balance_conservation
       >> tx.refresh_correctness;
    return static_cast<bool>(in);
}

bool save_public_parameters(const PublicParameters& pp, const std::string& filename) {
    std::ofstream out(filename, std::ios::binary);
    if (!out) return false;
    out.write(reinterpret_cast<const char*>(&pp.curve_id), sizeof(pp.curve_id));
    write_size(out, pp.range_bits);
    write_size(out, pp.max_receivers);
    out << pp.supervisor_public_key.y;
    return static_cast<bool>(out);
}

bool load_public_parameters(PublicParameters& pp, const std::string& filename) {
    std::ifstream in(filename, std::ios::binary);
    if (!in) return false;
    int curve_id = 0;
    std::size_t range_bits = 0;
    std::size_t max_receivers = 0;
    if (!in.read(reinterpret_cast<char*>(&curve_id), sizeof(curve_id)) ||
        !read_size(in, range_bits) || !read_size(in, max_receivers)) return false;
    pp = setup(curve_id, range_bits, max_receivers);
    pp.supervisor_public_key.y = ECPoint(pp.encryption.group_ctx);
    in >> pp.supervisor_public_key.y;
    return static_cast<bool>(in);
}

bool save_supervisor_parameters(const SupervisorParameters& supervisor,
                               const std::string& filename) {
    std::ofstream out(filename, std::ios::binary);
    if (!out) return false;
    out << supervisor.supervisor_secret_key.x;
    return static_cast<bool>(out);
}

bool load_supervisor_parameters(SupervisorParameters& supervisor,
                                const PublicParameters& pp,
                                const std::string& filename) {
    std::ifstream in(filename, std::ios::binary);
    if (!in) return false;
    supervisor.supervisor_secret_key.x = ZnElement(pp.encryption.ring_ctx);
    in >> supervisor.supervisor_secret_key.x;
    return static_cast<bool>(in);
}

PolicyProof prove_open_policy(const PublicParameters& pp, const Account& claimant,
                              const Transaction& tx, const OpenPolicy& policy,
                              std::string_view context) {
    const bool sender_claim = claimant.public_key.y == tx.sender.y;
    const bool receiver_claim = claimant.public_key.y == tx.receiver.y;
    TAIHANG_ASSERT(sender_claim || receiver_claim,
                   "pgc: claimant is not a transaction participant");
    const std::size_t index = sender_claim ? 0 : 1;
    const ECPoint c1 = tx.transfer_ciphertext.c2 - pp.encryption.h * policy.value;
    return zkp::nizk::dlog_equality::prove(
        dlog_equality_parameters(pp),
        {c1, tx.transfer_ciphertext.vec_c1.at(index), pp.encryption.g,
         claimant.public_key.y},
        {claimant.secret_key.x}, std::string(context) + transaction_context(pp, tx));
}

bool verify_open_policy(const PublicParameters& pp,
                        const pke::twisted_elgamal::PublicKey& claimant,
                        const Transaction& tx, const OpenPolicy& policy,
                        const PolicyProof& proof, std::string_view context) {
    const bool sender_claim = claimant.y == tx.sender.y;
    const bool receiver_claim = claimant.y == tx.receiver.y;
    if (!sender_claim && !receiver_claim) return false;
    const std::size_t index = sender_claim ? 0 : 1;
    return zkp::nizk::dlog_equality::verify(
        dlog_equality_parameters(pp),
        {tx.transfer_ciphertext.c2 - pp.encryption.h * policy.value,
         tx.transfer_ciphertext.vec_c1.at(index), pp.encryption.g, claimant.y}, proof,
        std::string(context) + transaction_context(pp, tx));
}

PolicyProof prove_rate_policy(const PublicParameters& pp, const Account& claimant,
                              const Transaction& incoming,
                              const Transaction& outgoing,
                              const RatePolicy& policy,
                              std::string_view context) {
    TAIHANG_ASSERT(claimant.public_key.y == incoming.receiver.y &&
                       claimant.public_key.y == outgoing.sender.y,
                   "pgc: rate-policy claimant does not match transfers");
    TAIHANG_ASSERT(!policy.denominator.is_zero(),
                   "pgc: rate-policy denominator cannot be zero");
    const ZnElement numerator(pp.encryption.ring_ctx, policy.numerator);
    const ZnElement denominator(pp.encryption.ring_ctx, policy.denominator);
    const pke::twisted_elgamal::Ciphertext incoming_ct{
        incoming.transfer_ciphertext.vec_c1.at(1), incoming.transfer_ciphertext.c2};
    const pke::twisted_elgamal::Ciphertext outgoing_ct{
        outgoing.transfer_ciphertext.vec_c1.at(0), outgoing.transfer_ciphertext.c2};
    const pke::twisted_elgamal::Ciphertext difference = incoming_ct * numerator - outgoing_ct * denominator;
    std::ostringstream transcript;
    transcript << context << transaction_context(pp, incoming)
               << transaction_context(pp, outgoing) << policy.numerator
               << policy.denominator;
    return zkp::nizk::dlog_equality::prove(
        dlog_equality_parameters(pp),
        {pp.encryption.g, claimant.public_key.y, difference.c2, difference.c1},
        {claimant.secret_key.x}, transcript.str());
}

bool verify_rate_policy(const PublicParameters& pp,
                        const pke::twisted_elgamal::PublicKey& claimant,
                        const Transaction& incoming,
                        const Transaction& outgoing,
                        const RatePolicy& policy,
                        const PolicyProof& proof,
                        std::string_view context) {
    if (claimant.y != incoming.receiver.y || claimant.y != outgoing.sender.y ||
        policy.denominator.is_zero()) return false;
    const ZnElement numerator(pp.encryption.ring_ctx, policy.numerator);
    const ZnElement denominator(pp.encryption.ring_ctx, policy.denominator);
    const pke::twisted_elgamal::Ciphertext incoming_ct{
        incoming.transfer_ciphertext.vec_c1.at(1), incoming.transfer_ciphertext.c2};
    const pke::twisted_elgamal::Ciphertext outgoing_ct{
        outgoing.transfer_ciphertext.vec_c1.at(0), outgoing.transfer_ciphertext.c2};
    const pke::twisted_elgamal::Ciphertext difference = incoming_ct * numerator - outgoing_ct * denominator;
    std::ostringstream transcript;
    transcript << context << transaction_context(pp, incoming)
               << transaction_context(pp, outgoing) << policy.numerator
               << policy.denominator;
    return zkp::nizk::dlog_equality::verify(
        dlog_equality_parameters(pp),
        {pp.encryption.g, claimant.y, difference.c2, difference.c1}, proof,
        transcript.str());
}

LimitPolicyProof prove_limit_policy(
    const PublicParameters& pp, const Account& claimant,
    const std::vector<Transaction>& transactions, const LimitPolicy& policy,
    const dlog::BSGSSolver& solver, std::string_view context) {
    TAIHANG_ASSERT(!transactions.empty(), "pgc: limit policy needs a transaction set");
    TAIHANG_ASSERT(policy.lower < policy.upper,
                   "pgc: limit-policy interval must be non-empty");
    pke::twisted_elgamal::Ciphertext sum{
        ECPoint(pp.encryption.group_ctx), ECPoint(pp.encryption.group_ctx)};
    sum.c1.set_infinity();
    sum.c2.set_infinity();
    std::ostringstream transcript;
    transcript << context << policy.lower << policy.upper;
    for (const auto& tx : transactions) {
        TAIHANG_ASSERT(tx.sender.y == claimant.public_key.y,
                       "pgc: limit-policy claimant is not a sender");
        sum = sum + pke::twisted_elgamal::Ciphertext{
            tx.transfer_ciphertext.vec_c1.at(0), tx.transfer_ciphertext.c2};
        transcript << transaction_context(pp, tx);
    }
    const auto range_pp = zkp::range_proofs::twisted_elgamal_range_proof::setup(
        pp.encryption);
    return zkp::range_proofs::twisted_elgamal_range_proof::prove(
        range_pp,
        {claimant.public_key, sum, {policy.lower, policy.upper}},
        {{claimant.secret_key}}, solver, transcript.str());
}

bool verify_limit_policy(
    const PublicParameters& pp,
    const pke::twisted_elgamal::PublicKey& claimant,
    const std::vector<Transaction>& transactions,
    const LimitPolicy& policy,
    const LimitPolicyProof& proof,
    std::string_view context) {
    if (transactions.empty() || !(policy.lower < policy.upper)) return false;
    pke::twisted_elgamal::Ciphertext sum{
        ECPoint(pp.encryption.group_ctx), ECPoint(pp.encryption.group_ctx)};
    sum.c1.set_infinity();
    sum.c2.set_infinity();
    std::ostringstream transcript;
    transcript << context << policy.lower << policy.upper;
    for (const auto& tx : transactions) {
        if (tx.sender.y != claimant.y) return false;
        sum = sum + pke::twisted_elgamal::Ciphertext{
            tx.transfer_ciphertext.vec_c1.at(0), tx.transfer_ciphertext.c2};
        transcript << transaction_context(pp, tx);
    }
    const auto range_pp = zkp::range_proofs::twisted_elgamal_range_proof::setup(
        pp.encryption);
    return zkp::range_proofs::twisted_elgamal_range_proof::verify(
        range_pp,
        {claimant, sum, {policy.lower, policy.upper}}, proof, transcript.str());
}

} // namespace taihang::cryptocurrency::pgc
