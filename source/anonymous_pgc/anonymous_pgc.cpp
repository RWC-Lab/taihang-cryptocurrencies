/****************************************************************************
 * @file      anonymous_pgc.cpp
 * @brief     Anonymous PGC privacy-preserving transaction implementation.
 *
 * The verifier reconstructs the transaction memo from the anonymity set, 
 * the transfer ciphertexts, and the current balance ciphertexts. 
 * Once the legality proof verifies, 
 * the ledger adds each transfer ciphertext to the corresponding balance ciphertext.
 ****************************************************************************/

#include <taihang/cryptocurrency/anonymous_pgc.hpp>

#include <algorithm>
#include <array>
#include <bit>
#include <chrono>
#include <cstdint>
#include <istream>
#include <limits>
#include <locale>
#include <numeric>
#include <ostream>
#include <sstream>
#include <stdexcept>
#include <unordered_map>
#include <utility>

#include <taihang/common/check.hpp>

namespace taihang::cryptocurrency::anonymous_pgc {

// Figure 8. NIZK proof of sender solvency.
namespace solvency {
namespace {

namespace binary = zkp::nizk::fixed_weight_binary_vector;
namespace sender = zkp::koon::heterogeneous_1oon_range;
namespace debit = zkp::koon::homogeneous_1oon_range;

struct Relations {
    sender::Statement authorization;
    debit::Statement payment;
    std::string binding;
};

bool relations(const PublicParameters& pp,
               const Statement& statement,
               const binary::Selector& selector,
               std::string_view context,
               Relations& result) {
    const auto& sp = pp.sender.selector;
    const std::size_t n = sp.vector_length;
    if (statement.public_keys.size() != n || statement.balances.size() != n ||
        statement.transfers.size() != n || pp.debit.selector.vector_length != n ||
        pp.debit.interval != debit::Interval::Positive || pp.sender.range_coordinate != 1) {
        return false;
    }

    // Both 1-out-of-n proofs use the same anonymity set and commitment S.
    // Include the balance and transfer ciphertexts in the Fiat-Shamir input in the order of their public keys.
    std::ostringstream input;
    input.imbue(std::locale::classic());
    input << "taihang/anonymous-pgc/solvency/v1/" << context.size() << '/' << context
          << selector.s;
    result.authorization.selector = selector;
    result.payment.selector = selector;
    const auto zero = sp.group_ctx->get_infinity();
    for (std::size_t j = 0; j < n; ++j) {
        const auto& key = statement.public_keys[j];
        const auto& balance = statement.balances[j];
        const auto& transfer = statement.transfers[j];
        if (key.group_ctx != sp.group_ctx.get() || key.is_at_infinity() ||
            balance.c1.group_ctx != sp.group_ctx.get() || balance.c2.group_ctx != sp.group_ctx.get() ||
            transfer.c1.group_ctx != sp.group_ctx.get() || transfer.c2.group_ctx != sp.group_ctx.get()) {
            return false;
        }
        input << key << balance << transfer;
        // For u = sk^(-1) and updated balance b, the two rows give
        //
        //   pk * u = g,
        //   (B1 + C1) * u + h * b = B2 + C2.
        result.authorization.bases.push_back({key, zero, balance.c1 + transfer.c1, sp.h});
        result.authorization.outputs.push_back({sp.g, balance.c2 + transfer.c2});

        // C2 = g*r + h*v. 
        // At the sender's index v is negative, so the opening of -C2 is (-r, -v). 
        // Negation commutes with the linear combination in the homogeneous proof.
        result.payment.commitments.push_back(transfer.c2.neg());
    }
    result.binding = input.str();
    return true;
}

std::string debit_context(const Relations& statements, const Proof& proof) {
    // The Fiat-Shamir input for the second proof includes S and the complete first proof. 
    // This fixes the order of the two arguments.
    std::ostringstream out;
    out.imbue(std::locale::classic());
    out << statements.binding << "/debit" << proof.sender;
    return out.str();
}

} // namespace

PublicParameters setup(const pke::twisted_elgamal::PublicParameters& encryption,
                       std::size_t participant_count) {
    // The heterogeneous proof bounds b in the preimage (sk^(-1), b). 
    // The homogeneous proof bounds both -v and -v-1 to exclude a zero payment.
    const auto selector = binary::setup_selector(
        encryption.group_ctx, encryption.ring_ctx, encryption.g, encryption.h, participant_count);
    return {sender::setup(selector, encryption.msg_len_bits, 1),
            debit::setup(selector, encryption.msg_len_bits, debit::Interval::Positive)};
}

Proof initialize_proof(const PublicParameters& pp) {
    return {{ECPoint(pp.sender.selector.group_ctx)}, sender::initialize_proof(pp.sender),
            debit::initialize_proof(pp.debit)};
}

std::ostream& operator<<(std::ostream& os, const Proof& proof) {
    return os << proof.selector.s << proof.sender << proof.debit;
}

std::istream& operator>>(std::istream& is, Proof& proof) {
    return is >> proof.selector.s >> proof.sender >> proof.debit;
}

Proof prove(const PublicParameters& pp,
            const Statement& statement,
            const Witness& witness,
            std::string_view context) {
    if (witness.index >= pp.sender.selector.vector_length || !witness.secret_key.is_unit()) {
        throw std::invalid_argument("invalid solvency witness");
    }

    // A single commitment S to the sender's indication bit vector binds both range proofs to the same index. 
    // The blinding factor is fresh for each transaction.
    const auto [selector, opening] = binary::commit_selector(pp.sender.selector, witness.index);
    Relations statements;
    if (!relations(pp, statement, selector, context, statements)) {
        throw std::invalid_argument("invalid solvency statement");
    }
    Proof proof = initialize_proof(pp);
    proof.selector = selector;

    // Decryption of B+C gives h*b = (B2+C2) - (B1+C1)*sk^(-1).
    proof.sender = sender::prove(pp.sender, statements.authorization,
        {opening, {witness.secret_key.inv(), witness.post_balance}}, statements.binding);
    proof.debit = debit::prove(pp.debit, statements.payment,
        {opening, -witness.transfer_value, -witness.transfer_randomness},
        debit_context(statements, proof));
    return proof;
}

bool verify(const PublicParameters& pp,
            const Statement& statement,
            const Proof& proof,
            std::string_view context) {
    // Reconstruct both statements from the same S before verifying the two proofs in transcript order.
    Relations statements;
    return relations(pp, statement, proof.selector, context, statements) &&
           sender::verify(pp.sender, statements.authorization, proof.sender, statements.binding) &&
           debit::verify(pp.debit, statements.payment, proof.debit,
                         debit_context(statements, proof));
}

} // namespace solvency

namespace {

namespace encryption = pke::twisted_elgamal;
namespace formation = zkp::nizk::twisted_elgamal_batch_well_formedness;
namespace conservation = zkp::nizk::dlog_knowledge;
namespace zero = zkp::koon::any_out_of_many;
namespace positive = zkp::koon::homogeneous_range;
using Clock = std::chrono::steady_clock;
using KeyIndex = std::unordered_map<std::string, std::size_t>;

constexpr std::size_t kMaxIdentityBytes = 1U << 20;

bool valid_width(std::size_t bits) {
    return bits == 8 || bits == 16 || bits == 32;
}

double milliseconds(Clock::time_point from, Clock::time_point to) {
    return std::chrono::duration<double, std::milli>(to - from).count();
}

bool valid_key(const PublicParameters& pp, const ECPoint& key) {
    return key.group_ctx == pp.encryption.group_ctx.get() && !key.is_at_infinity();
}

bool valid_ciphertext(const PublicParameters& pp, const encryption::Ciphertext& ct) {
    return ct.c1.group_ctx == pp.encryption.group_ctx.get() &&
           ct.c2.group_ctx == pp.encryption.group_ctx.get();
}

// Each public key identifies one ledger entry. 
// The order of the anonymity set is independent of the order in which the ledger stores the accounts.
bool index_ledger(const PublicParameters& pp,
                  const std::vector<LedgerEntry>& ledger,
                  KeyIndex& index) {
    if (ledger.size() < pp.participant_count) {
        return false;
    }
    index.reserve(ledger.size());
    for (std::size_t i = 0; i < ledger.size(); ++i) {
        const auto& entry = ledger[i];
        if (!valid_key(pp, entry.public_key) || !valid_ciphertext(pp, entry.balance) ||
            !index.emplace(entry.public_key.to_string(), i).second) {
            return false;
        }
    }
    return true;
}

BigInt decrypt_balance(const PublicParameters& pp,
                       const Account& account,
                       const LedgerEntry& entry,
                       const dlog::BSGSSolver& solver) {
    const auto& enc = pp.encryption;
    if (!valid_key(pp, entry.public_key) || !valid_ciphertext(pp, entry.balance) ||
        account.message_bits != enc.msg_len_bits ||
        !valid_key(pp, account.public_key.y) || entry.public_key != account.public_key.y ||
        account.secret_key.x.ring_ctx != enc.ring_ctx.get() || !account.secret_key.x.is_unit() ||
        enc.g * account.secret_key.x != entry.public_key) {
        throw std::invalid_argument("anonymous PGC account and ledger key do not match");
    }

    // The decrypted point is h*v. 
    // A solver may cover a larger interval than the account parameters allow, 
    // so check the recovered value against the message bound.
    if (!solver.is_ready() || solver.group_ctx != enc.group_ctx.get() || solver.g != enc.h ||
        solver.bsgs_config.range_bits < enc.msg_len_bits) {
        throw std::invalid_argument("anonymous PGC requires a prepared balance solver for h");
    }
    const auto message = encryption::decrypt_raw(enc, account.secret_key, entry.balance);
    const auto amount = solver.solve(message);
    if (!amount || *amount >= pp.maximum_coins) {
        throw std::invalid_argument("anonymous PGC balance exceeds the configured range");
    }
    return *amount;
}

// The verifier reconstructs the memo from the transaction and the current balance ciphertexts. 
// The caller supplies the same associated data to both the prover and the verifier.
std::string transaction_context(const PublicParameters& pp,
                                const Transaction& tx,
                                const std::vector<encryption::Ciphertext>& balances,
                                std::string_view context) {
    const auto& enc = pp.encryption;
    std::ostringstream out;
    out.imbue(std::locale::classic());
    out << "taihang/anonymous-pgc/v1/" << enc.curve_id << '/' << enc.msg_len_bits
        << '/' << pp.participant_count << '/' << tx.receiver_count << '/'
        << context.size() << '/' << context << enc.g << enc.h;
    for (std::size_t j = 0; j < pp.participant_count; ++j) {
        out << tx.public_keys[j] << balances[j] << tx.transfers[j];
    }
    return out.str();
}

// The second component C2_j = g*r_j + h*v_j is a Pedersen commitment to v_j.
// The balance, decoy integrity, and receiver validity proofs all use these commitments.
std::vector<ECPoint> commitments(const Transaction& tx) {
    std::vector<ECPoint> result;
    result.reserve(tx.transfers.size());
    for (const auto& ct : tx.transfers) {
        result.push_back(ct.c2);
    }
    return result;
}

conservation::Statement zero_sum_statement(const PublicParameters& pp,
                                           const std::vector<ECPoint>& commitments) {
    // For well-formed ciphertexts, sum_j C2_j = g*sum_j r_j + h*sum_j v_j. 
    // If the amounts sum to zero, sum_j r_j is the discrete logarithm of this point to base g.
    auto sum = pp.encryption.group_ctx->get_infinity();
    for (const auto& point : commitments) {
        sum.add_inplace(point);
    }
    return {pp.encryption.g, std::move(sum)};
}

bool verify_and_resolve(const PublicParameters& pp,
                        const Transaction& tx,
                        const std::vector<LedgerEntry>& ledger,
                        std::vector<std::size_t>& positions,
                        std::string_view context) {
    const std::size_t n = pp.participant_count;
    const std::size_t t = pp.receiver_count;
    if (t == 0 || t >= n || tx.receiver_count != t || tx.transfers.size() != n ||
        tx.public_keys.size() != n || tx.proof.positive.has_value() != (t > 1) ||
        pp.positive.has_value() != (t > 1)) {
        return false;
    }

    KeyIndex index;
    if (!index_ledger(pp, ledger, index)) {
        return false;
    }

    // Read the balances in transaction order. 
    // Removing a key after its first occurrence also detects repeated public keys in the anonymity set.
    std::vector<encryption::Ciphertext> balances;
    balances.reserve(n);
    positions.reserve(n);
    for (std::size_t j = 0; j < n; ++j) {
        if (!valid_key(pp, tx.public_keys[j]) || !valid_ciphertext(pp, tx.transfers[j])) {
            return false;
        }
        const auto it = index.find(tx.public_keys[j].to_string());
        if (it == index.end()) {
            return false;
        }
        positions.push_back(it->second);
        balances.push_back(ledger[it->second].balance);
        index.erase(it);
    }

    // The transaction omits the balance ciphertexts. 
    // Bind their current values to every subproof before verifying the legality proof.
    const auto binding = transaction_context(pp, tx, balances, context);
    const auto points = commitments(tx);
    const auto& proof = tx.proof;
    return formation::verify(pp.well_formedness, {tx.public_keys, tx.transfers},
                             proof.balance.well_formedness, binding + "/formation") &&
           conservation::verify(pp.zero_sum, zero_sum_statement(pp, points),
                                proof.balance.zero_sum, binding + "/sum") &&
           zero::verify(pp.zero, {points, n - t - 1}, proof.zero, binding + "/null") &&
           (t == 1 || positive::verify(*pp.positive, {points}, *proof.positive,
                                       binding + "/positive")) &&
           solvency::verify(pp.solvent, {tx.public_keys, std::move(balances), tx.transfers},
                            proof.solvent, binding + "/solvent");
}

PublicParameters transaction_parameters(const encryption::PublicParameters& enc,
                                        std::size_t n,
                                        std::size_t t) {
    const auto message_bits = enc.msg_len_bits;
    if (!valid_width(message_bits) || n < 2 || !std::has_single_bit(n) || t == 0 || t >= n ||
        n > std::numeric_limits<std::size_t>::max() / 8 ||
        t > std::numeric_limits<std::size_t>::max() / (4 * message_bits)) {
        throw std::invalid_argument("invalid anonymous PGC dimensions or message width");
    }
    // The sender pays at least one coin to each of the t receivers.
    if (t >= (std::uint64_t{1} << message_bits)) {
        throw std::invalid_argument("anonymous PGC receiver count exceeds the maximum debit");
    }

    // Require the group order to exceed n*2^message_bits. 
    // A sum of n bounded transfer amounts that vanishes modulo the group order 
    // must then vanish over the integers.
    if (enc.group_ctx->order <= enc.msg_size * BigInt(static_cast<std::uint64_t>(n))) {
        throw std::invalid_argument("anonymous PGC scalar field is too small");
    }
    std::optional<positive::PublicParameters> receivers;

    // For t = 1, decoy integrity accounts for n - 2 encryptions of zero. 
    // The remaining amounts sum to zero and the sender's amount is strictly negative.
    if (t > 1) {
        receivers = positive::setup(enc.group_ctx, enc.ring_ctx, enc.g, enc.h, n, t,
                                    message_bits, positive::Interval::Positive);
    }
    return {enc, n, t, enc.msg_size, formation::setup(enc, n),
            {enc.curve_id, enc.group_ctx, enc.ring_ctx},
            zero::setup(enc.group_ctx, enc.ring_ctx, enc.g, enc.h, n),
            std::move(receivers), solvency::setup(enc, n)};
}

} // namespace

PublicParameters setup(int curve_id,
                       std::size_t participant_count,
                       std::size_t receiver_count,
                       std::size_t message_bits) {
    if (!valid_width(message_bits)) {
        throw std::invalid_argument("invalid anonymous PGC message width");
    }
    return transaction_parameters(encryption::setup(curve_id, message_bits),
                                  participant_count, receiver_count);
}

PublicParameters setup(const PublicParameters& existing,
                       std::size_t participant_count,
                       std::size_t receiver_count) {
    return transaction_parameters(existing.encryption, participant_count, receiver_count);
}

Account initialize_account(const PublicParameters& pp) {
    const ECPoint point(pp.encryption.group_ctx);
    return {"", {point}, {ZnElement(pp.encryption.ring_ctx)}, {point, point},
            kBigIntZero, pp.encryption.msg_len_bits};
}

Account create_account(const PublicParameters& pp,
                       const std::string& identity,
                       const BigInt& initial_balance) {
    if (identity.size() > kMaxIdentityBytes) {
        throw std::invalid_argument("anonymous PGC identity exceeds the wallet limit");
    }
    if (initial_balance < kBigIntZero || initial_balance >= pp.maximum_coins) {
        throw std::invalid_argument("anonymous PGC initial balance outside the message range");
    }
    const auto& enc = pp.encryption;

    // Sender solvency uses the inverse of the secret key modulo the group order.
    auto keys = encryption::keygen(enc);
    while (!keys.second.x.is_unit()) {
        keys = encryption::keygen(enc);
    }
    auto balance = encryption::encrypt(enc, keys.first, ZnElement(enc.ring_ctx, initial_balance));
    return {identity, std::move(keys.first), std::move(keys.second), std::move(balance),
            initial_balance, enc.msg_len_bits};
}

LedgerEntry initialize_ledger_entry(const PublicParameters& pp) {
    const ECPoint point(pp.encryption.group_ctx);
    return {point, {point, point}};
}

LedgerEntry ledger_entry(const Account& account) {
    return {account.public_key.y, account.balance};
}

dlog::BSGSSolver make_balance_solver(const PublicParameters& pp) {
    const auto& enc = pp.encryption;
    if (!valid_width(enc.msg_len_bits) || !enc.group_ctx ||
        enc.h.group_ctx != enc.group_ctx.get() || !enc.h.pt_ptr || enc.h.is_at_infinity()) {
        throw std::invalid_argument("invalid anonymous PGC balance solver parameters");
    }

    // Write v = i + j*M, where M = 2^(message_bits/2). 
    // The baby-step table contains i*h. 
    // At giant step j the solver looks up h*v - j*(M*h). 
    // The in-memory table has at most 65,536 entries.
    dlog::BSGSSolver solver(*enc.group_ctx, enc.h, {enc.msg_len_bits, 0, 1});
    solver.key_to_index.reserve(solver.babystep_num);
    for (;;) {
        auto point = enc.group_ctx->get_infinity();
        for (std::size_t i = 0; i < solver.babystep_num; ++i) {
            const auto key = point.xxhash_to_uint64(solver.hash_salt);
            if (!solver.key_to_index.emplace(key, static_cast<std::uint32_t>(i)).second) {
                break;
            }
            point.add_inplace(enc.h);
        }
        if (solver.key_to_index.size() == solver.babystep_num) {
            return solver;
        }

        // Changing the salt changes every table index. Rebuild the entire table after a collision.
        solver.key_to_index.clear();
        ++solver.hash_salt;
    }
}

BigInt reveal_balance(const PublicParameters& pp,
                      const Account& account,
                      const dlog::BSGSSolver& solver) {
    return decrypt_balance(pp, account, ledger_entry(account), solver);
}

void refresh_account(const PublicParameters& pp,
                     Account& account,
                     const LedgerEntry& entry,
                     const dlog::BSGSSolver& solver) {
    // Decrypt before replacing either copy of the balance.
    auto amount = decrypt_balance(pp, account, entry, solver);
    account.balance = entry.balance;
    account.amount = std::move(amount);
}

Transaction create_transaction(const PublicParameters& pp,
                               const Account& sender,
                               const std::vector<BigInt>& amounts,
                               const std::vector<Participant>& participants,
                               std::size_t sender_index,
                               const std::vector<std::size_t>& receiver_indices,
                               const dlog::BSGSSolver& solver,
                               std::string_view context,
                               GenerationMetrics* metrics) {
    const auto start = Clock::now();
    const auto n = pp.participant_count;
    const auto t = pp.receiver_count;
    KeyIndex index;
    if (participants.size() != n || sender_index >= n || amounts.size() != t ||
        receiver_indices.size() != t || !index_ledger(pp, participants, index)) {
        throw std::invalid_argument("invalid anonymous PGC participant set");
    }

    // Sum the amounts as integers before converting them to field elements.
    BigInt debit = kBigIntZero;
    std::vector<bool> active(n, false);
    active[sender_index] = true;
    for (std::size_t i = 0; i < t; ++i) {
        const auto position = receiver_indices[i];
        if (position >= n || active[position] ||
            amounts[i] <= kBigIntZero || amounts[i] >= pp.maximum_coins) {
            throw std::invalid_argument("invalid anonymous PGC receiver or amount");
        }
        active[position] = true;
        debit += amounts[i];
    }

    // The sender may have received another payment since the last call to refresh_account(). 
    // Decrypt the current balance ciphertext from the ledger.
    const auto balance = decrypt_balance(pp, sender, participants[sender_index], solver);
    if (debit >= pp.maximum_coins || debit > balance) {
        throw std::invalid_argument("anonymous PGC debit exceeds the available balance or range");
    }

    // The sender's transfer amount is -sum_i v_i, where the sum ranges over the receivers. 
    // Each decoy encrypts zero with independent randomness.
    const auto& ring = pp.encryption.ring_ctx;
    std::vector<ZnElement> values(n, ring->get_zero());
    values[sender_index] = -ZnElement(ring, debit);
    for (std::size_t i = 0; i < t; ++i) {
        values[receiver_indices[i]] = ZnElement(ring, amounts[i]);
    }
    const auto randomness = gen_random_znelement_vector(ring, n);
    auto tx = initialize_transaction(pp);
    std::vector<encryption::Ciphertext> balances;
    balances.reserve(n);
    for (std::size_t j = 0; j < n; ++j) {
        tx.public_keys[j] = participants[j].public_key;
        balances.push_back(participants[j].balance);
        tx.transfers[j] = encryption::encrypt(
            pp.encryption, {tx.public_keys[j]}, values[j], randomness[j]);
    }

    // All transfer ciphertexts enter the memo before the first Fiat-Shamir challenge. 
    // The well-formedness proof uses the same r_j in both components of C_j.
    const auto proof_start = Clock::now();
    const auto binding = transaction_context(pp, tx, balances, context);
    const auto points = commitments(tx);
    auto& proof = tx.proof;
    proof.balance.well_formedness = formation::prove(
        pp.well_formedness, {tx.public_keys, tx.transfers}, {values, randomness},
        binding + "/formation");

    // The witness for the discrete-log proof is sum_j r_j.
    const auto sum = std::accumulate(randomness.begin(), randomness.end(), ring->get_zero());
    proof.balance.zero_sum = conservation::prove(
        pp.zero_sum, zero_sum_statement(pp, points), {sum}, binding + "/sum");

    // The ZGSX23 proof uses k = n - t - 1. 
    // List the blinding factors of the encryptions of zero in increasing index order. 
    // For t = n - 1 this list is empty.
    zero::Witness inactive;
    inactive.bits.assign(n, ring->get_zero());
    for (std::size_t j = 0; j < n; ++j) {
        if (!active[j]) {
            inactive.bits[j] = ring->get_one();
            inactive.randomness.push_back(randomness[j]);
        }
    }
    proof.zero = zero::prove(pp.zero, {points, n - t - 1}, inactive, binding + "/null");

    // A single-receiver transaction omits the proof of receiver validity.
    if (t > 1) {
        // The two range proofs use the same t indices. 
        // Proving the range of both v and v-1 excludes zero.
        positive::Witness receivers;
        receivers.indices = receiver_indices;
        for (const auto position : receiver_indices) {
            receivers.values.push_back(values[position]);
            receivers.randomness.push_back(randomness[position]);
        }
        proof.positive = positive::prove(*pp.positive, {points}, receivers, binding + "/positive");
    }

    // Sender solvency uses the updated balance and the opening of the sender's transfer ciphertext. 
    // Its plaintext is the negative of the total payment.
    proof.solvent = solvency::prove(pp.solvent, {tx.public_keys, std::move(balances), tx.transfers},
        {sender.secret_key.x, sender_index, ZnElement(ring, balance - debit),
         values[sender_index], randomness[sender_index]}, binding + "/solvent");

    // Transaction generation includes the legality proof. 
    // Measure serialization separately.
    if (metrics) {
        const auto finish = Clock::now();
        metrics->transaction_generation_ms = milliseconds(start, finish);
        metrics->proof_generation_ms = milliseconds(proof_start, finish);
        std::ostringstream encoded;
        encoded << tx;
        metrics->serialization_ms = milliseconds(finish, Clock::now());
        metrics->transaction_bytes = encoded.view().size();
        std::ostringstream proofs;
        proofs << proof;
        metrics->proof_bytes = proofs.view().size();
    }
    return tx;
}

namespace {

// Select decoy accounts without replacement by a partial Fisher-Yates shuffle.
// The same procedure permutes the completed anonymity set.
void sample(std::vector<std::size_t>& positions, std::size_t count) {
    for (std::size_t i = 0; i < count && i + 1 < positions.size(); ++i) {
        const BigInt bound(static_cast<std::uint64_t>(positions.size() - i));
        const auto offset = gen_random_bigint_less_than(bound).to_uint64();
        std::swap(positions[i], positions[i + offset]);
    }
}

} // namespace

Transaction create_transaction(const PublicParameters& pp,
                               const Account& sender,
                               const std::vector<ECPoint>& receivers,
                               const std::vector<BigInt>& amounts,
                               const std::vector<LedgerEntry>& ledger,
                               const dlog::BSGSSolver& solver,
                               std::string_view context,
                               GenerationMetrics* metrics) {
    const auto start = Clock::now();
    KeyIndex index;
    if (receivers.size() != pp.receiver_count || amounts.size() != pp.receiver_count ||
        !index_ledger(pp, ledger, index)) {
        throw std::invalid_argument("invalid anonymous PGC ledger or receiver count");
    }

    // After removing the sender and all receivers, only potential decoy accounts remain in the index.
    auto take = [&](const ECPoint& key) {
        if (!valid_key(pp, key)) {
            throw std::invalid_argument("invalid anonymous PGC key");
        }
        const auto it = index.find(key.to_string());
        if (it == index.end()) {
            throw std::invalid_argument("unknown or repeated anonymous PGC participant");
        }
        const auto position = it->second;
        index.erase(it);
        return position;
    };
    const auto sender_position = take(sender.public_key.y);
    std::vector<std::size_t> receiver_positions;
    for (const auto& key : receivers) {
        receiver_positions.push_back(take(key));
    }
    std::vector<std::size_t> positions;
    for (const auto& entry : index) {
        positions.push_back(entry.second);
    }
    const auto decoys = pp.participant_count - pp.receiver_count - 1;
    sample(positions, decoys);
    positions.resize(decoys);
    positions.push_back(sender_position);
    positions.insert(positions.end(), receiver_positions.begin(), receiver_positions.end());
    sample(positions, positions.size());

    // The permutation changes the receiver indices. 
    // The i-th amount must still be encrypted under the i-th receiver's public key.
    std::vector<Participant> participants;
    participants.reserve(positions.size());
    std::vector<std::size_t> inverse(ledger.size());
    for (std::size_t j = 0; j < positions.size(); ++j) {
        inverse[positions[j]] = j;
        participants.push_back(ledger[positions[j]]);
    }
    for (auto& position : receiver_positions) {
        position = inverse[position];
    }
    const auto selected = Clock::now();
    auto tx = create_transaction(pp, sender, amounts, participants, inverse[sender_position],
                                 receiver_positions, solver, context, metrics);
    if (metrics) {
        metrics->transaction_generation_ms += milliseconds(start, selected);
    }
    return tx;
}

bool verify_transaction(const PublicParameters& pp,
                        const Transaction& transaction,
                        const std::vector<LedgerEntry>& ledger,
                        std::string_view context) {
    std::vector<std::size_t> positions;
    return verify_and_resolve(pp, transaction, ledger, positions, context);
}

bool apply_transaction(const PublicParameters& pp,
                       const Transaction& transaction,
                       std::vector<LedgerEntry>& ledger,
                       std::string_view context) {
    std::vector<std::size_t> positions;
    if (!verify_and_resolve(pp, transaction, ledger, positions, context)) {
        return false;
    }

    // Homomorphic addition gives an encryption of the updated balance,
    // including for a decoy whose transfer amount is zero. 
    // Compute every sum before replacing the first ledger entry 
    // so a failed group operation leaves the ledger unchanged.
    std::vector<encryption::Ciphertext> updated;
    updated.reserve(positions.size());
    for (std::size_t j = 0; j < positions.size(); ++j) {
        updated.push_back(ledger[positions[j]].balance + transaction.transfers[j]);
    }
    for (std::size_t j = 0; j < positions.size(); ++j) {
        ledger[positions[j]].balance = std::move(updated[j]);
    }
    return true;
}

namespace {

constexpr std::string_view kTransactionHeader = "APGC\x01";
constexpr std::string_view kWalletHeader = "APGW\x02";
// The transaction and account formats use eight-byte big-endian counts. 
// Each subproof retains its own stream encoding.
void write_count(std::ostream& os, std::uint64_t value) {
    for (int shift = 56; shift >= 0; shift -= 8) {
        os.put(static_cast<char>((value >> shift) & 0xff));
    }
}

bool read_count(std::istream& is, std::uint64_t& value) {
    value = 0;
    for (unsigned int i = 0; i < 8; ++i) {
        const int next = is.get();
        if (next == std::char_traits<char>::eof()) {
            is.setstate(std::ios::failbit);
            return false;
        }
        value = (value << 8) | static_cast<unsigned char>(next);
    }
    return true;
}

bool read_header(std::istream& is, std::string_view header) {
    std::array<char, 5> bytes;
    return is.read(bytes.data(), bytes.size()) &&
           std::string_view(bytes.data(), bytes.size()) == header;
}

} // namespace

Transaction initialize_transaction(const PublicParameters& pp) {
    const ECPoint point(pp.encryption.group_ctx);
    const ZnElement scalar(pp.encryption.ring_ctx);

    // The public parameters determine the proof dimensions 
    // and whether a proof of receiver validity is required. 
    // Deserialization checks the encoded counts against these dimensions.
    LegalProof proof{
        {zkp::nizk::twisted_elgamal_batch_well_formedness::initialize_proof(pp.well_formedness),
         {point, scalar}},
        zkp::koon::any_out_of_many::initialize_proof(pp.zero),
        std::nullopt,
        solvency::initialize_proof(pp.solvent)
    };
    if (pp.positive) {
        proof.positive = zkp::koon::homogeneous_range::initialize_proof(*pp.positive);
    }
    return {pp.receiver_count, std::vector<ECPoint>(pp.participant_count, point),
            std::vector<pke::twisted_elgamal::Ciphertext>(pp.participant_count, {point, point}),
            std::move(proof)};
}

// The number of receivers determines whether the proof for L_positive follows the proof for L_zero.
std::ostream& operator<<(std::ostream& os, const LegalProof& proof) {
    os << proof.balance.well_formedness << proof.balance.zero_sum << proof.zero;
    if (proof.positive) {
        os << *proof.positive;
    }
    return os << proof.solvent;
}

std::istream& operator>>(std::istream& is, LegalProof& proof) {
    is >> proof.balance.well_formedness >> proof.balance.zero_sum >> proof.zero;
    if (is && proof.positive) {
        is >> *proof.positive;
    }
    if (is) {
        is >> proof.solvent;
    }
    return is;
}

std::ostream& operator<<(std::ostream& os, const Transaction& tx) {
    if (tx.transfers.size() != tx.public_keys.size() || tx.receiver_count == 0 ||
        tx.receiver_count >= tx.public_keys.size() ||
        tx.proof.positive.has_value() != (tx.receiver_count > 1)) {
        os.setstate(std::ios::failbit);
        return os;
    }
    os.write(kTransactionHeader.data(), kTransactionHeader.size());
    write_count(os, tx.public_keys.size());
    write_count(os, tx.receiver_count);
    for (std::size_t i = 0; i < tx.public_keys.size(); ++i) {
        os << tx.public_keys[i] << tx.transfers[i];
    }
    return os << tx.proof;
}

std::istream& operator>>(std::istream& is, Transaction& tx) {
    std::uint64_t count, receivers;
    if (!read_header(is, kTransactionHeader) || !read_count(is, count) ||
        !read_count(is, receivers) || count != tx.public_keys.size() ||
        count != tx.transfers.size() || receivers != tx.receiver_count ||
        receivers == 0 || receivers >= count ||
        tx.proof.positive.has_value() != (receivers > 1)) {
        is.setstate(std::ios::failbit);
        return is;
    }

    // A truncated proof must leave the caller's transaction unchanged.
    Transaction decoded = tx;
    try {
        for (std::size_t i = 0; i < decoded.public_keys.size(); ++i) {
            if (!(is >> decoded.public_keys[i] >> decoded.transfers[i])) {
                return is;
            }
        }
        if (is >> decoded.proof) {
            tx = std::move(decoded);
        }
    } catch (const CryptoException&) {
        is.setstate(std::ios::failbit);
    }
    return is;
}

bool decode_transaction(const PublicParameters& pp,
                        std::string_view bytes,
                        Transaction& transaction) {
    // The stream operator reads one transaction. The complete encoding must end immediately after the last subproof.
    auto decoded = initialize_transaction(pp);
    std::istringstream input{std::string(bytes)};
    if (!(input >> decoded) || input.peek() != std::char_traits<char>::eof()) {
        return false;
    }
    // Re-encoding also checks the padding of the point at infinity and the length fields in the nested proofs.
    std::ostringstream canonical;
    canonical << decoded;
    if (!canonical || canonical.view() != bytes) {
        return false;
    }
    transaction = std::move(decoded);
    return true;
}

std::ostream& operator<<(std::ostream& os, const LedgerEntry& entry) {
    return os << entry.public_key << entry.balance;
}

std::istream& operator>>(std::istream& is, LedgerEntry& entry) {
    LedgerEntry decoded = entry;
    try {
        if (is >> decoded.public_key >> decoded.balance) {
            if (decoded.public_key.is_at_infinity()) {
                is.setstate(std::ios::failbit);
            } else {
                entry = std::move(decoded);
            }
        }
    } catch (const CryptoException&) {
        is.setstate(std::ios::failbit);
    }
    return is;
}

std::ostream& operator<<(std::ostream& os, const Account& account) {
    // The account encoding includes the secret key and plaintext balance. 
    // The curve and message width determine its interpretation independently of the anonymity set size and the number of receivers.
    if (!valid_width(account.message_bits) || account.identity.size() > kMaxIdentityBytes ||
        account.amount < kBigIntZero ||
        account.amount >= BigInt(std::uint64_t{1} << account.message_bits)) {
        os.setstate(std::ios::failbit);
        return os;
    }
    os.write(kWalletHeader.data(), kWalletHeader.size());
    write_count(os, static_cast<std::uint64_t>(account.public_key.y.group_ctx->curve_id));
    write_count(os, account.message_bits);
    write_count(os, account.identity.size());
    os.write(account.identity.data(), static_cast<std::streamsize>(account.identity.size()));
    os << account.public_key.y << account.secret_key.x << account.balance;
    write_count(os, account.amount.to_uint64());
    return os;
}

std::istream& operator>>(std::istream& is, Account& account) {
    std::uint64_t curve, bits, length;
    if (!read_header(is, kWalletHeader) || !read_count(is, curve) ||
        curve != static_cast<std::uint64_t>(account.public_key.y.group_ctx->curve_id) ||
        !read_count(is, bits) || bits != account.message_bits || !valid_width(bits) ||
        !read_count(is, length) || length > kMaxIdentityBytes) {
        is.setstate(std::ios::failbit);
        return is;
    }
    Account decoded = account;
    decoded.identity.resize(length);
    try {
        std::uint64_t amount;
        if (!is.read(decoded.identity.data(), static_cast<std::streamsize>(length)) ||
            !(is >> decoded.public_key.y >> decoded.secret_key.x >> decoded.balance) ||
            !read_count(is, amount)) {
            return is;
        }

        const auto& key = decoded.public_key.y;
        if (amount >= (std::uint64_t{1} << bits) || !decoded.secret_key.x.is_unit() ||
            key.is_at_infinity() || key.group_ctx->get_generator() * decoded.secret_key.x != key) {
            is.setstate(std::ios::failbit);
            return is;
        }
        decoded.amount = BigInt(amount);
        account = std::move(decoded);
    } catch (const CryptoException&) {
        is.setstate(std::ios::failbit);
    }
    return is;
}

bool decode_account(const PublicParameters& pp, std::string_view bytes, Account& account) {
    auto decoded = initialize_account(pp);
    std::istringstream input{std::string(bytes)};
    if (!(input >> decoded) || input.peek() != std::char_traits<char>::eof()) {
        return false;
    }

    // Since the account includes v, checking h*v against the decrypted point requires no discrete-log computation.
    const auto& enc = pp.encryption;
    if (encryption::decrypt_raw(enc, decoded.secret_key, decoded.balance) !=
        enc.h * ZnElement(enc.ring_ctx, decoded.amount)) {
        return false;
    }
    account = std::move(decoded);
    return true;
}

} // namespace taihang::cryptocurrency::anonymous_pgc
