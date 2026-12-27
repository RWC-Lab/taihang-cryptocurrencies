/****************************************************************************
 * @file      anonymous_pgc.cpp
 * @brief     Anonymous PGC privacy-preserving transaction implementation.
 *
 * The verifier reconstructs the transaction memo from the anonymity set,
 * the transfer ciphertexts, and the current balance ciphertexts.
 * Once the legality proof verifies, the ledger adds each transfer ciphertext
 * to the corresponding balance ciphertext.
 ****************************************************************************/

#include <taihang/cryptocurrency/anonymous_pgc.hpp>

#include <openssl/obj_mac.h>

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
#include <type_traits>
#include <unordered_map>
#include <utility>

#include <taihang/common/check.hpp>
#include <taihang/common/config.hpp>
#include <taihang/zkp/sigma_protocols/multi_exponentiation_proof.hpp>

namespace taihang::cryptocurrency::anonymous_pgc {

namespace {

using zkp::nizk::multi_exponentiation::detail::ProofContext;

std::size_t range_bits(const zkp::range_proofs::aggregate_range::PublicParameters& pp) {
    return pp.range_bits;
}

std::size_t range_bits(
    const zkp::range_proofs::aggregate_bulletproof_plus_plus::PublicParameters& pp) {
    return pp.circuit.range_bits;
}

} // namespace

// Figure 8. NIZK proof of sender solvency.
namespace solvency {
namespace {

namespace binary = zkp::nizk::fixed_weight_binary_vector;
namespace sender = zkp::koon::heterogeneous_1oon_range;
namespace debit = zkp::koon::homogeneous_1oon_range;

// The two statements refer to one sender.
// The heterogeneous proof uses the updated balance
// and the homogeneous proof uses the amount debited.
struct Relations {
    sender::Statement authorization;
    debit::Statement payment;
    std::string binding;
};

constexpr std::string_view version(const PublicParameters&) { return "v1/"; }
constexpr std::string_view version(const BPPlusPlusParameters&) { return "v2/"; }

// S has the same opening in the two statements
// only when the ordered generator bases, the blinding base and the arithmetic contexts agree.
bool compatible(const auto& pp) {
    const auto& first = pp.sender.selector;
    const auto& second = pp.debit.selector;
    return first.group_ctx && first.ring_ctx &&
           pp.sender.range_coordinate == 1 && pp.debit.interval == debit::Interval::Positive &&
           pp.sender.range.range_bits == range_bits(pp.debit.range) &&
           first.group_ctx == second.group_ctx && first.ring_ctx == second.ring_ctx &&
           first.vector_length == second.vector_length &&
           binary::detail::valid_selector(first) && binary::detail::valid_selector(second) &&
           first.g == second.g && first.h == second.h && first.u == second.u &&
           first.vector_g == second.vector_g && first.vector_h == second.vector_h;
}

bool relations(const auto& pp,
               const Statement& statement,
               const binary::Selector& selector,
               std::string_view context,
               Relations& result) {
    const auto& sp = pp.sender.selector;
    const ProofContext ctx{sp.group_ctx.get(), sp.ring_ctx.get()};
    if (!compatible(pp) || !ctx.point(selector.s)) {
        return false;
    }
    const std::size_t n = sp.vector_length;
    if (statement.public_keys.size() != n || statement.balances.size() != n ||
        statement.transfers.size() != n) {
        return false;
    }

    // Both 1-out-of-n proofs use the same anonymity set and commitment S.
    // Append the balance and transfer ciphertexts in public key order.
    std::ostringstream input;
    input.imbue(std::locale::classic());
    input << "taihang/anonymous-pgc/solvency/" << version(pp)
          << context.size() << '/' << context
          << selector.s;
    result.authorization.selector = selector;
    result.payment.selector = selector;
    const auto zero = sp.group_ctx->get_infinity();
    result.authorization.bases.reserve(n);
    result.authorization.outputs.reserve(n);
    result.payment.commitments.reserve(n);
    for (std::size_t j = 0; j < n; ++j) {
        const auto& key = statement.public_keys[j];
        const auto& balance = statement.balances[j];
        const auto& transfer = statement.transfers[j];
        if (!ctx.point(key) || key.is_at_infinity() ||
            !ctx.point(balance.c1) || !ctx.point(balance.c2) ||
            !ctx.point(transfer.c1) || !ctx.point(transfer.c2)) {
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

std::string debit_context(const Relations& statements, const auto& sender_proof) {
    // The Fiat-Shamir input for the second proof includes S and the complete first proof.
    // This fixes the order of the two arguments.
    std::ostringstream out;
    out.imbue(std::locale::classic());
    out << statements.binding << "/debit" << sender_proof;
    return out.str();
}

template <class Result>
Result prove_solvency(const auto& pp,
                      const Statement& statement,
                      const Witness& witness,
                      std::string_view context) {
    const auto& sp = pp.sender.selector;
    const ProofContext ctx{sp.group_ctx.get(), sp.ring_ctx.get()};
    if (!sp.group_ctx || !sp.ring_ctx || witness.index >= sp.vector_length ||
        !ctx.scalar(witness.secret_key) ||
        !witness.secret_key.is_unit() || !ctx.scalar(witness.post_balance) ||
        !ctx.scalar(witness.transfer_value) || !ctx.scalar(witness.transfer_randomness)) {
        throw std::invalid_argument("invalid solvency witness");
    }

    // Both range proofs use the same commitment S to the sender's indication bit vector.
    // The blinding factor is fresh for each transaction.
    const auto [selector, opening] = binary::commit_selector(pp.sender.selector, witness.index);
    Relations statements;
    if (!relations(pp, statement, selector, context, statements)) {
        throw std::invalid_argument("invalid solvency statement");
    }

    // Decryption of B+C gives h*b = (B2+C2) - (B1+C1)*sk^(-1).
    auto authorization = sender::prove(
        pp.sender, statements.authorization,
        {opening, {witness.secret_key.inv(), witness.post_balance}}, statements.binding);

    // Open the negated transfer at the same index.
    // Include the completed authorization proof in the context of the debit proof.
    auto payment = debit::prove(
        pp.debit, statements.payment,
        {opening, -witness.transfer_value, -witness.transfer_randomness},
        debit_context(statements, authorization));
    return {selector, std::move(authorization), std::move(payment)};
}

bool verify_solvency(const auto& pp,
                     const Statement& statement,
                     const auto& proof,
                     std::string_view context) {
    // Reconstruct both statements from S and verify the proofs in transcript order.
    Relations statements;
    return relations(pp, statement, proof.selector, context, statements) &&
           sender::verify(pp.sender, statements.authorization, proof.sender, statements.binding) &&
           debit::verify(pp.debit, statements.payment, proof.debit,
                         debit_context(statements, proof.sender));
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
    if (!compatible(pp)) {
        throw std::invalid_argument("incompatible sender and debit proof parameters");
    }
    return {{ECPoint(pp.sender.selector.group_ctx)}, sender::initialize_proof(pp.sender),
            debit::initialize_proof(pp.debit)};
}

// Write S once. 
// Both subproofs take it as part of their public statement.
std::ostream& operator<<(std::ostream& os, const Proof& proof) {
    return os << proof.selector.s << proof.sender << proof.debit;
}

std::istream& operator>>(std::istream& is, Proof& proof) {
    return is >> proof.selector.s >> proof.sender >> proof.debit;
}

BPPlusPlusParameters setup_bp_plus_plus(const pke::twisted_elgamal::PublicParameters& encryption,
                                        std::size_t participant_count) {
    const auto selector = binary::setup_selector(
        encryption.group_ctx, encryption.ring_ctx, encryption.g, encryption.h, participant_count);
    return {sender::setup_bp_plus_plus(selector, encryption.msg_len_bits, 1),
            debit::setup_bp_plus_plus(
                selector, encryption.msg_len_bits, debit::Interval::Positive)};
}

BPPlusPlusProof initialize_proof(const BPPlusPlusParameters& pp) {
    if (!compatible(pp)) {
        throw std::invalid_argument("incompatible sender and debit proof parameters");
    }
    return {{ECPoint(pp.sender.selector.group_ctx)}, sender::initialize_proof(pp.sender),
            debit::initialize_proof(pp.debit)};
}

std::ostream& operator<<(std::ostream& os, const BPPlusPlusProof& proof) {
    return os << proof.selector.s << proof.sender << proof.debit;
}

std::istream& operator>>(std::istream& is, BPPlusPlusProof& proof) {
    return is >> proof.selector.s >> proof.sender >> proof.debit;
}

Proof prove(const PublicParameters& pp,
            const Statement& statement,
            const Witness& witness,
            std::string_view context) {
    return prove_solvency<Proof>(pp, statement, witness, context);
}

BPPlusPlusProof prove(const BPPlusPlusParameters& pp,
                      const Statement& statement,
                      const Witness& witness,
                      std::string_view context) {
    return prove_solvency<BPPlusPlusProof>(pp, statement, witness, context);
}

bool verify(const PublicParameters& pp,
            const Statement& statement,
            const Proof& proof,
            std::string_view context) {
    return verify_solvency(pp, statement, proof, context);
}

bool verify(const BPPlusPlusParameters& pp,
            const Statement& statement,
            const BPPlusPlusProof& proof,
            std::string_view context) {
    return verify_solvency(pp, statement, proof, context);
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

bool valid_encryption(const encryption::PublicParameters& enc) {
    const ProofContext ctx{enc.group_ctx.get(), enc.ring_ctx.get()};
    return valid_width(enc.msg_len_bits) && enc.group_ctx && enc.ring_ctx &&
           enc.curve_id == enc.group_ctx->curve_id &&
           enc.group_ctx->order == enc.ring_ctx->modulus &&
           enc.msg_size.bn_ptr && enc.msg_size == BigInt(std::uint64_t{1} << enc.msg_len_bits) &&
           ctx.point(enc.g) && ctx.point(enc.h) && enc.g == enc.group_ctx->get_generator() &&
           !enc.h.is_at_infinity() && enc.g != enc.h;
}

bool valid_account_parameters(const auto& pp) {
    return valid_encryption(pp.encryption) && pp.maximum_coins.bn_ptr &&
           pp.maximum_coins == pp.encryption.msg_size;
}

// There must be room for one sender and t receivers.
// Since each receiver gets at least one coin, t itself must fit in the amount interval.
bool valid_dimensions(std::size_t n, std::size_t t, std::size_t bits) {
    constexpr auto limit = std::numeric_limits<std::size_t>::max();
    return valid_width(bits) && n >= 2 && std::has_single_bit(n) && n <= limit / 8 &&
           t > 0 && t < n && t <= limit / (4 * bits) && t < (std::uint64_t{1} << bits);
}

// The same n, t, amount width and Pedersen bases occur in several public parameters.
// Check them before computing n - t - 1 or accessing L_positive.
bool valid_parameters(const auto& pp) {
    const auto& enc = pp.encryption;
    const auto n = pp.participant_count;
    const auto t = pp.receiver_count;
    const auto& batch = pp.well_formedness.batch;
    const auto& sender = pp.solvent.sender;
    const auto same_context = [&](const auto& params) {
        return params.group_ctx == enc.group_ctx && params.ring_ctx == enc.ring_ctx;
    };
    const auto same_bases = [&](const auto& params) {
        return same_context(params) && params.g.group_ctx == enc.group_ctx.get() &&
               params.h.group_ctx == enc.group_ctx.get() && params.g.pt_ptr && params.h.pt_ptr &&
               params.g == enc.g && params.h == enc.h;
    };
    if (!valid_dimensions(n, t, enc.msg_len_bits) || !valid_account_parameters(pp) ||
        pp.positive.has_value() != (t > 1) ||
        !same_bases(pp.well_formedness.encryption) || batch.statement_count != n ||
        batch.opening_length != 2 || batch.output_length != 2 ||
        !same_context(batch.commitment) || batch.commitment.vector_length != 2 * n ||
        !same_context(pp.zero_sum) || pp.zero.statement_count != n || !same_bases(pp.zero) ||
        !same_bases(sender.selector) || sender.selector.vector_length != n ||
        sender.range.range_bits != enc.msg_len_bits ||
        range_bits(pp.solvent.debit.range) != enc.msg_len_bits) {
        return false;
    }

    // For one receiver the proof ends with solvency after the proof of zero openings.
    // No receiver range parameters are needed in this case.
    if (t == 1) {
        return true;
    }
    const auto& receivers = *pp.positive;
    return receivers.interval == positive::Interval::Positive &&
           receivers.subset.statement_count == n && receivers.subset.threshold == t &&
           same_bases(receivers.subset) && range_bits(receivers.range) == enc.msg_len_bits;
}

double milliseconds(Clock::time_point from, Clock::time_point to) {
    return std::chrono::duration<double, std::milli>(to - from).count();
}

bool valid_key(const auto& pp, const ECPoint& key) {
    return key.group_ctx == pp.encryption.group_ctx.get() && key.pt_ptr &&
           !key.is_at_infinity() && key.is_on_curve();
}

bool valid_ciphertext(const auto& pp, const encryption::Ciphertext& ct) {
    return ct.c1.pt_ptr && ct.c2.pt_ptr && ct.c1.group_ctx == pp.encryption.group_ctx.get() &&
           ct.c2.group_ctx == pp.encryption.group_ctx.get() &&
           ct.c1.is_on_curve() && ct.c2.is_on_curve();
}

bool valid_entry(const ECPoint& key, const encryption::Ciphertext& balance) {
    const ProofContext ctx{key.group_ctx, nullptr};
    return ctx.point(key) && !key.is_at_infinity() &&
           ctx.point(balance.c1) && ctx.point(balance.c2);
}

// Each public key identifies one ledger entry.
// The anonymity set and the ledger may list the same accounts in different orders.
bool index_ledger(const auto& pp,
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

BigInt decrypt_balance(const auto& pp,
                       const Account& account,
                       const LedgerEntry& entry,
                       const dlog::BSGSSolver& solver) {
    const auto& enc = pp.encryption;
    const ProofContext ctx{enc.group_ctx.get(), enc.ring_ctx.get()};
    if (!valid_account_parameters(pp) || account.message_bits != enc.msg_len_bits ||
        !valid_key(pp, entry.public_key) || !valid_ciphertext(pp, entry.balance) ||
        !valid_key(pp, account.public_key.y) || entry.public_key != account.public_key.y ||
        !ctx.scalar(account.secret_key.x) || !account.secret_key.x.is_unit() ||
        enc.g * account.secret_key.x != entry.public_key) {
        throw std::invalid_argument("anonymous PGC account and ledger key do not match");
    }

    // The decrypted point is h*v.
    // A solver may cover a larger interval than the account parameters allow,
    // so check the recovered value against the message bound.
    if (!solver.is_ready() || solver.group_ctx != enc.group_ctx.get() ||
        !ctx.point(solver.g) || solver.g != enc.h ||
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
std::string transaction_context(const auto& pp,
                                const auto& tx,
                                const std::vector<encryption::Ciphertext>& balances,
                                std::string_view context) {
    const auto& enc = pp.encryption;
    std::ostringstream out;
    out.imbue(std::locale::classic());
    out << "taihang/anonymous-pgc/" << solvency::version(pp.solvent)
        << enc.curve_id << '/' << enc.msg_len_bits
        << '/' << pp.participant_count << '/' << tx.receiver_count << '/'
        << context.size() << '/' << context << enc.g << enc.h;

    // At position j use the balance before the transfer.
    // Both parties reconstruct this order
    // from the public keys, regardless of the order of the ledger.
    for (std::size_t j = 0; j < pp.participant_count; ++j) {
        out << tx.public_keys[j] << balances[j] << tx.transfers[j];
    }
    return out.str();
}

// The second component C2_j = g*r_j + h*v_j is a Pedersen commitment to v_j.
// The balance, decoy integrity, and receiver validity proofs all use these commitments.
std::vector<ECPoint> commitments(const auto& tx) {
    std::vector<ECPoint> result;
    result.reserve(tx.transfers.size());
    for (const auto& ct : tx.transfers) {
        result.push_back(ct.c2);
    }
    return result;
}

conservation::Statement zero_sum_statement(const auto& pp,
                                           const std::vector<ECPoint>& commitments) {
    // For well-formed ciphertexts, sum_j C2_j = g*sum_j r_j + h*sum_j v_j.
    // If the amounts sum to zero, sum_j r_j is the discrete logarithm of this point to base g.
    auto sum = pp.encryption.group_ctx->get_infinity();
    for (const auto& point : commitments) {
        sum.add_inplace(point);
    }
    return {pp.encryption.g, std::move(sum)};
}

// On success positions[j] is the ledger entry for the j-th transfer.
// Retain this correspondence so that applying the transaction uses the balances just verified.
bool verify_and_resolve(const auto& pp,
                        const auto& tx,
                        const std::vector<LedgerEntry>& ledger,
                        std::vector<std::size_t>& positions,
                        std::string_view context) {
    const std::size_t n = pp.participant_count;
    const std::size_t t = pp.receiver_count;
    const ProofContext ctx{pp.encryption.group_ctx.get(), pp.encryption.ring_ctx.get()};
    const auto& balance = tx.proof.balance;
    if (!valid_parameters(pp) || tx.receiver_count != t || tx.transfers.size() != n ||
        tx.public_keys.size() != n || tx.proof.positive.has_value() != (t > 1) ||
        !ctx.point(balance.well_formedness.p) || !ctx.point(balance.zero_sum.c) ||
        !ctx.scalar(balance.zero_sum.z)) {
        return false;
    }

    KeyIndex index;
    if (!index_ledger(pp, ledger, index)) {
        return false;
    }

    // Read the balances in transaction order.
    // Remove each key after use to detect repeated keys in the anonymity set.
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

    // Section 6.2. The balance proof has two parts, well-formedness and conservation.
    // The remaining proofs account for the decoys, receivers and sender, respectively.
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

template <class Parameters>
Parameters transaction_parameters(const encryption::PublicParameters& enc,
                                  std::size_t n, std::size_t t) {
    if constexpr (std::is_same_v<Parameters, BPPlusPlusParameters>) {
        if (enc.curve_id != NID_X9_62_prime256v1) {
            throw std::invalid_argument("Bulletproofs++ requires P-256");
        }
    }
    const auto message_bits = enc.msg_len_bits;
    if (!valid_dimensions(n, t, message_bits) || !valid_encryption(enc)) {
        throw std::invalid_argument("invalid anonymous PGC dimensions or encryption parameters");
    }

    // Require the group order to exceed n*2^message_bits.
    // A sum of n bounded transfer amounts that vanishes modulo the group order
    // must then vanish over the integers.
    if (enc.group_ctx->order <= enc.msg_size * BigInt(static_cast<std::uint64_t>(n))) {
        throw std::invalid_argument("anonymous PGC scalar field is too small");
    }

    // Only the range arguments in sender solvency and receiver validity
    // depend on the choice of Bulletproofs or Bulletproofs++.
    auto solvent = [&] {
        if constexpr (std::is_same_v<Parameters, BPPlusPlusParameters>) {
            return solvency::setup_bp_plus_plus(enc, n);
        } else {
            return solvency::setup(enc, n);
        }
    }();
    Parameters pp{enc, n, t, enc.msg_size, formation::setup(enc, n),
                  {enc.curve_id, enc.group_ctx, enc.ring_ctx},
                  zero::setup(enc.group_ctx, enc.ring_ctx, enc.g, enc.h, n),
                  std::nullopt, std::move(solvent)};

    // For t = 1, decoy integrity accounts for n - 2 encryptions of zero.
    // The remaining amounts sum to zero and the sender's amount is strictly negative.
    if (t > 1) {
        if constexpr (std::is_same_v<Parameters, BPPlusPlusParameters>) {
            pp.positive = positive::setup_bp_plus_plus(enc.group_ctx, enc.ring_ctx, enc.g, enc.h,
                n, t, message_bits, positive::Interval::Positive);
        } else {
            pp.positive = positive::setup(enc.group_ctx, enc.ring_ctx, enc.g, enc.h,
                n, t, message_bits, positive::Interval::Positive);
        }
    }
    return pp;
}

} // namespace

PublicParameters setup(int curve_id,
                       std::size_t participant_count,
                       std::size_t receiver_count,
                       std::size_t message_bits) {
    if (!valid_width(message_bits)) {
        throw std::invalid_argument("invalid anonymous PGC message width");
    }
    return transaction_parameters<PublicParameters>(
        encryption::setup(curve_id, message_bits), participant_count, receiver_count);
}

PublicParameters setup(const PublicParameters& existing,
                       std::size_t participant_count,
                       std::size_t receiver_count) {
    return transaction_parameters<PublicParameters>(
        existing.encryption, participant_count, receiver_count);
}

BPPlusPlusParameters setup_bp_plus_plus(int curve_id,
                                        std::size_t participant_count,
                                        std::size_t receiver_count,
                                        std::size_t message_bits) {
    if (!valid_width(message_bits) || curve_id != NID_X9_62_prime256v1) {
        throw std::invalid_argument("Bulletproofs++ requires P-256 and 8-, 16- or 32-bit amounts");
    }
    return transaction_parameters<BPPlusPlusParameters>(
        encryption::setup(curve_id, message_bits), participant_count, receiver_count);
}

BPPlusPlusParameters setup_bp_plus_plus(const PublicParameters& existing,
                                        std::size_t participant_count,
                                        std::size_t receiver_count) {
    return transaction_parameters<BPPlusPlusParameters>(
        existing.encryption, participant_count, receiver_count);
}

BPPlusPlusParameters setup_bp_plus_plus(const BPPlusPlusParameters& existing,
                                        std::size_t participant_count,
                                        std::size_t receiver_count) {
    return transaction_parameters<BPPlusPlusParameters>(
        existing.encryption, participant_count, receiver_count);
}

// Publish the key and the encrypted balance.
// The identity, secret key and cached amount remain in the account.
LedgerEntry ledger_entry(const Account& account) {
    const auto& key = account.public_key.y;
    if (!valid_entry(key, account.balance)) {
        throw std::invalid_argument("invalid anonymous PGC ledger entry");
    }
    return {key, account.balance};
}

namespace {

Account empty_account(const auto& pp) {
    if (!valid_account_parameters(pp)) {
        throw std::invalid_argument("invalid anonymous PGC account parameters");
    }
    const ECPoint point(pp.encryption.group_ctx);
    return {"", {point}, {ZnElement(pp.encryption.ring_ctx)}, {point, point},
            kBigIntZero, pp.encryption.msg_len_bits};
}

Account new_account(const auto& pp, const std::string& identity, const BigInt& initial_balance) {
    if (!valid_account_parameters(pp)) {
        throw std::invalid_argument("invalid anonymous PGC account parameters");
    }
    if (identity.size() > kMaxIdentityBytes) {
        throw std::invalid_argument("anonymous PGC identity exceeds the wallet limit");
    }
    if (!initial_balance.bn_ptr || initial_balance < kBigIntZero ||
        initial_balance >= pp.maximum_coins) {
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

LedgerEntry empty_entry(const auto& pp) {
    if (!pp.encryption.group_ctx) {
        throw std::invalid_argument("missing anonymous PGC ledger context");
    }
    const ECPoint point(pp.encryption.group_ctx);
    return {point, {point, point}};
}

dlog::BSGSSolver balance_solver(const encryption::PublicParameters& enc) {
    if (!valid_encryption(enc)) {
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

        // Changing the salt changes every table index.
        // Rebuild the entire table after a collision.
        solver.key_to_index.clear();
        ++solver.hash_salt;
    }
}

void refresh_balance(const auto& pp,
                     Account& account,
                     const LedgerEntry& entry,
                     const dlog::BSGSSolver& solver) {
    // Decrypt before replacing either copy of the balance.
    auto amount = decrypt_balance(pp, account, entry, solver);
    account.balance = entry.balance;
    account.amount = std::move(amount);
}

// Decode into a fresh account.
// The stream reader checks the key pair,
// and the encryption parameters below let us check the cached amount as well.
bool read_account(const auto& pp, std::string_view bytes, Account& account) {
    if (!valid_account_parameters(pp)) {
        return false;
    }
    auto decoded = initialize_account(pp);
    std::istringstream input{std::string(bytes)};
    if (!(input >> decoded) || input.peek() != std::char_traits<char>::eof()) {
        return false;
    }

    // The account includes v. 
    // Compare h*v directly with the decrypted point.
    const auto& enc = pp.encryption;
    if (encryption::decrypt_raw(enc, decoded.secret_key, decoded.balance) !=
        enc.h * ZnElement(enc.ring_ctx, decoded.amount)) {
        return false;
    }
    account = std::move(decoded);
    return true;
}

auto create_transfer(const auto& pp, const Account& sender,
                     const std::vector<BigInt>& amounts,
                     const std::vector<Participant>& participants,
                     std::size_t sender_index,
                     const std::vector<std::size_t>& receiver_indices,
                     const dlog::BSGSSolver& solver,
                     std::string_view context, GenerationMetrics* metrics) {
    const auto start = Clock::now();
    const auto n = pp.participant_count;
    const auto t = pp.receiver_count;
    KeyIndex index;
    if (!valid_parameters(pp) || participants.size() != n || sender_index >= n ||
        amounts.size() != t ||
        receiver_indices.size() != t || !index_ledger(pp, participants, index)) {
        throw std::invalid_argument("invalid anonymous PGC participant set");
    }

    // Sum the amounts as integers before converting them to field elements.
    BigInt debit = kBigIntZero;
    std::vector<bool> active(n, false);
    active[sender_index] = true;
    for (std::size_t i = 0; i < t; ++i) {
        const auto position = receiver_indices[i];
        if (position >= n || active[position] || !amounts[i].bn_ptr ||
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
    // Proving fills each subproof directly.
    // Reserve the two public lists without first allocating a complete proof for deserialization.
    decltype(initialize_transaction(pp)) tx;
    tx.receiver_count = t;
    tx.public_keys.reserve(n);
    tx.transfers.reserve(n);
    std::vector<encryption::Ciphertext> balances;
    balances.reserve(n);

    // Keep the same index j in the public keys, previous balances, ciphertexts and openings.
    // All subsequent statements use this order.
    for (std::size_t j = 0; j < n; ++j) {
        tx.public_keys.push_back(participants[j].public_key);
        balances.push_back(participants[j].balance);
        tx.transfers.push_back(encryption::encrypt(
            pp.encryption, {tx.public_keys[j]}, values[j], randomness[j]));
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
        // Bound v and v-1 at the same t indices to exclude zero.
        positive::Witness receivers;
        // The i-th weight of the range proof refers to the i-th receiver in the witness.
        // Its commitment is at public position receiver_indices[i].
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

// Select decoy accounts without replacement by a partial Fisher-Yates shuffle.
// The same procedure permutes the completed anonymity set.
void sample(std::vector<std::size_t>& positions, std::size_t count) {
    for (std::size_t i = 0; i < count && i + 1 < positions.size(); ++i) {
        const BigInt bound(static_cast<std::uint64_t>(positions.size() - i));
        const auto offset = gen_random_bigint_less_than(bound).to_uint64();
        std::swap(positions[i], positions[i + offset]);
    }
}

auto sample_transfer(const auto& pp, const Account& sender,
                     const std::vector<ECPoint>& receivers,
                     const std::vector<BigInt>& amounts,
                     const std::vector<LedgerEntry>& ledger,
                     const dlog::BSGSSolver& solver,
                     std::string_view context, GenerationMetrics* metrics) {
    const auto start = Clock::now();
    KeyIndex index;
    if (!valid_parameters(pp) || receivers.size() != pp.receiver_count ||
        amounts.size() != pp.receiver_count ||
        !index_ledger(pp, ledger, index)) {
        throw std::invalid_argument("invalid anonymous PGC ledger or receiver count");
    }

    // Remove the sender and receivers before sampling the decoys.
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
    receiver_positions.reserve(receivers.size());
    for (const auto& key : receivers) {
        receiver_positions.push_back(take(key));
    }
    std::vector<std::size_t> positions;
    positions.reserve(index.size());
    for (const auto& entry : index) {
        positions.push_back(entry.second);
    }

    // Sample only the missing n - t - 1 positions.
    // The final shuffle permutes the entire anonymity set, including the sender and receivers.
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
    auto tx = create_transfer(pp, sender, amounts, participants, inverse[sender_position],
                              receiver_positions, solver, context, metrics);

    // The ledger overload also charges participant selection to transaction generation.
    // The time for the legality proof is unchanged.
    if (metrics) {
        metrics->transaction_generation_ms += milliseconds(start, selected);
    }
    return tx;
}

bool check_credit(const auto& pp,
                  const Account& receiver,
                  const auto& transaction,
                  const std::vector<LedgerEntry>& ledger,
                  const dlog::BSGSSolver& solver,
                  std::string_view context) {
    std::vector<std::size_t> positions;
    if (!verify_and_resolve(pp, transaction, ledger, positions, context) ||
        !valid_key(pp, receiver.public_key.y)) {
        return false;
    }

    // Use the balance bound to the legality proof. 
    // The local account may be out of date.
    for (std::size_t j = 0; j < positions.size(); ++j) {
        const auto& entry = ledger[positions[j]];
        if (entry.public_key != receiver.public_key.y) {
            continue;
        }
        const LedgerEntry updated{entry.public_key, entry.balance + transaction.transfers[j]};
        try {
            const auto before = decrypt_balance(pp, receiver, entry, solver);
            const auto after = decrypt_balance(pp, receiver, updated, solver);
            // A decoy's balance stays unchanged and the sender's balance decreases.
            return after > before;
        } catch (const std::invalid_argument&) {
            // The key or solver is incompatible, or a balance is outside the wallet range.
            return false;
        }
    }
    return false;
}

bool apply_transfer(const auto& pp,
                    const auto& transaction,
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

    // Only ledger ciphertexts change here.
    // Each participant can refresh the local account from the updated entry.
    for (std::size_t j = 0; j < positions.size(); ++j) {
        ledger[positions[j]].balance = std::move(updated[j]);
    }
    return true;
}

} // namespace

Account initialize_account(const PublicParameters& pp) {
    return empty_account(pp);
}

Account create_account(const PublicParameters& pp,
                       const std::string& identity,
                       const BigInt& initial_balance) {
    return new_account(pp, identity, initial_balance);
}

bool decode_account(const PublicParameters& pp,
                    std::string_view bytes,
                    Account& account) {
    return read_account(pp, bytes, account);
}

LedgerEntry initialize_ledger_entry(const PublicParameters& pp) {
    return empty_entry(pp);
}

dlog::BSGSSolver make_balance_solver(const PublicParameters& pp) {
    return balance_solver(pp.encryption);
}

// This overload decrypts the local ciphertext.
// To read a later ledger balance, first refresh the account from the corresponding public entry.
BigInt reveal_balance(const PublicParameters& pp,
                      const Account& account,
                      const dlog::BSGSSolver& solver) {
    return decrypt_balance(pp, account, ledger_entry(account), solver);
}

void refresh_account(const PublicParameters& pp,
                     Account& account,
                     const LedgerEntry& entry,
                     const dlog::BSGSSolver& solver) {
    refresh_balance(pp, account, entry, solver);
}

// Both range arguments use the same encryption scheme.
// An account therefore contains no state specific to the range argument.
Account initialize_account(const BPPlusPlusParameters& pp) {
    return empty_account(pp);
}

Account create_account(const BPPlusPlusParameters& pp,
                       const std::string& identity,
                       const BigInt& initial_balance) {
    return new_account(pp, identity, initial_balance);
}

bool decode_account(const BPPlusPlusParameters& pp,
                    std::string_view bytes,
                    Account& account) {
    return read_account(pp, bytes, account);
}

LedgerEntry initialize_ledger_entry(const BPPlusPlusParameters& pp) {
    return empty_entry(pp);
}

dlog::BSGSSolver make_balance_solver(const BPPlusPlusParameters& pp) {
    return balance_solver(pp.encryption);
}

BigInt reveal_balance(const BPPlusPlusParameters& pp,
                      const Account& account,
                      const dlog::BSGSSolver& solver) {
    return decrypt_balance(pp, account, ledger_entry(account), solver);
}

void refresh_account(const BPPlusPlusParameters& pp,
                     Account& account,
                     const LedgerEntry& entry,
                     const dlog::BSGSSolver& solver) {
    refresh_balance(pp, account, entry, solver);
}

// With a prescribed anonymity set, the indices refer to the supplied participant vector.
// The order of receiver_indices agrees with that of amounts.
Transaction create_transaction(const PublicParameters& pp,
                               const Account& sender,
                               const std::vector<BigInt>& amounts,
                               const std::vector<Participant>& participants,
                               std::size_t sender_index,
                               const std::vector<std::size_t>& receiver_indices,
                               const dlog::BSGSSolver& solver,
                               std::string_view context,
                               GenerationMetrics* metrics) {
    return create_transfer(pp, sender, amounts, participants, sender_index, receiver_indices,
                           solver, context, metrics);
}

// With a full ledger, identify the receivers by public key
// and sample the remaining participants before creating the transfer.
Transaction create_transaction(const PublicParameters& pp,
                               const Account& sender,
                               const std::vector<ECPoint>& receivers,
                               const std::vector<BigInt>& amounts,
                               const std::vector<LedgerEntry>& ledger,
                               const dlog::BSGSSolver& solver,
                               std::string_view context,
                               GenerationMetrics* metrics) {
    return sample_transfer(pp, sender, receivers, amounts, ledger, solver, context, metrics);
}

bool verify_transaction(const PublicParameters& pp,
                        const Transaction& transaction,
                        const std::vector<LedgerEntry>& ledger,
                        std::string_view context) {
    std::vector<std::size_t> positions;
    return verify_and_resolve(pp, transaction, ledger, positions, context);
}

bool can_receive(const PublicParameters& pp,
                 const Account& receiver,
                 const Transaction& transaction,
                 const std::vector<LedgerEntry>& ledger,
                 const dlog::BSGSSolver& solver,
                 std::string_view context) {
    return check_credit(pp, receiver, transaction, ledger, solver, context);
}

bool apply_transaction(const PublicParameters& pp,
                       const Transaction& transaction,
                       std::vector<LedgerEntry>& ledger,
                       std::string_view context) {
    return apply_transfer(pp, transaction, ledger, context);
}

// Use the same participant selection and account operations for Bulletproofs++.
// The parameter type determines the receiver and solvency proofs.
BPPlusPlusTransaction create_transaction(const BPPlusPlusParameters& pp,
                                         const Account& sender,
                                         const std::vector<BigInt>& amounts,
                                         const std::vector<Participant>& participants,
                                         std::size_t sender_index,
                                         const std::vector<std::size_t>& receiver_indices,
                                         const dlog::BSGSSolver& solver,
                                         std::string_view context,
                                         GenerationMetrics* metrics) {
    return create_transfer(pp, sender, amounts, participants, sender_index, receiver_indices,
                           solver, context, metrics);
}

BPPlusPlusTransaction create_transaction(const BPPlusPlusParameters& pp,
                                         const Account& sender,
                                         const std::vector<ECPoint>& receivers,
                                         const std::vector<BigInt>& amounts,
                                         const std::vector<LedgerEntry>& ledger,
                                         const dlog::BSGSSolver& solver,
                                         std::string_view context,
                                         GenerationMetrics* metrics) {
    return sample_transfer(pp, sender, receivers, amounts, ledger, solver, context, metrics);
}

bool verify_transaction(const BPPlusPlusParameters& pp,
                        const BPPlusPlusTransaction& transaction,
                        const std::vector<LedgerEntry>& ledger,
                        std::string_view context) {
    std::vector<std::size_t> positions;
    return verify_and_resolve(pp, transaction, ledger, positions, context);
}

bool can_receive(const BPPlusPlusParameters& pp,
                 const Account& receiver,
                 const BPPlusPlusTransaction& transaction,
                 const std::vector<LedgerEntry>& ledger,
                 const dlog::BSGSSolver& solver,
                 std::string_view context) {
    return check_credit(pp, receiver, transaction, ledger, solver, context);
}

bool apply_transaction(const BPPlusPlusParameters& pp,
                       const BPPlusPlusTransaction& transaction,
                       std::vector<LedgerEntry>& ledger,
                       std::string_view context) {
    return apply_transfer(pp, transaction, ledger, context);
}

namespace {

// A transaction carries one four-byte identifier and one version byte.
// Versions 1 and 2 select Bulletproofs and Bulletproofs++, respectively.
// Accounts have a common format since they contain no range proof.
constexpr std::string_view kTransactionHeader = "APGC\x01";
constexpr std::string_view kBPPlusPlusHeader = "APGC\x02";
constexpr std::string_view kWalletHeader = "APGW\x02";

// The transaction and account formats use eight-byte big-endian counts.
// The proof vectors retain their eight-byte little-endian counts.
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

// The fixed-width encoding of the identity consists entirely of zeros.
// Check the complete point before publishing a wallet or ledger entry.
bool read_point(std::istream& is, ECPoint& point) {
    std::vector<std::uint8_t> bytes(point.group_ctx->get_point_byte_len());
    if (!is.read(reinterpret_cast<char*>(bytes.data()),
                 static_cast<std::streamsize>(bytes.size()))) {
        return false;
    }
    point.from_bytes(bytes.data());
    if (point.to_bytes() != bytes) {
        is.setstate(std::ios::failbit);
        return false;
    }
    return true;
}

// A public key is the first point in a transaction, ledger entry or account.
// Check its prefix before reading a point of the configured width.
bool read_public_key(std::istream& is, ECPoint& key) {
    const auto prefix = is.peek();
    const bool matches = config::use_point_compression
        ? (prefix == 0x02 || prefix == 0x03)
        : prefix == 0x04;
    if (!key.group_ctx || !matches) {
        is.setstate(std::ios::failbit);
        return false;
    }
    return read_point(is, key);
}

bool read_balance(std::istream& is, encryption::Ciphertext& balance) {
    return read_point(is, balance.c1) && read_point(is, balance.c2);
}

bool read_header(std::istream& is, std::string_view header) {
    std::array<char, 5> bytes;
    return is.read(bytes.data(), bytes.size()) &&
           std::string_view(bytes.data(), bytes.size()) == header;
}

template <class Transfer, class LegalityProof>
Transfer empty_transaction(const auto& pp) {
    if (!valid_parameters(pp)) {
        throw std::invalid_argument("inconsistent anonymous PGC parameters");
    }
    const ECPoint point(pp.encryption.group_ctx);
    const ZnElement scalar(pp.encryption.ring_ctx);

    // The public parameters determine the proof dimensions
    // and whether a proof of receiver validity is required.
    // Deserialization checks the encoded counts against these dimensions.
    LegalityProof proof{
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
std::ostream& write_proof(std::ostream& os, const auto& proof) {
    os << proof.balance.well_formedness << proof.balance.zero_sum << proof.zero;
    if (proof.positive) {
        os << *proof.positive;
    }
    return os << proof.solvent;
}

std::istream& read_proof(std::istream& is, auto& proof) {
    is >> proof.balance.well_formedness >> proof.balance.zero_sum >> proof.zero;
    if (is && proof.positive) {
        is >> *proof.positive;
    }
    if (is) {
        is >> proof.solvent;
    }
    return is;
}

std::ostream& write_transaction(std::ostream& os, const auto& tx, std::string_view header) {
    if (tx.transfers.size() != tx.public_keys.size() || tx.receiver_count == 0 ||
        tx.receiver_count >= tx.public_keys.size() ||
        tx.proof.positive.has_value() != (tx.receiver_count > 1)) {
        os.setstate(std::ios::failbit);
        return os;
    }
    // Write n and t once after the header.
    // Each participant then contributes three points (pk_j, C1_j, C2_j).
    // The ledger supplies B_j separately.
    os.write(header.data(), static_cast<std::streamsize>(header.size()));
    write_count(os, tx.public_keys.size());
    write_count(os, tx.receiver_count);
    for (std::size_t i = 0; i < tx.public_keys.size(); ++i) {
        os << tx.public_keys[i] << tx.transfers[i];
    }
    return os << tx.proof;
}

std::istream& read_transaction(std::istream& is, auto& tx, std::string_view header) {
    // Check the version and counts against the initialized transaction
    // before reading any of the public keys or subproofs.
    std::uint64_t count, receivers;
    if (!read_header(is, header) || !read_count(is, count) ||
        !read_count(is, receivers) || count != tx.public_keys.size() ||
        count != tx.transfers.size() || receivers != tx.receiver_count ||
        receivers == 0 || receivers >= count ||
        tx.proof.positive.has_value() != (receivers > 1)) {
        is.setstate(std::ios::failbit);
        return is;
    }

    // A truncated proof must leave the caller's transaction unchanged.
    auto decoded = tx;
    try {
        for (std::size_t i = 0; i < decoded.public_keys.size(); ++i) {
            if (!read_public_key(is, decoded.public_keys[i]) || !(is >> decoded.transfers[i])) {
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

bool decode_transfer(const auto& pp, std::string_view bytes, auto& transaction) {
    // The complete encoding ends immediately after the last subproof.
    try {
        auto decoded = initialize_transaction(pp);
        std::istringstream input{std::string(bytes)};
        if (!(input >> decoded) || input.peek() != std::char_traits<char>::eof()) {
            return false;
        }

        // Check the padding of the point at infinity and all nested lengths.
        std::ostringstream canonical;
        canonical << decoded;
        if (!canonical || canonical.view() != bytes) {
            return false;
        }
        // Decoding establishes the encoding only.
        // Checking legality also requires the current ledger and the transaction context.
        transaction = std::move(decoded);
        return true;
    } catch (const std::invalid_argument&) {
        return false;
    }
}

} // namespace

Transaction initialize_transaction(const PublicParameters& pp) {
    return empty_transaction<Transaction, LegalProof>(pp);
}

std::ostream& operator<<(std::ostream& os, const LegalProof& proof) {
    return write_proof(os, proof);
}

std::istream& operator>>(std::istream& is, LegalProof& proof) {
    return read_proof(is, proof);
}

std::ostream& operator<<(std::ostream& os, const Transaction& tx) {
    return write_transaction(os, tx, kTransactionHeader);
}

std::istream& operator>>(std::istream& is, Transaction& tx) {
    return read_transaction(is, tx, kTransactionHeader);
}

bool decode_transaction(const PublicParameters& pp,
                        std::string_view bytes,
                        Transaction& transaction) {
    return decode_transfer(pp, bytes, transaction);
}

BPPlusPlusTransaction initialize_transaction(const BPPlusPlusParameters& pp) {
    return empty_transaction<BPPlusPlusTransaction, BPPlusPlusLegalProof>(pp);
}

std::ostream& operator<<(std::ostream& os, const BPPlusPlusLegalProof& proof) {
    return write_proof(os, proof);
}

std::istream& operator>>(std::istream& is, BPPlusPlusLegalProof& proof) {
    return read_proof(is, proof);
}

std::ostream& operator<<(std::ostream& os, const BPPlusPlusTransaction& tx) {
    return write_transaction(os, tx, kBPPlusPlusHeader);
}

std::istream& operator>>(std::istream& is, BPPlusPlusTransaction& tx) {
    return read_transaction(is, tx, kBPPlusPlusHeader);
}

bool decode_transaction(const BPPlusPlusParameters& pp,
                        std::string_view bytes,
                        BPPlusPlusTransaction& transaction) {
    return decode_transfer(pp, bytes, transaction);
}

// A public entry consists of pk and the two components of B.
// There is no transfer ciphertext or account opening in this encoding.
std::ostream& operator<<(std::ostream& os, const LedgerEntry& entry) {
    if (!valid_entry(entry.public_key, entry.balance)) {
        os.setstate(std::ios::failbit);
        return os;
    }
    return os << entry.public_key << entry.balance;
}

std::istream& operator>>(std::istream& is, LedgerEntry& entry) {
    const auto* group = entry.public_key.group_ctx;
    if (!group || entry.balance.c1.group_ctx != group || entry.balance.c2.group_ctx != group) {
        is.setstate(std::ios::failbit);
        return is;
    }
    LedgerEntry decoded{ECPoint(group), {ECPoint(group), ECPoint(group)}};
    try {
        if (read_public_key(is, decoded.public_key) && read_balance(is, decoded.balance)) {
            entry = std::move(decoded);
        }
    } catch (const CryptoException&) {
        is.setstate(std::ios::failbit);
    }
    return is;
}

std::ostream& operator<<(std::ostream& os, const Account& account) {
    // The account encoding includes the secret key and plaintext balance.
    // The curve and message width suffice to read the account for any n and t.
    const auto& key = account.public_key.y;
    const auto& secret = account.secret_key.x;
    const ProofContext ctx{key.group_ctx, secret.ring_ctx};
    if (!valid_width(account.message_bits) || account.identity.size() > kMaxIdentityBytes ||
        !valid_entry(key, account.balance) || !ctx.scalar(secret) ||
        ctx.ring->modulus != ctx.group->order || !secret.is_unit() ||
        !account.amount.bn_ptr || account.amount < kBigIntZero ||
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
    const auto* group = account.public_key.y.group_ctx;
    const auto* ring = account.secret_key.x.ring_ctx;
    if (!group || !ring || ring->modulus != group->order ||
        account.balance.c1.group_ctx != group || account.balance.c2.group_ctx != group ||
        !read_header(is, kWalletHeader) || !read_count(is, curve) ||
        curve != static_cast<std::uint64_t>(group->curve_id) ||
        !read_count(is, bits) || bits != account.message_bits || !valid_width(bits) ||
        !read_count(is, length) || length > kMaxIdentityBytes) {
        is.setstate(std::ios::failbit);
        return is;
    }
    // Only the contexts and the amount width come from the destination account.
    Account decoded{std::string(length, '\0'), {ECPoint(group)}, {ZnElement(ring)},
                    {ECPoint(group), ECPoint(group)}, kBigIntZero, account.message_bits};
    try {
        std::uint64_t amount;
        if (!is.read(decoded.identity.data(), static_cast<std::streamsize>(length)) ||
            !read_public_key(is, decoded.public_key.y) || !(is >> decoded.secret_key.x) ||
            !read_balance(is, decoded.balance) || !read_count(is, amount)) {
            return is;
        }

        // The account stores both keys.
        // Check pk = g*sk and require an invertible sk since the solvency witness uses its inverse.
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

} // namespace taihang::cryptocurrency::anonymous_pgc
