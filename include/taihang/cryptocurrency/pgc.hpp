/****************************************************************************
 * @file      pgc.hpp
 * @brief     Privacy-preserving cryptocurrency transactions.
 *
 * PGC is the modern Taihang application-layer translation of Kunlun's ADCP
 * construction. It uses twisted-ElGamal encryption, sigma-protocol proofs,
 * and aggregated Bulletproofs to prove confidential transfers.
 *
 * Unlike the original ADCP transaction format, a transaction has no serial
 * number. Replay protection, transaction ordering, and chain-level identity
 * belong to the surrounding ledger and are deliberately outside this module.
 ****************************************************************************/

#ifndef TAIHANG_CRYPTOCURRENCY_PGC_HPP
#define TAIHANG_CRYPTOCURRENCY_PGC_HPP

#include <iosfwd>
#include <utility>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <taihang/algorithm/bsgs_dlog.hpp>
#include <taihang/crypto/ec_group.hpp>
#include <taihang/crypto/zn.hpp>
#include <taihang/pke/twisted_elgamal.hpp>
#include <taihang/zkp/range_proofs/bullet_proof.hpp>
#include <taihang/zkp/range_proofs/twisted_elgamal_range_proof.hpp>
#include <taihang/zkp/sigma_protocols/dlog_equality.hpp>
#include <taihang/zkp/sigma_protocols/dlog_knowledge.hpp>
#include <taihang/zkp/sigma_protocols/twisted_elgamal_plaintext_equality.hpp>
#include <taihang/zkp/sigma_protocols/twisted_elgamal_plaintext_knowledge.hpp>

namespace taihang::cryptocurrency::pgc {

/** @brief Public and application-specific system parameters. */
struct PublicParameters {
    int curve_id = 0;
    std::size_t range_bits = 0;
    std::size_t max_receivers = 0;
    BigInt maximum_coins;
    pke::twisted_elgamal::PublicParameters encryption;
    zkp::range_proofs::bulletproof::PublicParameters range;
    pke::twisted_elgamal::PublicKey supervisor_public_key;
};

struct SupervisorParameters {
    pke::twisted_elgamal::SecretKey supervisor_secret_key;
};

/**
 * @brief Account state used by the transaction builder and ledger adapter.
 *
 * `balance` is a private convenience cache for the owner. A ledger should
 * treat `balance_ciphertext` as the authoritative public state and may omit
 * the cache when persisting an account for a party that does not own it.
 */
struct Account {
    std::string identity;
    pke::twisted_elgamal::PublicKey public_key;
    pke::twisted_elgamal::SecretKey secret_key;
    pke::twisted_elgamal::Ciphertext balance_ciphertext;
    std::optional<ZnElement> balance;
};

/** @brief Proof-bearing confidential one-recipient transfer. */
struct Transaction {
    pke::twisted_elgamal::Ciphertext sender_balance_ciphertext;
    pke::twisted_elgamal::PublicKey sender;
    pke::twisted_elgamal::PublicKey receiver;
    pke::twisted_elgamal::MrCiphertext transfer_ciphertext;

    zkp::nizk::twisted_elgamal_plaintext_equality::Proof transfer_plaintext_equality;
    zkp::range_proofs::bulletproof::Proof balance_range;
    pke::twisted_elgamal::Ciphertext refreshed_sender_balance_ciphertext;
    zkp::nizk::twisted_elgamal_plaintext_knowledge::Proof refreshed_balance_knowledge;
    zkp::nizk::dlog_equality::Proof refresh_correctness;
};

/** @brief Proof-bearing confidential transfer to 2^k-1 recipients. */
struct MultiRecipientTransaction {
    pke::twisted_elgamal::Ciphertext sender_balance_ciphertext;
    pke::twisted_elgamal::PublicKey sender;
    pke::twisted_elgamal::Ciphertext sender_transfer_ciphertext;
    std::vector<pke::twisted_elgamal::PublicKey> receivers;
    std::vector<pke::twisted_elgamal::MrCiphertext> receiver_transfer_ciphertexts;

    std::vector<zkp::nizk::twisted_elgamal_plaintext_equality::Proof> transfer_plaintext_equalities;
    zkp::range_proofs::bulletproof::Proof balance_range;
    pke::twisted_elgamal::Ciphertext refreshed_sender_balance_ciphertext;
    zkp::nizk::twisted_elgamal_plaintext_knowledge::Proof refreshed_balance_knowledge;
    zkp::nizk::dlog_knowledge::Proof balance_conservation;
    zkp::nizk::dlog_equality::Proof refresh_correctness;
};

struct OpenPolicy { ZnElement value; };
struct RatePolicy { BigInt numerator; BigInt denominator; };
struct LimitPolicy { BigInt lower; BigInt upper; };

/** @brief Proof that an account holder knows the opening of a transfer. */
using PolicyProof = zkp::nizk::dlog_equality::Proof;

PolicyProof prove_open_policy(const PublicParameters& pp,
                              const Account& claimant,
                              const Transaction& transaction,
                              const OpenPolicy& policy,
                              std::string_view context = {});

bool verify_open_policy(const PublicParameters& pp,
                        const pke::twisted_elgamal::PublicKey& claimant,
                        const Transaction& transaction,
                        const OpenPolicy& policy,
                        const PolicyProof& proof,
                        std::string_view context = {});

/**
 * @brief Prove that two transfers satisfy a public rate.
 *
 * The claimant must be the receiver of @p incoming and the sender of
 * @p outgoing. The proof establishes
 * `outgoing / incoming = numerator / denominator` without revealing either
 * transfer amount.
 */
PolicyProof prove_rate_policy(const PublicParameters& pp,
                              const Account& claimant,
                              const Transaction& incoming,
                              const Transaction& outgoing,
                              const RatePolicy& policy,
                              std::string_view context = {});

bool verify_rate_policy(const PublicParameters& pp,
                        const pke::twisted_elgamal::PublicKey& claimant,
                        const Transaction& incoming,
                        const Transaction& outgoing,
                        const RatePolicy& policy,
                        const PolicyProof& proof,
                        std::string_view context = {});

using LimitPolicyProof =
    zkp::range_proofs::twisted_elgamal_range_proof::SecretKeyKnowledgeProof;

/**
 * @brief Prove that the sum of a claimant's outgoing transfers lies in a
 * public half-open interval [lower, upper).
 */
LimitPolicyProof prove_limit_policy(const PublicParameters& pp,
                                    const Account& claimant,
                                    const std::vector<Transaction>& transactions,
                                    const LimitPolicy& policy,
                                    const dlog::BSGSSolver& solver,
                                    std::string_view context = {});

bool verify_limit_policy(const PublicParameters& pp,
                         const pke::twisted_elgamal::PublicKey& claimant,
                         const std::vector<Transaction>& transactions,
                         const LimitPolicy& policy,
                         const LimitPolicyProof& proof,
                         std::string_view context = {});

PublicParameters setup(int curve_id,
                       std::size_t range_bits,
                       std::size_t max_receivers);

std::pair<PublicParameters, SupervisorParameters> setup_with_supervisor(
    int curve_id,
    std::size_t range_bits,
    std::size_t max_receivers);

void initialize(const PublicParameters& pp);

Account create_account(const PublicParameters& pp,
                       std::string identity,
                       const ZnElement& initial_balance);

ZnElement reveal_balance(const PublicParameters& pp,
                         const Account& account,
                         const dlog::BSGSSolver& solver);

Transaction create_transaction(const PublicParameters& pp,
                               const Account& sender,
                               const pke::twisted_elgamal::PublicKey& receiver,
                               const ZnElement& amount,
                               std::string_view context = {});

bool verify_transaction(const PublicParameters& pp,
                        const Transaction& transaction,
                        std::string_view context = {});

bool apply_transaction(const PublicParameters& pp,
                       const Transaction& transaction,
                       Account& sender,
                       Account& receiver,
                       std::string_view context = {});

ZnElement supervise_transaction(const PublicParameters& pp,
                               const SupervisorParameters& supervisor,
                                const Transaction& transaction,
                                const dlog::BSGSSolver& solver);

MultiRecipientTransaction create_multi_recipient_transaction(
    const PublicParameters& pp,
    const Account& sender,
    const std::vector<pke::twisted_elgamal::PublicKey>& receivers,
    const std::vector<ZnElement>& amounts,
    std::string_view context = {});

bool verify_multi_recipient_transaction(
    const PublicParameters& pp,
    const MultiRecipientTransaction& transaction,
    std::string_view context = {});

bool apply_multi_recipient_transaction(
    const PublicParameters& pp,
    const MultiRecipientTransaction& transaction,
    Account& sender,
    std::vector<Account>& receivers,
    std::string_view context = {});

std::vector<ZnElement> supervise_multi_recipient_transaction(
    const PublicParameters& pp,
    const SupervisorParameters& supervisor,
    const MultiRecipientTransaction& transaction,
    const dlog::BSGSSolver& solver);

std::string transaction_context(const PublicParameters& pp,
                                const Transaction& transaction);

std::string multi_recipient_transaction_context(
    const PublicParameters& pp,
    const MultiRecipientTransaction& transaction);

bool save_account(const Account& account, const std::string& filename);
bool load_account(Account& account,
                  const PublicParameters& pp,
                  const std::string& filename);
bool save_transaction(const Transaction& transaction, const std::string& filename);
bool load_transaction(Transaction& transaction,
                      const PublicParameters& pp,
                      const std::string& filename);
bool save_multi_recipient_transaction(const MultiRecipientTransaction& transaction,
                                      const std::string& filename);
bool load_multi_recipient_transaction(MultiRecipientTransaction& transaction,
                                      const PublicParameters& pp,
                                      const std::string& filename);

/** @brief Persist deterministic public parameters and the supervisor key. */
bool save_public_parameters(const PublicParameters& pp, const std::string& filename);
bool load_public_parameters(PublicParameters& pp, const std::string& filename);

/** @brief Persist and recover the supervisor's secret key. */
bool save_supervisor_parameters(const SupervisorParameters& supervisor,
                               const std::string& filename);
bool load_supervisor_parameters(SupervisorParameters& supervisor,
                               const PublicParameters& pp,
                               const std::string& filename);

} // namespace taihang::cryptocurrency::pgc

#endif // TAIHANG_CRYPTOCURRENCY_PGC_HPP
