/****************************************************************************
 * @file      anonymous_pgc.hpp
 * @brief     Privacy-preserving cryptocurrency transactions.
 *
 * Anonymous PGC supports single-receiver and multi-receiver transfers.
 * It uses twisted-ElGamal encryption, sigma-protocol proofs,
 * and proofs of partial knowledge
 * to hide the sender, receivers, and transfer amounts.
 ****************************************************************************/

#ifndef TAIHANG_CRYPTOCURRENCY_ANONYMOUS_PGC_HPP
#define TAIHANG_CRYPTOCURRENCY_ANONYMOUS_PGC_HPP

#include <cstddef>
#include <iosfwd>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <taihang/algorithm/bsgs_dlog.hpp>
#include <taihang/pke/twisted_elgamal.hpp>
#include <taihang/zkp/k_out_of_n_protocols/any_out_of_many_proof.hpp>
#include <taihang/zkp/k_out_of_n_protocols/heterogeneous_1oon_range_proof.hpp>
#include <taihang/zkp/k_out_of_n_protocols/homogeneous_1oon_range_proof.hpp>
#include <taihang/zkp/k_out_of_n_protocols/homogeneous_koon_range_proof.hpp>
#include <taihang/zkp/sigma_protocols/dlog_knowledge.hpp>
#include <taihang/zkp/sigma_protocols/fixed_weight_binary_vector_proof.hpp>
#include <taihang/zkp/sigma_protocols/twisted_elgamal_batch_well_formedness_proof.hpp>

namespace taihang::cryptocurrency::anonymous_pgc {

/**
 * @brief Proof of sender solvency.
 *
 * Let B = (B1, B2) and C = (C1, C2)
 * denote the balance ciphertext and transfer ciphertext of the sender.
 * The heterogeneous 1-out-of-n range proof establishes knowledge of u = sk^(-1)
 * and an updated balance b in [0, maximum_coins) satisfying
 *
 *   pk * u = g,
 *   (B1 + C1) * u + h * b = B2 + C2.
 *
 * The homogeneous 1-out-of-n range proof establishes that -C2 commits to a positive amount.
 * As in Figure 8, the two proofs share a commitment to the same indication bit vector,
 * so both statements refer to the same sender.
 */
namespace solvency {

/** @brief Public parameters for the two range proofs and their common index commitment. */
struct PublicParameters {
    zkp::koon::heterogeneous_1oon_range::PublicParameters sender;
    zkp::koon::homogeneous_1oon_range::PublicParameters debit;
};

/** @brief Anonymity set, balance ciphertexts, and transfer ciphertexts in the same order. */
struct Statement {
    std::vector<ECPoint> public_keys;
    /// B_j is the balance before applying C_j at public_keys[j].
    std::vector<pke::twisted_elgamal::Ciphertext> balances;
    std::vector<pke::twisted_elgamal::Ciphertext> transfers;
};

/** @brief Sender's secret key, index, updated balance, and opening of the transfer ciphertext. */
struct Witness {
    ZnElement secret_key;
    std::size_t index = 0;
    /// Plaintext of B_index + C_index, including the sender's debit.
    ZnElement post_balance;
    ZnElement transfer_value; ///< Signed transfer amount of the sender.
    ZnElement transfer_randomness;
};

/** @brief The two 1-out-of-n range proofs and their common commitment S. */
struct Proof {
    zkp::nizk::fixed_weight_binary_vector::Selector selector;
    /// Proves knowledge of the inverse secret key and bounds the updated balance.
    zkp::koon::heterogeneous_1oon_range::Proof sender;
    /// Proves that the negated transfer at the same position is strictly positive.
    zkp::koon::homogeneous_1oon_range::Proof debit;

    bool operator==(const Proof& other) const = default;
    friend std::ostream& operator<<(std::ostream& os, const Proof& proof);
    /** @note The caller must initialize both range proofs before deserialization. */
    friend std::istream& operator>>(std::istream& is, Proof& proof);
};

/** @brief Set up the solvency proof with the twisted-ElGamal parameters. */
PublicParameters setup(const pke::twisted_elgamal::PublicParameters& encryption,
                       std::size_t participant_count);

/** @brief Initialize the point and scalar contexts for a solvency proof. */
Proof initialize_proof(const PublicParameters& pp);

/** @brief Prove that the sender knows the secret key and has sufficient balance. */
Proof prove(const PublicParameters& pp,
            const Statement& statement,
            const Witness& witness,
            std::string_view context = {});

/** @brief Verify both range proofs against the same sender commitment. */
bool verify(const PublicParameters& pp,
            const Statement& statement,
            const Proof& proof,
            std::string_view context = {});

/** @brief Public parameters for the two Bulletproofs++ range proofs on the same index. */
struct BPPlusPlusParameters {
    zkp::koon::heterogeneous_1oon_range::BPPlusPlusParameters sender;
    zkp::koon::homogeneous_1oon_range::BPPlusPlusParameters debit;
};

/**
 * @brief Proof of sender solvency with Bulletproofs++.
 *
 * The updated balance lies in [0, maximum_coins).
 * The debit lies in [1, maximum_coins).
 * Both proofs use the same index commitment S.
 */
struct BPPlusPlusProof {
    zkp::nizk::fixed_weight_binary_vector::Selector selector;
    zkp::koon::heterogeneous_1oon_range::BPPlusPlusProof sender;
    zkp::koon::homogeneous_1oon_range::BPPlusPlusProof debit;

    bool operator==(const BPPlusPlusProof& other) const = default;
    friend std::ostream& operator<<(std::ostream& os, const BPPlusPlusProof& proof);
    /** @note The caller must initialize both range proofs before deserialization. */
    friend std::istream& operator>>(std::istream& is, BPPlusPlusProof& proof);
};

/** @brief Set up both range proofs with the same twisted-ElGamal bases on P-256. */
BPPlusPlusParameters setup_bp_plus_plus(const pke::twisted_elgamal::PublicParameters& encryption,
                                        std::size_t participant_count);

/** @brief Initialize the index commitment and both range proofs for deserialization. */
BPPlusPlusProof initialize_proof(const BPPlusPlusParameters& pp);

/** @brief Prove that the sender knows the secret key and has sufficient balance. */
BPPlusPlusProof prove(const BPPlusPlusParameters& pp,
                      const Statement& statement,
                      const Witness& witness,
                      std::string_view context = {});

/** @brief Verify both range proofs against the same sender commitment. */
bool verify(const BPPlusPlusParameters& pp,
            const Statement& statement,
            const BPPlusPlusProof& proof,
            std::string_view context = {});

} // namespace solvency

/** @brief Public parameters for an anonymity set of size n and t receivers. */
struct PublicParameters {
    pke::twisted_elgamal::PublicParameters encryption;
    std::size_t participant_count = 0;
    std::size_t receiver_count = 0;
    BigInt maximum_coins; ///< Exclusive upper bound on an amount, equal to 2^message_bits.
    zkp::nizk::twisted_elgamal_batch_well_formedness::PublicParameters well_formedness;
    zkp::nizk::dlog_knowledge::PublicParameters zero_sum;
    /// Parameters for the proof of decoy integrity.
    zkp::koon::any_out_of_many::PublicParameters zero;
    /// For a single receiver, the other three proofs imply receiver validity.
    std::optional<zkp::koon::homogeneous_range::PublicParameters> positive;
    solvency::PublicParameters solvent;
};

/** @brief Use Bulletproofs++ for receiver validity and sender solvency. */
struct BPPlusPlusParameters {
    pke::twisted_elgamal::PublicParameters encryption;
    std::size_t participant_count = 0;
    std::size_t receiver_count = 0;
    BigInt maximum_coins; ///< Exclusive upper bound on an amount, equal to 2^message_bits.
    zkp::nizk::twisted_elgamal_batch_well_formedness::PublicParameters well_formedness;
    zkp::nizk::dlog_knowledge::PublicParameters zero_sum;
    zkp::koon::any_out_of_many::PublicParameters zero;
    /// The other three proofs imply receiver validity when t = 1.
    std::optional<zkp::koon::homogeneous_range::BPPlusPlusParameters> positive;
    solvency::BPPlusPlusParameters solvent;
};

/**
 * @brief Account state held by the owner.
 *
 * `balance` and `amount` are local copies of the encrypted balance and its plaintext.
 * A transfer changes the public ledger entry.
 * The owner can update both copies with refresh_account().
 */
struct Account {
    std::string identity;
    pke::twisted_elgamal::PublicKey public_key;
    pke::twisted_elgamal::SecretKey secret_key;
    pke::twisted_elgamal::Ciphertext balance;
    BigInt amount;
    std::size_t message_bits = 0; ///< Bit length of a balance.

    /** @warning The serialized account contains the secret key in plaintext. */
    friend std::ostream& operator<<(std::ostream& os, const Account& account);
    /**
     * @note Initialize the account with initialize_account() before reading.
     * Use decode_account() to check the key pair and cached balance.
     */
    friend std::istream& operator>>(std::istream& is, Account& account);
};

/** @brief Public key and encrypted balance maintained by the ledger. */
struct LedgerEntry {
    ECPoint public_key;
    pke::twisted_elgamal::Ciphertext balance;

    bool operator==(const LedgerEntry& other) const = default;

    /** @brief Serialize the public key and both components of the balance ciphertext. */
    friend std::ostream& operator<<(std::ostream& os, const LedgerEntry& entry);
    /** @note The caller must initialize the three point contexts before reading. */
    friend std::istream& operator>>(std::istream& is, LedgerEntry& entry);
};

using Participant = LedgerEntry;

/** @brief Proof that the transfer ciphertexts are well-formed and the amounts sum to zero. */
struct BalanceProof {
    zkp::nizk::twisted_elgamal_batch_well_formedness::Proof well_formedness;
    zkp::nizk::dlog_knowledge::Proof zero_sum;

    bool operator==(const BalanceProof& other) const = default;
};

/**
 * @brief NIZK proof of transaction legality.
 *
 * The four statements correspond to balance, decoy integrity,
 * receiver validity, and sender solvency.
 * When t = 1, the other three statements imply receiver validity
 * and the prover omits the proof for L_positive.
 */
struct LegalProof {
    BalanceProof balance;
    zkp::koon::any_out_of_many::Proof zero;
    std::optional<zkp::koon::homogeneous_range::Proof> positive; ///< Present when t > 1.
    solvency::Proof solvent;

    bool operator==(const LegalProof& other) const = default;
    friend std::ostream& operator<<(std::ostream& os, const LegalProof& proof);
    friend std::istream& operator>>(std::istream& is, LegalProof& proof);
};

/**
 * @brief Proof-bearing anonymous transfer to one or more receivers.
 *
 * The transaction contains the number of receivers t, the anonymity set `public_keys`,
 * the transfer ciphertexts, and the legality proof.
 * The j-th ciphertext encrypts the balance change for `public_keys[j]`.
 * This change is negative for the sender, positive for each receiver, and zero for each decoy.
 */
struct Transaction {
    std::size_t receiver_count = 0;
    std::vector<ECPoint> public_keys;
    std::vector<pke::twisted_elgamal::Ciphertext> transfers;
    LegalProof proof;

    bool operator==(const Transaction& other) const = default;
    friend std::ostream& operator<<(std::ostream& os, const Transaction& transaction);
    /**
     * @note Initialize the transaction with initialize_transaction() before reading.
     * The encoded counts must match the public parameters.
     */
    friend std::istream& operator>>(std::istream& is, Transaction& transaction);
};

/** @brief The balance and decoy proofs are unchanged. For t = 1 the prover omits L_positive. */
struct BPPlusPlusLegalProof {
    BalanceProof balance;
    zkp::koon::any_out_of_many::Proof zero;
    std::optional<zkp::koon::homogeneous_range::BPPlusPlusProof> positive;
    solvency::BPPlusPlusProof solvent;

    bool operator==(const BPPlusPlusLegalProof& other) const = default;
    friend std::ostream& operator<<(std::ostream& os, const BPPlusPlusLegalProof& proof);
    friend std::istream& operator>>(std::istream& is, BPPlusPlusLegalProof& proof);
};

/** @brief Version 2 of the transaction encoding uses Bulletproofs++ range proofs. */
struct BPPlusPlusTransaction {
    std::size_t receiver_count = 0;
    std::vector<ECPoint> public_keys;
    std::vector<pke::twisted_elgamal::Ciphertext> transfers;
    BPPlusPlusLegalProof proof;

    bool operator==(const BPPlusPlusTransaction& other) const = default;
    friend std::ostream& operator<<(std::ostream& os, const BPPlusPlusTransaction& transaction);
    /** @note Initialize the transaction with initialize_transaction() before reading. */
    friend std::istream& operator>>(std::istream& is, BPPlusPlusTransaction& transaction);
};

/**
 * @brief Transaction generation times and serialized sizes.
 *
 * The generation time includes proof generation.
 * Both times exclude serialization.
 */
struct GenerationMetrics {
    double transaction_generation_ms = 0;
    double proof_generation_ms = 0;
    /// Time to serialize the transaction, including its proof.
    double serialization_ms = 0;
    /// Size of the complete transaction, including the legality proof.
    std::size_t transaction_bytes = 0;
    /// Size of the legality proof alone, without keys, ciphertexts or counts n and t.
    std::size_t proof_bytes = 0;
};

/**
 * @brief Set up the encryption and proof parameters for Anonymous PGC.
 *
 * The anonymity set size n is a power of two with n >= 2.
 * Each receiver obtains at least one coin and the total payment is less than 2^b.
 * Thus the number of receivers satisfies 1 <= t < min(n, 2^b).
 *
 * @param curve_id OpenSSL identifier of a prime-order curve.
 * @param participant_count Size n of the anonymity set.
 * @param receiver_count Number t of receivers.
 * @param message_bits Bit length b of an amount, either 8, 16, or 32.
 *
 * @note The parameters must outlive the points and scalars that use their contexts.
 */
PublicParameters setup(int curve_id,
                       std::size_t participant_count,
                       std::size_t receiver_count,
                       std::size_t message_bits = 32);

/**
 * @brief Set up a different anonymity set size or number of receivers.
 *
 * Both parameter sets use the same encryption bases, group, and scalar ring.
 * Existing accounts, ledger entries, and balance solvers remain valid.
 */
PublicParameters setup(const PublicParameters& existing,
                       std::size_t participant_count,
                       std::size_t receiver_count);

/**
 * @brief Set up version 2 for P-256 with 8-, 16-, or 32-bit amounts.
 *
 * The anonymity set size n >= 2 is a power of two.
 * For b-bit amounts, the number of receivers satisfies 1 <= t < min(n, 2^b).
 * setup() retains the original transaction format.
 * The two versions use distinct Fiat-Shamir inputs and the same account and ledger encodings.
 */
BPPlusPlusParameters setup_bp_plus_plus(int curve_id,
                                        std::size_t participant_count,
                                        std::size_t receiver_count,
                                        std::size_t message_bits = 32);

/** @brief Use Bulletproofs++ with the original ledger and encryption parameters. */
BPPlusPlusParameters setup_bp_plus_plus(const PublicParameters& existing,
                                        std::size_t participant_count,
                                        std::size_t receiver_count);

/** @brief Change n and t while retaining the same encryption bases and scalar ring. */
BPPlusPlusParameters setup_bp_plus_plus(const BPPlusPlusParameters& existing,
                                        std::size_t participant_count,
                                        std::size_t receiver_count);

/** @brief Initialize an account for deserialization. */
Account initialize_account(const PublicParameters& pp);

/**
 * @brief Generate a key pair and encrypt the initial account balance.
 * @throws std::invalid_argument If the balance is outside [0, maximum_coins)
 * or the identity exceeds 1 MiB.
 */
Account create_account(const PublicParameters& pp,
                       const std::string& identity,
                       const BigInt& initial_balance);

/**
 * @brief Deserialize an account and check its key pair and cached balance.
 *
 * The encrypted balance in the account may predate a ledger update.
 * A failed read leaves the account unchanged.
 */
bool decode_account(const PublicParameters& pp,
                    std::string_view bytes,
                    Account& account);

/** @brief Initialize a ledger entry in the verifier's group context. */
LedgerEntry initialize_ledger_entry(const PublicParameters& pp);

/** @brief Return the public key and encrypted balance stored in @p account. */
LedgerEntry ledger_entry(const Account& account);

/**
 * @brief Prepare the baby-step giant-step table for balance decryption.
 *
 * The table contains 2^(message_bits/2) multiples of h.
 * The caller can reuse it for accounts with the same encryption parameters
 * or supply a compatible solver prepared by Taihang Core.
 */
dlog::BSGSSolver make_balance_solver(const PublicParameters& pp);

/** @brief Decrypt the balance ciphertext stored in @p account. */
BigInt reveal_balance(const PublicParameters& pp,
                      const Account& account,
                      const dlog::BSGSSolver& solver);

/**
 * @brief Decrypt the current ledger balance and update the owner's account.
 * @throws std::invalid_argument If the key or solver is incompatible
 * or the balance cannot be recovered in [0, maximum_coins).
 */
void refresh_account(const PublicParameters& pp,
                     Account& account,
                     const LedgerEntry& entry,
                     const dlog::BSGSSolver& solver);

/** @brief Initialize a transaction and its proof for deserialization. */
Transaction initialize_transaction(const PublicParameters& pp);

/**
 * @brief Create a transaction for a given anonymity set.
 *
 * The sender and the receivers occupy distinct positions in @p participants.
 * The i-th amount is paid to the participant at `receiver_indices[i]`.
 * Each amount is positive and their sum may equal the sender's entire balance.
 * The transaction builder decrypts the sender's balance from the supplied ledger entry.
 *
 * @param context Optional associated data that must also be supplied to verify_transaction().
 * @throws std::invalid_argument If the accounts, indices, or amounts are invalid.
 */
Transaction create_transaction(const PublicParameters& pp,
                               const Account& sender,
                               const std::vector<BigInt>& amounts,
                               const std::vector<Participant>& participants,
                               std::size_t sender_index,
                               const std::vector<std::size_t>& receiver_indices,
                               const dlog::BSGSSolver& solver,
                               std::string_view context = {},
                               GenerationMetrics* metrics = nullptr);

/**
 * @brief Create a transaction by sampling decoy accounts from the ledger.
 *
 * The transaction builder selects the decoys without replacement
 * and shuffles the sender, receivers, and decoys to form the anonymity set.
 */
Transaction create_transaction(const PublicParameters& pp,
                               const Account& sender,
                               const std::vector<ECPoint>& receivers,
                               const std::vector<BigInt>& amounts,
                               const std::vector<LedgerEntry>& ledger,
                               const dlog::BSGSSolver& solver,
                               std::string_view context = {},
                               GenerationMetrics* metrics = nullptr);

/**
 * @brief Verify the legality proof against the current balance ciphertexts.
 *
 * The caller may supply the whole ledger or the entries for the anonymity set.
 * Each public key must identify a single account.
 *
 * @param context Associated data used by the transaction builder.
 */
bool verify_transaction(const PublicParameters& pp,
                        const Transaction& transaction,
                        const std::vector<LedgerEntry>& ledger,
                        std::string_view context = {});

/**
 * @brief Check a proposed credit with the receiver's secret key before applying the transaction.
 *
 * The wallet verifies the transaction and recovers the balances b and b' from B_j and B_j + C_j.
 * The check succeeds only if 0 <= b < b' < maximum_coins.
 * Neither the account nor the ledger is updated.
 *
 * @note Run this check locally against the same ledger entries used by apply_transaction().
 * The public legality proof does not bound the receiver's accumulated balance.
 */
bool can_receive(const PublicParameters& pp,
                 const Account& receiver,
                 const Transaction& transaction,
                 const std::vector<LedgerEntry>& ledger,
                 const dlog::BSGSSolver& solver,
                 std::string_view context = {});

/**
 * @brief Verify the transaction and update the encrypted balances.
 *
 * The ledger adds each transfer ciphertext to the corresponding balance ciphertext.
 * The solvency proof bounds the sender's updated balance.
 * The application must keep each receiver's balance below 2^message_bits.
 * A receiver can check a proposed credit locally with can_receive().
 *
 * @note The caller is responsible for concurrent access, persistence, and replay protection.
 */
bool apply_transaction(const PublicParameters& pp,
                       const Transaction& transaction,
                       std::vector<LedgerEntry>& ledger,
                       std::string_view context = {});

/**
 * @brief Deserialize one complete transaction in its canonical encoding.
 *
 * On failure, @p transaction is unchanged.
 * The caller must still verify a successfully decoded transaction against the current ledger.
 */
bool decode_transaction(const PublicParameters& pp,
                        std::string_view bytes,
                        Transaction& transaction);

/** @brief Initialize an account for deserialization in the common wallet format. */
Account initialize_account(const BPPlusPlusParameters& pp);

/** @brief Generate a key pair and encrypt an initial balance in [0, maximum_coins). */
Account create_account(const BPPlusPlusParameters& pp,
                       const std::string& identity,
                       const BigInt& initial_balance);

/** @brief Check the serialized key pair and balance before replacing the account. */
bool decode_account(const BPPlusPlusParameters& pp,
                    std::string_view bytes,
                    Account& account);

/** @brief Initialize a ledger entry in the verifier's group context. */
LedgerEntry initialize_ledger_entry(const BPPlusPlusParameters& pp);

/** @brief A solver can be reused with the same encryption parameters in either version. */
dlog::BSGSSolver make_balance_solver(const BPPlusPlusParameters& pp);

/** @brief Decrypt the balance ciphertext stored in @p account. */
BigInt reveal_balance(const BPPlusPlusParameters& pp,
                      const Account& account,
                      const dlog::BSGSSolver& solver);

/** @brief Decrypt the current ledger balance and update the owner's account. */
void refresh_account(const BPPlusPlusParameters& pp,
                     Account& account,
                     const LedgerEntry& entry,
                     const dlog::BSGSSolver& solver);

/** @brief Initialize a version 2 transaction for the given n, t and bit length. */
BPPlusPlusTransaction initialize_transaction(const BPPlusPlusParameters& pp);

/** @brief Create a transfer for the given anonymity set and ordered list of receivers. */
BPPlusPlusTransaction create_transaction(const BPPlusPlusParameters& pp,
                                         const Account& sender,
                                         const std::vector<BigInt>& amounts,
                                         const std::vector<Participant>& participants,
                                         std::size_t sender_index,
                                         const std::vector<std::size_t>& receiver_indices,
                                         const dlog::BSGSSolver& solver,
                                         std::string_view context = {},
                                         GenerationMetrics* metrics = nullptr);

/** @brief Sample decoys without replacement and shuffle the anonymity set. */
BPPlusPlusTransaction create_transaction(const BPPlusPlusParameters& pp,
                                         const Account& sender,
                                         const std::vector<ECPoint>& receivers,
                                         const std::vector<BigInt>& amounts,
                                         const std::vector<LedgerEntry>& ledger,
                                         const dlog::BSGSSolver& solver,
                                         std::string_view context = {},
                                         GenerationMetrics* metrics = nullptr);

/** @brief Verify the legality proof against the current ledger and associated data. */
bool verify_transaction(const BPPlusPlusParameters& pp,
                        const BPPlusPlusTransaction& transaction,
                        const std::vector<LedgerEntry>& ledger,
                        std::string_view context = {});

/**
 * @brief Verify a version 2 transaction and check the credit in the receiver's wallet.
 * @return True if the balance increases and remains below maximum_coins.
 * @note The check uses the current ledger entry and leaves both the account and ledger unchanged.
 */
bool can_receive(const BPPlusPlusParameters& pp,
                 const Account& receiver,
                 const BPPlusPlusTransaction& transaction,
                 const std::vector<LedgerEntry>& ledger,
                 const dlog::BSGSSolver& solver,
                 std::string_view context = {});

/**
 * @brief Verify the transaction and update the encrypted balances.
 * @note The application must enforce the receiver balance limit and prevent replay.
 * A receiver can check a proposed credit locally with can_receive().
 */
bool apply_transaction(const BPPlusPlusParameters& pp,
                       const BPPlusPlusTransaction& transaction,
                       std::vector<LedgerEntry>& ledger,
                       std::string_view context = {});

/**
 * @brief Deserialize one complete version 2 transaction in its canonical encoding.
 * @note A failed read leaves @p transaction unchanged.
 * Verify the decoded transaction against the current ledger before applying it.
 */
bool decode_transaction(const BPPlusPlusParameters& pp,
                        std::string_view bytes,
                        BPPlusPlusTransaction& transaction);

} // namespace taihang::cryptocurrency::anonymous_pgc

#endif // TAIHANG_CRYPTOCURRENCY_ANONYMOUS_PGC_HPP
