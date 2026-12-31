#pragma once

#ifndef MYCEL_CORE_CRYPTO_H
#define MYCEL_CORE_CRYPTO_H 1

#include <stddef.h>
#include <stdint.h>
#include "common/frame.h"

#pragma region Cryptographic constants

typedef enum mycel_crypto_const : uint16_t {
	MYCEL_CRYPTO_DSA_PUBKEY_SIZE = 1952,   ///< ML-DSA-65 public key size in bytes
	MYCEL_CRYPTO_DSA_PRIVKEY_SIZE = 4032,  ///< ML-DSA-65 private key size in bytes
	MYCEL_CRYPTO_DSA_SIG_SIZE = 3309,      ///< ML-DSA-65 detached signature size in bytes

	MYCEL_CRYPTO_KEM_PUBKEY_SIZE = 1184,   ///< ML-KEM-768 encapsulation key size in bytes
	MYCEL_CRYPTO_KEM_PRIVKEY_SIZE = 2400,  ///< ML-KEM-768 decapsulation key size in bytes
	MYCEL_CRYPTO_KEM_CT_SIZE = 1088,       ///< ML-KEM-768 ciphertext size in bytes
	MYCEL_CRYPTO_KEM_SECRET_SIZE = 32,     ///< ML-KEM-768 shared secret size in bytes

	MYCEL_CRYPTO_AEAD_KEY_SIZE = 32,       ///< ChaCha20-Poly1305 symmetric key size in bytes
	MYCEL_CRYPTO_AEAD_NONCE_SIZE = 12,     ///< ChaCha20-Poly1305 nonce size (4-byte salt + 8-byte sequence)
	MYCEL_CRYPTO_NONCE_SALT_SIZE = 4,      ///< Per-session directional nonce salt size in bytes
	MYCEL_CRYPTO_HASH_SIZE = 32,           ///< SHA3-256 digest size for PeerIDs and handshake transcripts
	MYCEL_CRYPTO_COOKIE_SIZE = 32,         ///< Stateless HMAC-SHA256 anti-DoS cookie size in bytes
	MYCEL_CRYPTO_COOKIE_SECRET_SIZE = 32   ///< Rotating HMAC secret size in bytes
} MycelCryptoConst;

#pragma endregion

#pragma region Error codes

typedef enum mycel_crypto_err : int8_t {
	MYCEL_CRYPTO_OK = 0,               ///< Operation succeeded
	MYCEL_CRYPTO_ERR_NULL = -1,        ///< Null pointer passed as argument
	MYCEL_CRYPTO_ERR_INIT = -2,        ///< OpenSSL EVP context initialization failed
	MYCEL_CRYPTO_ERR_KEYGEN = -3,      ///< ML-DSA or ML-KEM key generation failed
	MYCEL_CRYPTO_ERR_SIGN = -4,        ///< ML-DSA signature generation failed
	MYCEL_CRYPTO_ERR_VERIFY = -5,      ///< Invalid or corrupted ML-DSA signature
	MYCEL_CRYPTO_ERR_KEM = -6,         ///< ML-KEM encapsulation or decapsulation failed
	MYCEL_CRYPTO_ERR_KDF = -7,         ///< HKDF-SHA256 key derivation failed
	MYCEL_CRYPTO_ERR_AEAD = -8,        ///< ChaCha20-Poly1305 internal cipher failure
	MYCEL_CRYPTO_ERR_AUTH_TAG = -9,    ///< Poly1305 authentication tag mismatch
	MYCEL_CRYPTO_ERR_BUFFER = -10,     ///< Output buffer too small or invalid input size
	MYCEL_CRYPTO_ERR_RNG = -11         ///< Cryptographic CSPRNG failure
} MycelCryptoErr;

#pragma endregion

#pragma region Data structures

/// Long-term node identity key pair (ML-DSA-65) and derived SHA3-256 PeerID.
typedef struct mycel_identity_key_pair {
	uint8_t pub_key[MYCEL_CRYPTO_DSA_PUBKEY_SIZE];
	uint8_t priv_key[MYCEL_CRYPTO_DSA_PRIVKEY_SIZE];
	MycelPeerId peer_id;
} MycelIdentityKeyPair, *MycelIdentityKeyPairPtr;

/// Ephemeral post-quantum key exchange pair (ML-KEM-768).
typedef struct mycel_kem_key_pair {
	uint8_t pub_key[MYCEL_CRYPTO_KEM_PUBKEY_SIZE];
	uint8_t priv_key[MYCEL_CRYPTO_KEM_PRIVKEY_SIZE];
} MycelKemKeyPair, *MycelKemKeyPairPtr;

/// Directional symmetric session keys and nonce salts derived via HKDF-SHA256.
typedef struct mycel_session_keys {
	uint8_t tx_key[MYCEL_CRYPTO_AEAD_KEY_SIZE];
	uint8_t rx_key[MYCEL_CRYPTO_AEAD_KEY_SIZE];
	uint8_t tx_salt[MYCEL_CRYPTO_NONCE_SALT_SIZE];
	uint8_t rx_salt[MYCEL_CRYPTO_NONCE_SALT_SIZE];
} MycelSessionKeys, *MycelSessionKeysPtr;

/// Dual-epoch rotating secret state for stateless anti-DoS cookies.
typedef struct mycel_cookie_secret {
	uint8_t current_secret[MYCEL_CRYPTO_COOKIE_SECRET_SIZE];
	uint8_t prev_secret[MYCEL_CRYPTO_COOKIE_SECRET_SIZE];
	uint64_t epoch;
} MycelCookieSecret, *MycelCookieSecretPtr;

#define MYCEL_IDENTITY_KEY_PAIR_STRUCT_SIZE sizeof(MycelIdentityKeyPair)
#define MYCEL_KEM_KEY_PAIR_STRUCT_SIZE sizeof(MycelKemKeyPair)
#define MYCEL_SESSION_KEYS_STRUCT_SIZE sizeof(MycelSessionKeys)
#define MYCEL_COOKIE_SECRET_STRUCT_SIZE sizeof(MycelCookieSecret)

#pragma endregion

#pragma region Functions declarations

#pragma region Helpers
/// Computes a 32-byte SHA3-256 digest of data (len bytes) into out_hash.
MycelCryptoErr mycelCryptoHash(const uint8_t* data, size_t len, uint8_t* out_hash);

/// Fills out_buf with len cryptographically secure random bytes.
MycelCryptoErr mycelCryptoRandomBytes(uint8_t* out_buf, size_t len);

/// Scrubs len bytes at ptr using a non-optimizable memory cleanse.
void mycelCryptoSecureZero(void* ptr, size_t len);

#pragma endregion

#pragma region Identity and Signature

/// Computes the 32-byte SHA3-256 PeerID from a 1952-byte ML-DSA-65 public key.
MycelCryptoErr mycelCryptoDerivePeerId(const uint8_t* pub_key, MycelPeerIdPtr out_peer_id);

/// Generates a fresh ML-DSA-65 identity key pair and populates out_kp->peer_id.
MycelCryptoErr mycelCryptoIdentityGenerate(MycelIdentityKeyPairPtr out_kp);

/// Signs msg (msg_len bytes) with kp->priv_key into out_sig (3309 bytes).
MycelCryptoErr mycelCryptoIdentitySign(const MycelIdentityKeyPair* kp, const uint8_t* msg, size_t msg_len, uint8_t* out_sig);

/// Verifies a 3309-byte ML-DSA-65 signature against a 1952-byte public key.
MycelCryptoErr mycelCryptoIdentityVerify(const uint8_t* pub_key, const uint8_t* msg, size_t msg_len, const uint8_t* sig);

#pragma endregion

#pragma region Key Exchange

/// Generates an ephemeral ML-KEM-768 key pair for session establishment.
MycelCryptoErr mycelCryptoKemKeygen(MycelKemKeyPairPtr out_kp);

/// Encapsulates a 32-byte shared secret into a 1088-byte ciphertext for peer_pub_key.
MycelCryptoErr mycelCryptoKemEncapsulate(const uint8_t* peer_pub_key, uint8_t* out_ct, uint8_t* out_shared_secret);

/// Decapsulates a 1088-byte ciphertext using kp->priv_key to recover the 32-byte shared secret.
MycelCryptoErr mycelCryptoKemDecapsulate(const MycelKemKeyPair* kp, const uint8_t* ct, uint8_t* out_shared_secret);

#pragma endregion

#pragma region Session Key Derivation

/// Derives directional TX/RX ChaCha20-Poly1305 keys and salts from shared_secret and transcript_hash.
MycelCryptoErr mycelCryptoDeriveSessionKeys(const uint8_t* shared_secret, const uint8_t* transcript_hash, bool is_initiator, MycelSessionKeysPtr out_keys);

#pragma endregion

#pragma region Authenticated Frame Encryption

/// Assembles a 12-byte AEAD nonce from a 4-byte salt and a big-endian 64-bit sequence number.
MycelCryptoErr mycelCryptoBuildNonce(const uint8_t* salt, uint64_t seq_num, uint8_t* out_nonce);

/// Encrypts plaintext and computes a 16-byte Poly1305 tag over aad (wire header) and ciphertext.
MycelCryptoErr mycelCryptoSeal(const uint8_t* key, const uint8_t* nonce, const uint8_t* aad, size_t aad_len, const uint8_t* plaintext, size_t plaintext_len, uint8_t* out_ciphertext, uint8_t* out_tag);

/// Verifies the 16-byte Poly1305 tag over aad and ciphertext before decrypting into out_plaintext.
MycelCryptoErr mycelCryptoOpen(const uint8_t* key, const uint8_t* nonce, const uint8_t* aad, size_t aad_len, const uint8_t* ciphertext, size_t ciphertext_len, const uint8_t* tag, uint8_t* out_plaintext);

#pragma endregion

#pragma region Anti-DoS Stateless Cookies

/// Initializes a dual-epoch cookie secret state with initial_epoch.
MycelCryptoErr mycelCryptoCookieSecretInit(MycelCookieSecretPtr out_secret, uint64_t initial_epoch);

/// Shifts current_secret to prev_secret, generates a new current_secret, and updates epoch.
MycelCryptoErr mycelCryptoCookieSecretRotate(MycelCookieSecretPtr secret, uint64_t new_epoch);

/// Computes a 32-byte HMAC-SHA256 stateless cookie bound to epoch and a 32-byte addr_hash.
MycelCryptoErr mycelCryptoCookieCompute(const MycelCookieSecret* secret, uint64_t epoch, const uint8_t* addr_hash, uint8_t* out_cookie);

/// Validates a 32-byte cookie in constant time against current_secret and prev_secret.
MycelCryptoErr mycelCryptoCookieVerify(const MycelCookieSecret* secret, const uint8_t* addr_hash, const uint8_t* cookie);

#pragma endregion

#pragma endregion

#endif