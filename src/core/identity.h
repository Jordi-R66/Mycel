#pragma once

#ifndef MYCEL_CORE_IDENTITY_H
#define MYCEL_CORE_IDENTITY_H 1

#include <stddef.h>
#include <stdint.h>

#include "common/frame.h"
#include "common/wire.h"
#include "core/crypto.h"

#pragma region Identity delegation constants and errors

/// Wire format sizes, versioning, and cache defaults for decoupled node identities.
typedef enum mycel_identity_const : uint32_t {
	MYCEL_IDENTITY_DELEG_VERSION = 1U,						///< Current binary format version for key delegation attestations.
	MYCEL_IDENTITY_DELEG_META_SIZE = 30U,					///< Fixed metadata size in bytes (version + flags + seq + valid_from + valid_until + grace).
	MYCEL_IDENTITY_DELEG_SIGNED_SIZE =
		MYCEL_IDENTITY_DELEG_META_SIZE +
		MYCEL_CRYPTO_DSA_PUBKEY_SIZE +
		MYCEL_CRYPTO_DSA_PUBKEY_SIZE,						///< Byte length covered by the root ML-DSA-65 signature (3934 bytes).
	MYCEL_IDENTITY_DELEG_WIRE_SIZE =
		MYCEL_IDENTITY_DELEG_SIGNED_SIZE +
		MYCEL_CRYPTO_DSA_SIG_SIZE,							///< Total serialized size of a MycelKeyDelegation on the wire (7243 bytes).
	MYCEL_IDENTITY_DEFAULT_GRACE_SEC = 300U,				///< Default grace window in seconds during which a rotated-out key remains accepted.
	MYCEL_IDENTITY_DEFAULT_CACHE_CAP = 256U					///< Default number of peer delegation records tracked for anti-rollback.
} MycelIdentityConst;

/// Bitmask flags attached to a key delegation attestation.
typedef enum mycel_identity_deleg_flag : uint8_t {
	MYCEL_DELEG_FLAG_NONE = 0x00U,							///< Standard operational key delegation.
	MYCEL_DELEG_FLAG_EMERGENCY_REVOKE = 0x01U				///< Immediate revocation of the previous operational key (disables grace window).
} MycelIdentityDelegFlag;

/// Error codes returned by identity delegation, rotation, and anti-rollback cache operations.
typedef enum mycel_identity_err : int8_t {
	MYCEL_IDENTITY_OK = 0,									///< Operation completed successfully.
	MYCEL_IDENTITY_ERR_NULL = -1,							///< A required pointer argument was nullptr.
	MYCEL_IDENTITY_ERR_INVALID_ARG = -2,					///< Invalid parameter, zero validity window, or mismatched PeerID.
	MYCEL_IDENTITY_ERR_NOMEM = -3,							///< Heap allocation failed for the identity cache.
	MYCEL_IDENTITY_ERR_CRYPTO = -4,							///< Underlying ML-DSA or SHA3-256 cryptographic operation failed.
	MYCEL_IDENTITY_ERR_VERIFY = -5,							///< Root signature verification failed or delegation version is unsupported.
	MYCEL_IDENTITY_ERR_EXPIRED = -6,						///< Attestation is not yet valid or has expired at the reference timestamp.
	MYCEL_IDENTITY_ERR_ROLLBACK = -7,						///< Attestation sequence number is lower than an already verified record for this PeerID.
	MYCEL_IDENTITY_ERR_WIRE = -8,							///< Wire serialization or deserialization failed.
	MYCEL_IDENTITY_ERR_CACHE_FULL = -9						///< Anti-rollback cache has no free slot available.
} MycelIdentityErr;

#pragma endregion

#pragma region Data structures

/// Signed attestation binding an invariant root PeerID to a rotatable operational ML-DSA-65 public key.
typedef struct mycel_key_delegation {
	uint8_t version;										///< Attestation format version (MYCEL_IDENTITY_DELEG_VERSION).
	uint8_t flags;											///< Bitmask of MycelIdentityDelegFlag values.
	uint64_t seq_num;										///< Strictly increasing anti-rollback sequence number.
	uint64_t valid_from_sec;								///< Start of validity window in Unix seconds.
	uint64_t valid_until_sec;								///< End of validity window in Unix seconds (must be > valid_from_sec).
	uint32_t grace_sec;										///< Grace period in seconds for the previous operational key after rotation.
	uint8_t root_pub_key[MYCEL_CRYPTO_DSA_PUBKEY_SIZE];		///< Invariant root ML-DSA-65 public key (derives PeerID).
	uint8_t op_pub_key[MYCEL_CRYPTO_DSA_PUBKEY_SIZE];		///< Delegated operational ML-DSA-65 public key used for handshakes.
	uint8_t root_sig[MYCEL_CRYPTO_DSA_SIG_SIZE];			///< ML-DSA-65 signature by the root private key over domain + metadata + both public keys.
} MycelKeyDelegation, * MycelKeyDelegationPtr;

/// Local node identity bundle separating the invariant root key pair from the rotatable operational key pair.
typedef struct mycel_local_identity {
	MycelIdentityKeyPair root_kp;							///< Long-term root ML-DSA-65 key pair defining the invariant PeerID.
	MycelIdentityKeyPair op_kp;								///< Active operational ML-DSA-65 key pair used for day-to-day handshakes.
	MycelKeyDelegation active_deleg;						///< Signed attestation delegating authority from root_kp to op_kp.
} MycelLocalIdentity, * MycelLocalIdentityPtr;

/// Per-peer anti-rollback and grace-window state stored by remote verifiers.
typedef struct mycel_peer_identity_record {
	bool active;											///< True when this cache slot holds a verified peer record.
	MycelPeerId peer_id;									///< Invariant SHA3-256 PeerID derived from root_pub_key.
	uint64_t highest_seq;									///< Highest verified delegation sequence number observed for peer_id.
	uint64_t valid_until_sec;								///< Expiration timestamp (Unix seconds) of active_op_pub_key.
	uint8_t active_op_pub_key[MYCEL_CRYPTO_DSA_PUBKEY_SIZE];	///< Currently active operational ML-DSA-65 public key.
	bool has_prev_key;										///< True while prev_op_pub_key is still within its grace window.
	uint64_t prev_grace_until_sec;							///< Expiration timestamp (Unix seconds) of prev_op_pub_key.
	uint8_t prev_op_pub_key[MYCEL_CRYPTO_DSA_PUBKEY_SIZE];	///< Previous operational ML-DSA-65 public key accepted during grace window.
} MycelPeerIdentityRecord, * MycelPeerIdentityRecordPtr;

/// Fixed-capacity cache tracking verified peer delegations to prevent key rollback attacks.
typedef struct mycel_identity_cache {
	MycelPeerIdentityRecordPtr records;						///< Heap-allocated array of peer identity records.
	size_t capacity;										///< Maximum number of records in the cache.
	size_t active_count;									///< Number of currently occupied slots.
} MycelIdentityCache, * MycelIdentityCachePtr;

#define MYCEL_KEY_DELEGATION_STRUCT_SIZE sizeof(MycelKeyDelegation)				///< Size in bytes of MycelKeyDelegation.
#define MYCEL_LOCAL_IDENTITY_STRUCT_SIZE sizeof(MycelLocalIdentity)				///< Size in bytes of MycelLocalIdentity.
#define MYCEL_PEER_IDENTITY_RECORD_STRUCT_SIZE sizeof(MycelPeerIdentityRecord)	///< Size in bytes of MycelPeerIdentityRecord.
#define MYCEL_IDENTITY_CACHE_STRUCT_SIZE sizeof(MycelIdentityCache)				///< Size in bytes of MycelIdentityCache.

#pragma endregion

#pragma region Local identity lifecycle and rotation API

/// Generates a fresh root key pair, an initial operational key pair, and a signed seq_num=1 delegation.
MycelIdentityErr mycelIdentityGenerateLocal(
	MycelLocalIdentityPtr out_id,
	uint64_t now_sec,
	uint64_t ttl_sec,
	uint32_t grace_sec
);

/// Rotates the operational key pair of local_id without changing its root PeerID.
/// Increments active_deleg.seq_num, signs a new delegation with root_kp, and scrubs the previous operational private key.
MycelIdentityErr mycelIdentityRotateOperationalKey(
	MycelLocalIdentityPtr local_id,
	uint64_t now_sec,
	uint64_t ttl_sec,
	uint32_t grace_sec,
	uint8_t flags
);

/// Scrubs all private key material inside local_id using a non-optimizable memory cleanse.
void mycelIdentityDestroyLocal(MycelLocalIdentityPtr local_id);

#pragma endregion

#pragma region Delegation signing, verification and wire codecs

/// Signs a key delegation attestation binding root_kp to op_pub_key for the requested validity window.
MycelIdentityErr mycelIdentitySignDelegation(
	const MycelIdentityKeyPair* root_kp,
	const uint8_t* op_pub_key,
	uint64_t seq_num,
	uint64_t valid_from_sec,
	uint64_t valid_until_sec,
	uint32_t grace_sec,
	uint8_t flags,
	MycelKeyDelegationPtr out_deleg
);

/// Verifies the root ML-DSA-65 signature and validity window of deleg at now_sec, and outputs the derived invariant PeerID.
MycelIdentityErr mycelIdentityVerifyDelegation(
	const MycelKeyDelegation* deleg,
	uint64_t now_sec,
	MycelPeerIdPtr out_peer_id
);

/// Serializes deleg into w (writes exactly MYCEL_IDENTITY_DELEG_WIRE_SIZE bytes).
MycelIdentityErr mycelIdentityEncodeDelegation(MycelWireWriterPtr w, const MycelKeyDelegation* deleg);

/// Deserializes a MycelKeyDelegation from r (reads exactly MYCEL_IDENTITY_DELEG_WIRE_SIZE bytes).
MycelIdentityErr mycelIdentityDecodeDelegation(MycelWireReaderPtr r, MycelKeyDelegationPtr out_deleg);

#pragma endregion

#pragma region Anti-rollback cache API

/// Allocates and initializes an anti-rollback identity cache (defaults to MYCEL_IDENTITY_DEFAULT_CACHE_CAP if capacity is 0).
MycelIdentityErr mycelIdentityCacheInit(MycelIdentityCachePtr cache, size_t capacity);

/// Releases the backing storage of cache and zeroes its fields.
void mycelIdentityCacheDestroy(MycelIdentityCachePtr cache);

/// Verifies deleg at now_sec, enforces strictly non-decreasing seq_num against cache, and updates the peer record.
/// Preserves the previous operational key for grace_sec unless MYCEL_DELEG_FLAG_EMERGENCY_REVOKE is set.
MycelIdentityErr mycelIdentityCacheVerifyAndUpdate(
	MycelIdentityCachePtr cache,
	const MycelKeyDelegation* deleg,
	uint64_t now_sec,
	MycelPeerIdPtr out_peer_id
);

/// Returns true if op_pub_key is currently authorized for peer_id at now_sec (either active or within grace window).
bool mycelIdentityCacheIsKeyAuthorized(
	const MycelIdentityCache* cache,
	const MycelPeerId* peer_id,
	const uint8_t* op_pub_key,
	uint64_t now_sec
);

#pragma endregion

#endif