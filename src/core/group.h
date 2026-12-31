#pragma once

#ifndef MYCEL_CORE_GROUP_H
#define MYCEL_CORE_GROUP_H 1

#include <stddef.h>
#include <stdint.h>

#include "common/frame.h"
#include "common/wire.h"
#include "core/crypto.h"

#pragma region Group constants, architectures and errors

/// Sizing limits, wire format version, and anti-replay constants for virtual group nodes.
typedef enum mycel_group_const : uint32_t {
	MYCEL_GROUP_ID_SIZE = MYCEL_PEER_ID_SIZE,				///< Byte length of a 256-bit virtual GroupId (32 bytes).
	MYCEL_GROUP_WIRE_VERSION = 1U,							///< Current binary wire format version for group envelopes.
	MYCEL_GROUP_MAX_MEMBERS = 64U,							///< Maximum number of members tracked per virtual group.
	MYCEL_GROUP_REPLAY_WINDOW_SIZE = 64U,					///< Sliding 64-bit anti-replay window width per sender.
	MYCEL_GROUP_MSG_HDR_SIZE = 84U,							///< Serialized group envelope header size (version + arch + mask + flags + group_id + epoch + seq + salt + attributed_id).
	MYCEL_GROUP_MAX_PAYLOAD_SIZE =
		MYCEL_FRAME_HARD_PAYLOAD_MAX -
		MYCEL_GROUP_MSG_HDR_SIZE -
		MYCEL_AUTH_TAG_SIZE									///< Maximum plaintext payload length inside a sealed group envelope.
} MycelGroupConst;

/// Selectable cryptographic and routing topology for a virtual group node.
typedef enum mycel_group_arch : uint8_t {
	MYCEL_GROUP_ARCH_SENDER_KEYS = 1U,						///< Each member encrypts with its own symmetric sender key; verified per-sender anti-replay.
	MYCEL_GROUP_ARCH_SHARED_KEY = 2U,						///< All members share one epoch-scoped symmetric key with per-message random nonce salts.
	MYCEL_GROUP_ARCH_E2E_FANOUT = 3U						///< No shared group key; payloads are fanned out over existing 1-to-1 E2E sessions via sender or coordinator.
} MycelGroupArch;

/// Explicit sender attribution policy applied to outgoing group envelopes.
typedef enum mycel_sender_mask_policy : uint8_t {
	MYCEL_MASK_NONE = 0U,									///< Expose the sender's real PeerID in attributed_id.
	MYCEL_MASK_GROUP_ALIAS = 1U,							///< Replace attributed_id with the virtual GroupId bytes.
	MYCEL_MASK_EXIT_RELAY = 2U								///< Replace attributed_id with the designated coordinator/exit PeerID.
} MycelSenderMaskPolicy;

/// Error codes returned by virtual group lifecycle, membership, rotation, and crypto operations.
typedef enum mycel_group_err : int8_t {
	MYCEL_GROUP_OK = 0,										///< Operation completed successfully.
	MYCEL_GROUP_ERR_NULL = -1,								///< A required pointer argument was nullptr.
	MYCEL_GROUP_ERR_INVALID_ARG = -2,						///< Invalid architecture, policy, zero ID, or unsupported mode.
	MYCEL_GROUP_ERR_FULL = -3,								///< Group member table reached MYCEL_GROUP_MAX_MEMBERS.
	MYCEL_GROUP_ERR_NOT_FOUND = -4,							///< Requested member PeerID was not found in the group.
	MYCEL_GROUP_ERR_EXISTS = -5,							///< Member PeerID is already present in the group.
	MYCEL_GROUP_ERR_CRYPTO = -6,							///< Underlying ChaCha20-Poly1305 or CSPRNG operation failed.
	MYCEL_GROUP_ERR_AUTH = -7,								///< Poly1305 tag verification failed or group/epoch mismatch.
	MYCEL_GROUP_ERR_REPLAY = -8,							///< Duplicate or out-of-window sequence number rejected.
	MYCEL_GROUP_ERR_BUFFER = -9,							///< Output buffer too small or payload exceeds MYCEL_GROUP_MAX_PAYLOAD_SIZE.
	MYCEL_GROUP_ERR_WIRE = -10								///< Group envelope header encoding or decoding failed.
} MycelGroupErr;

#pragma endregion

#pragma region Data structures

/// 256-bit virtual group identifier decoupled from group encryption keys and epochs.
typedef struct mycel_group_id {
	uint8_t bytes[MYCEL_GROUP_ID_SIZE];						///< Raw 32-byte virtual group identifier.
} MycelGroupId, * MycelGroupIdPtr;

/// Decoded wire header of a virtual group message envelope (authenticated as AEAD AAD).
typedef struct mycel_group_msg_header {
	uint8_t version;										///< Group envelope wire version (MYCEL_GROUP_WIRE_VERSION).
	MycelGroupArch arch;									///< Group architecture used to seal this message.
	MycelSenderMaskPolicy mask_policy;						///< Sender masking policy applied to attributed_id.
	uint8_t flags;											///< Reserved bitmask flags (must be 0 in v1).
	MycelGroupId group_id;									///< Invariant virtual GroupId of the target group.
	uint32_t epoch;											///< Key rotation epoch active when this message was sealed.
	uint64_t seq_num;										///< Monotonic sender sequence number within epoch.
	uint8_t nonce_salt[MYCEL_CRYPTO_NONCE_SALT_SIZE];		///< 4-byte nonce salt combined with seq_num for ChaCha20-Poly1305.
	MycelPeerId attributed_id;								///< Visible sender attribution (real PeerID, GroupId alias, or exit PeerID).
} MycelGroupMsgHeader, * MycelGroupMsgHeaderPtr;

/// Per-member key and anti-replay state maintained inside a virtual group.
typedef struct mycel_group_member {
	bool active;											///< True when this member slot is occupied.
	MycelPeerId peer_id;									///< Verified PeerID of the group member.
	bool has_sender_key;									///< True when sender_key holds a valid symmetric key for the current epoch.
	uint8_t sender_key[MYCEL_CRYPTO_AEAD_KEY_SIZE];			///< Member-specific ChaCha20-Poly1305 key (used in MYCEL_GROUP_ARCH_SENDER_KEYS).
	bool rx_seq_initialized;								///< True once the first authenticated frame from this member has been accepted in the current epoch.
	uint64_t rx_max_seq;									///< Highest authenticated sequence number received from this member.
	uint64_t rx_replay_bitmap;								///< 64-bit sliding anti-replay window relative to rx_max_seq.
} MycelGroupMember, * MycelGroupMemberPtr;

/// Configuration parameters used to initialize a local virtual group node.
typedef struct mycel_group_config {
	MycelGroupId group_id;									///< Invariant 256-bit virtual GroupId (if zero, a random ID is generated).
	MycelGroupArch arch;									///< Selected cryptographic/routing architecture for this group.
	MycelSenderMaskPolicy mask_policy;						///< Sender attribution policy for outgoing group messages.
	MycelPeerId local_peer_id;								///< Local node's own invariant PeerID.
	MycelPeerId coordinator_id;								///< Designated coordinator/exit PeerID (required for MYCEL_MASK_EXIT_RELAY).
} MycelGroupConfig, * MycelGroupConfigPtr;

/// Complete local state of a virtual group node.
typedef struct mycel_group {
	bool initialized;										///< True after mycelGroupInit() succeeds.
	MycelGroupId group_id;									///< Invariant 256-bit virtual GroupId.
	MycelGroupArch arch;									///< Active group architecture.
	MycelSenderMaskPolicy mask_policy;						///< Active sender masking policy.
	MycelPeerId local_peer_id;								///< Local node's own PeerID.
	MycelPeerId coordinator_id;								///< Optional coordinator/exit PeerID.
	uint32_t epoch;											///< Current monotonically increasing key rotation epoch (starts at 1).
	uint64_t local_tx_seq;									///< Outgoing sequence number for the current epoch.
	uint8_t local_tx_salt[MYCEL_CRYPTO_NONCE_SALT_SIZE];	///< Outgoing 4-byte nonce salt refreshed on each epoch rotation.
	uint8_t shared_key[MYCEL_CRYPTO_AEAD_KEY_SIZE];			///< Epoch-scoped shared symmetric key (used in MYCEL_GROUP_ARCH_SHARED_KEY).
	uint8_t local_sender_key[MYCEL_CRYPTO_AEAD_KEY_SIZE];	///< Local member's symmetric sender key (used in MYCEL_GROUP_ARCH_SENDER_KEYS).
	MycelGroupMember members[MYCEL_GROUP_MAX_MEMBERS];		///< Fixed-capacity table of remote group members.
	size_t member_count;									///< Current number of active remote members in members[].
} MycelGroup, * MycelGroupPtr;

#define MYCEL_GROUP_ID_STRUCT_SIZE sizeof(MycelGroupId)					///< Size in bytes of MycelGroupId.
#define MYCEL_GROUP_MSG_HEADER_STRUCT_SIZE sizeof(MycelGroupMsgHeader)	///< Size in bytes of MycelGroupMsgHeader.
#define MYCEL_GROUP_MEMBER_STRUCT_SIZE sizeof(MycelGroupMember)			///< Size in bytes of MycelGroupMember.
#define MYCEL_GROUP_CONFIG_STRUCT_SIZE sizeof(MycelGroupConfig)			///< Size in bytes of MycelGroupConfig.
#define MYCEL_GROUP_STRUCT_SIZE sizeof(MycelGroup)						///< Size in bytes of MycelGroup.

#pragma endregion

#pragma region Group lifecycle, membership and rotation API

/// Returns true if all 32 bytes of group_id are zero (or if group_id is nullptr).
bool mycelGroupIdIsZero(const MycelGroupId* group_id);

/// Returns true if group IDs a and b are non-null and byte-identical.
bool mycelGroupIdEquals(const MycelGroupId* a, const MycelGroupId* b);

/// Initializes a virtual group node at epoch=1 with fresh cryptographic material for its configured architecture.
MycelGroupErr mycelGroupInit(MycelGroupPtr group, const MycelGroupConfig* cfg);

/// Scrubs all symmetric keys and member state in group using a non-optimizable memory cleanse.
void mycelGroupDestroy(MycelGroupPtr group);

/// Adds a remote member peer_id to group, optionally installing its 32-byte sender_key_opt for SENDER_KEYS mode.
MycelGroupErr mycelGroupAddMember(
	MycelGroupPtr group,
	const MycelPeerId* peer_id,
	const uint8_t* sender_key_opt
);

/// Removes peer_id from group and scrubs its member slot.
MycelGroupErr mycelGroupRemoveMember(MycelGroupPtr group, const MycelPeerId* peer_id);

/// Updates or installs the 32-byte symmetric sender key for an existing member peer_id and resets its anti-replay state.
MycelGroupErr mycelGroupSetMemberSenderKey(
	MycelGroupPtr group,
	const MycelPeerId* peer_id,
	const uint8_t* sender_key
);

/// Rotates group encryption keys to epoch + 1 without changing group_id.
/// If next_key_opt is nullptr, a fresh CSPRNG key is generated for the active architecture.
MycelGroupErr mycelGroupRotateEpoch(MycelGroupPtr group, const uint8_t* next_key_opt);

/// Computes the list of target PeerIDs for fan-out delivery (either all members or the coordinator when configured).
MycelGroupErr mycelGroupCollectFanoutTargets(
	const MycelGroup* group,
	MycelPeerIdPtr out_targets,
	size_t max_targets,
	size_t* out_count
);

#pragma endregion

#pragma region Group envelope protection API

/// Seals plaintext into a wire-ready group envelope (header + ciphertext + 16-byte Poly1305 tag).
/// Applies group->mask_policy to attributed_id and increments group->local_tx_seq.
MycelGroupErr mycelGroupSealMessage(
	MycelGroupPtr group,
	const uint8_t* plaintext,
	size_t plaintext_len,
	uint8_t* out_wire,
	size_t out_cap,
	size_t* out_written
);

/// Verifies the group header, anti-replay window, and Poly1305 tag, and decrypts the payload into out_plaintext.
/// For SENDER_KEYS mode, sender_hint_opt identifies the member whose sender_key is used when sender masking hides attributed_id.
MycelGroupErr mycelGroupOpenMessage(
	MycelGroupPtr group,
	const MycelPeerId* sender_hint_opt,
	const uint8_t* wire_buf,
	size_t wire_len,
	MycelGroupMsgHeaderPtr out_hdr,
	uint8_t* out_plaintext,
	size_t out_cap,
	size_t* out_plaintext_len
);

#pragma endregion

#endif