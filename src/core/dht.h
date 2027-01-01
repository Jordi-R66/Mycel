#pragma once

#ifndef MYCEL_CORE_DHT_H
#define MYCEL_CORE_DHT_H 1

#include <stddef.h>
#include <stdint.h>

#include "common/wire.h"
#include "common/frame.h"
#include "core/session.h"

#pragma region DHT constants and errors

/// Kademlia table sizing, passive link telemetry defaults, S/Kademlia hardening, and wire payload bounds.
typedef enum mycel_dht_const : uint32_t {
	MYCEL_DHT_BUCKET_COUNT = MYCEL_PEER_ID_SIZE * 8U,				///< Number of k-buckets covering 256-bit XOR distances
	MYCEL_DHT_K = 8U,												///< Maximum number of peer entries per k-bucket
	MYCEL_DHT_MAX_FAILED_PROBES = 3U,								///< Consecutive probe failures before a peer is evicted
	MYCEL_DHT_DEFAULT_STALE_TIMEOUT_MS = 900000U,					///< Default inactivity threshold (15 min) before stale eviction
	MYCEL_DHT_EWMA_ALPHA_SHIFT = 3U,								///< Bit shift for EWMA smoothing factor (alpha = 1/8)
	MYCEL_DHT_LOSS_SCALE = 1000U,									///< Fixed-point scale for loss rate (parts per thousand)
	MYCEL_DHT_PEAK_DECAY_INTERVAL_MS = 60000U,						///< Halving interval for passive burst peak throughput
	MYCEL_DHT_COST_UNREACHABLE = UINT32_MAX,						///< Fail-safe sentinel cost for unusable or null entries
	MYCEL_DHT_POW_DEFAULT_DIFFICULTY = 16U,							///< Default S/Kademlia identity PoW leading zero bits
	MYCEL_DHT_POW_MAX_DIFFICULTY = 32U,								///< Maximum supported S/Kademlia identity PoW leading zero bits
	MYCEL_DHT_MAX_DISJOINT_PATHS = 4U,								///< Maximum parallel disjoint lookup paths (S/Kademlia d)
	MYCEL_DHT_DISJOINT_PATH_WIDTH = 8U,								///< Maximum candidate peers tracked per disjoint lookup path
	MYCEL_DHT_FIND_NODE_PAYLOAD_SIZE = MYCEL_PEER_ID_SIZE,			///< Serialized FIND_NODE request payload length (32 bytes)
	MYCEL_DHT_MAX_CONTACT_WIRE_SIZE =
		MYCEL_PEER_ID_SIZE + 2U + MYCEL_SESSION_MAX_ADDR_LEN,		///< Worst-case serialized contact size (66 bytes)
	MYCEL_DHT_MAX_FIND_RESP_PAYLOAD_SIZE =
		MYCEL_PEER_ID_SIZE + 1U +
		(MYCEL_DHT_K * MYCEL_DHT_MAX_CONTACT_WIRE_SIZE)				///< Worst-case FIND_NODE_RESP payload size (561 bytes)
} MycelDhtConst;

/// Error codes returned by DHT routing table, S/Kademlia, and codec operations.
typedef enum mycel_dht_err : int8_t {
	MYCEL_DHT_OK = 0,					///< Operation succeeded
	MYCEL_DHT_ERR_NULL = -1,			///< Null pointer passed as argument
	MYCEL_DHT_ERR_INVALID_ARG = -2,		///< Invalid parameter, address length, or zero PeerID
	MYCEL_DHT_ERR_NOMEM = -3,			///< Bucket table heap allocation failed
	MYCEL_DHT_ERR_SELF_PEER = -4,		///< Attempted to insert the local node's own PeerID
	MYCEL_DHT_ERR_BUCKET_FULL = -5,		///< Target k-bucket is full of healthy peers; probe candidate returned
	MYCEL_DHT_ERR_NOT_FOUND = -6,		///< Requested PeerID not present or no unqueried peer left
	MYCEL_DHT_ERR_WIRE = -7,			///< Wire reader/writer encoding or decoding failure
	MYCEL_DHT_ERR_BUFFER = -8,			///< Output array or wire buffer too small
	MYCEL_DHT_ERR_POW = -9				///< S/Kademlia PoW search exhausted max_attempts or crypto failed
} MycelDhtErr;

#pragma endregion

#pragma region Data structures

/// Passive link quality telemetry maintained per routing table entry.
typedef struct mycel_link_metrics {
	uint32_t rtt_ewma_ms;			///< Exponentially weighted moving average RTT in milliseconds
	uint16_t loss_ewma_permille;	///< Smoothed packet loss ratio in parts per thousand (0..1000)
	uint32_t peak_bps;				///< Highest observed passive burst throughput in bytes per second
	uint64_t peak_observed_ms;		///< Monotonic timestamp (ms) when peak_bps was last updated
	uint16_t congestion_events;		///< Decaying counter of local TX backpressure / RTT spike events
	uint32_t sample_count;			///< Total number of telemetry samples recorded for this peer
} MycelLinkMetrics, * MycelLinkMetricsPtr;

/// Transport-independent peer contact exchanged in FIND_NODE_RESP wire payloads.
typedef struct mycel_dht_contact {
	MycelPeerId peer_id;						///< Remote peer SHA3-256 identifier
	uint8_t transport;							///< Underlying protocol (value of MycelTransportKind)
	uint8_t addr_len;							///< Active byte length in addr (<= MYCEL_SESSION_MAX_ADDR_LEN)
	uint8_t addr[MYCEL_SESSION_MAX_ADDR_LEN];	///< Canonical raw transport address
} MycelDhtContact, * MycelDhtContactPtr;

/// Routing table slot tracking a known peer, its endpoint, liveness, and link telemetry.
typedef struct mycel_dht_entry {
	MycelPeerId peer_id;		///< Verified remote peer identifier
	MycelEndpoint endpoint;		///< Last known local interface and remote transport endpoint
	MycelLinkMetrics metrics;	///< Passive RTT, loss, congestion, and burst throughput metrics
	uint64_t last_seen_ms;		///< Monotonic timestamp (ms) of the last valid activity
	uint8_t failed_probes;		///< Consecutive unanswered probes since last valid response
	bool active;				///< True when this slot holds a live routing entry
} MycelDhtEntry, * MycelDhtEntryPtr;

/// Fixed-capacity Kademlia k-bucket ordered from least-recently seen to most-recently seen.
typedef struct mycel_dht_bucket {
	MycelDhtEntry entries[MYCEL_DHT_K];	///< Peer entries belonging to this XOR distance prefix
	size_t count;						///< Current number of active entries (<= MYCEL_DHT_K)
} MycelDhtBucket, * MycelDhtBucketPtr;

/// Full 256-bucket Kademlia routing table rooted at local_id.
typedef struct mycel_dht_table {
	MycelPeerId local_id;		///< Local node PeerID used as XOR distance origin
	uint64_t stale_timeout_ms;	///< Inactivity threshold used by stale eviction and replacement
	MycelDhtBucketPtr buckets;	///< Heap-allocated array of MYCEL_DHT_BUCKET_COUNT k-buckets
	size_t total_entries;		///< Total active peers currently stored across all buckets
} MycelDhtTable, * MycelDhtTablePtr;

/// S/Kademlia disjoint lookup state maintaining up to MYCEL_DHT_MAX_DISJOINT_PATHS non-overlapping peer sets.
typedef struct mycel_dht_disjoint_lookup {
	MycelPeerId target_id;														///< Target PeerID being resolved
	size_t path_count;															///< Number of active disjoint paths (1..MYCEL_DHT_MAX_DISJOINT_PATHS)
	MycelDhtEntry paths[MYCEL_DHT_MAX_DISJOINT_PATHS][MYCEL_DHT_DISJOINT_PATH_WIDTH];	///< Sorted candidate entries per disjoint path
	size_t path_lens[MYCEL_DHT_MAX_DISJOINT_PATHS];								///< Active candidate count per path
	bool queried[MYCEL_DHT_MAX_DISJOINT_PATHS][MYCEL_DHT_DISJOINT_PATH_WIDTH];	///< Query status flag per candidate
} MycelDhtDisjointLookup, * MycelDhtDisjointLookupPtr;

#define MYCEL_LINK_METRICS_STRUCT_SIZE sizeof(MycelLinkMetrics)
#define MYCEL_DHT_CONTACT_STRUCT_SIZE sizeof(MycelDhtContact)
#define MYCEL_DHT_ENTRY_STRUCT_SIZE sizeof(MycelDhtEntry)
#define MYCEL_DHT_BUCKET_STRUCT_SIZE sizeof(MycelDhtBucket)
#define MYCEL_DHT_TABLE_STRUCT_SIZE sizeof(MycelDhtTable)
#define MYCEL_DHT_DISJOINT_LOOKUP_STRUCT_SIZE sizeof(MycelDhtDisjointLookup)

#pragma endregion

#pragma region Distance helpers

/// Computes the 256-bit bitwise XOR distance between PeerIDs a and b into out_dist.
MycelDhtErr mycelDhtXorDistance(const MycelPeerId* a, const MycelPeerId* b, MycelPeerIdPtr out_dist);

/// Lexicographically compares two 256-bit XOR distances (<0 if dist_a < dist_b, 0 if equal, >0 otherwise).
int mycelDhtCompareDistance(const MycelPeerId* dist_a, const MycelPeerId* dist_b);

/// Returns the k-bucket index [0..255] for peer_id relative to local_id, or -1 if equal or null.
int mycelDhtBucketIndex(const MycelPeerId* local_id, const MycelPeerId* peer_id);

#pragma endregion

#pragma region Routing table and link metrics API

/// Initializes table rooted at local_id, allocates 256 k-buckets, and sets stale_timeout_ms (default if 0).
MycelDhtErr mycelDhtInit(MycelDhtTablePtr table, const MycelPeerId* local_id, uint64_t stale_timeout_ms);

/// Releases the bucket array and resets table to an empty state.
void mycelDhtDestroy(MycelDhtTablePtr table);

/// Returns the total number of active peer entries currently stored in table.
size_t mycelDhtCount(const MycelDhtTable* table);

/// Inserts or refreshes peer_id; on a full healthy bucket, returns MYCEL_DHT_ERR_BUCKET_FULL and the oldest candidate.
MycelDhtErr mycelDhtUpsert(
	MycelDhtTablePtr table,
	const MycelPeerId* peer_id,
	const MycelEndpoint* endpoint,
	uint64_t now_ms,
	uint32_t rtt_ms,
	MycelDhtEntryPtr out_evict_candidate
);

/// Updates passive link telemetry (EWMA RTT, loss, congestion, and decayed burst peak) for peer_id.
MycelDhtErr mycelDhtRecordLinkSample(
	MycelDhtTablePtr table,
	const MycelPeerId* peer_id,
	uint32_t rtt_ms,
	bool packet_lost,
	bool congested,
	uint32_t burst_bps,
	uint64_t now_ms
);

/// Computes a deterministic integer routing cost (lower is better, MYCEL_DHT_COST_UNREACHABLE on error/inactive).
uint32_t mycelDhtComputeLinkCost(const MycelDhtEntry* entry, uint64_t now_ms);

/// Removes peer_id from table if present.
MycelDhtErr mycelDhtRemove(MycelDhtTablePtr table, const MycelPeerId* peer_id);

/// Increments failed_probes for peer_id and evicts it once MYCEL_DHT_MAX_FAILED_PROBES is reached.
MycelDhtErr mycelDhtMarkFailed(MycelDhtTablePtr table, const MycelPeerId* peer_id, bool* out_evicted);

/// Returns a read-only pointer to the exact routing entry matching peer_id, or nullptr if absent.
const MycelDhtEntry* mycelDhtFindExact(const MycelDhtTable* table, const MycelPeerId* peer_id);

/// Collects up to max_entries peers sorted by ascending XOR distance to target_id, optionally skipping exclude_id.
MycelDhtErr mycelDhtFindClosest(
	const MycelDhtTable* table,
	const MycelPeerId* target_id,
	const MycelPeerId* exclude_id,
	MycelDhtEntryPtr out_entries,
	size_t max_entries,
	size_t* out_count
);

/// Evicts all entries whose inactivity exceeds stale_timeout_ms and returns the number of removed peers.
size_t mycelDhtEvictStale(MycelDhtTablePtr table, uint64_t now_ms);

#pragma endregion

#pragma region S/Kademlia hardening API

/// Verifies that SHA3-256(peer_id || pow_nonce_be64) has at least min_zero_bits leading zero bits.
bool mycelDhtVerifyIdentityPow(const MycelPeerId* peer_id, uint64_t pow_nonce, uint8_t min_zero_bits);

/// Searches for a 64-bit pow_nonce satisfying min_zero_bits leading zero bits within max_attempts.
MycelDhtErr mycelDhtSolveIdentityPow(
	const MycelPeerId* peer_id,
	uint8_t min_zero_bits,
	uint64_t max_attempts,
	uint64_t* out_nonce
);

/// Initializes a disjoint lookup for target_id by partitioning the closest known peers across path_count non-overlapping paths.
MycelDhtErr mycelDhtDisjointLookupInit(
	const MycelDhtTable* table,
	const MycelPeerId* target_id,
	size_t path_count,
	MycelDhtDisjointLookupPtr out_lookup
);

/// Marks and returns the closest unqueried peer on path_idx, or MYCEL_DHT_ERR_NOT_FOUND when the path is exhausted.
MycelDhtErr mycelDhtDisjointLookupNext(
	MycelDhtDisjointLookupPtr lookup,
	size_t path_idx,
	MycelDhtEntryPtr out_next
);

/// Inserts a discovered contact into path_idx if it does not already appear in any path, preserving XOR distance order.
MycelDhtErr mycelDhtDisjointLookupAddContact(
	MycelDhtDisjointLookupPtr lookup,
	size_t path_idx,
	const MycelDhtContact* contact,
	uint16_t local_iface_id,
	uint64_t now_ms
);

#pragma endregion

#pragma region Wire payload codecs

/// Strips local interface metadata from entry into a wire-serializable MycelDhtContact.
MycelDhtErr mycelDhtEntryToContact(const MycelDhtEntry* entry, MycelDhtContactPtr out_contact);

/// Encodes a FIND_NODE payload containing target_id into w.
MycelDhtErr mycelDhtEncodeFindNode(MycelWireWriterPtr w, const MycelPeerId* target_id);

/// Decodes a FIND_NODE payload from r into out_target_id.
MycelDhtErr mycelDhtDecodeFindNode(MycelWireReaderPtr r, MycelPeerIdPtr out_target_id);

/// Encodes a FIND_NODE_RESP payload containing target_id and up to MYCEL_DHT_K contacts into w.
MycelDhtErr mycelDhtEncodeFindNodeResp(
	MycelWireWriterPtr w,
	const MycelPeerId* target_id,
	const MycelDhtContact* contacts,
	size_t count
);

/// Decodes a FIND_NODE_RESP payload from r into out_target_id and out_contacts.
MycelDhtErr mycelDhtDecodeFindNodeResp(
	MycelWireReaderPtr r,
	MycelPeerIdPtr out_target_id,
	MycelDhtContactPtr out_contacts,
	size_t max_contacts,
	size_t* out_count
);

#pragma endregion

#endif