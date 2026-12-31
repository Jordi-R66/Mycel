#include "core/dht.h"

#include <stdlib.h>
#include <string.h>

#pragma region Internal helpers

static uint32_t mycelDhtEwmaU32(uint32_t current, uint32_t sample) {
	const uint64_t weight = 1ULL << (uint32_t)MYCEL_DHT_EWMA_ALPHA_SHIFT;
	const uint64_t blended = (((uint64_t)current * (weight - 1ULL)) + (uint64_t)sample + (weight / 2ULL)) / weight;
	return (blended > (uint64_t)UINT32_MAX) ? UINT32_MAX : (uint32_t)blended;
}

static uint32_t mycelDhtDecayedPeakBps(const MycelLinkMetrics* metrics, uint64_t now_ms) {
	uint32_t peak = 0U;

	if ((metrics != nullptr) && (metrics->peak_bps > 0U)) {
		peak = metrics->peak_bps;
		if ((now_ms > metrics->peak_observed_ms) && ((uint64_t)MYCEL_DHT_PEAK_DECAY_INTERVAL_MS > 0ULL)) {
			const uint64_t elapsed = now_ms - metrics->peak_observed_ms;
			const uint64_t halvings = elapsed / (uint64_t)MYCEL_DHT_PEAK_DECAY_INTERVAL_MS;
			if (halvings >= 32ULL) {
				peak = 0U;
			}
			else if (halvings > 0ULL) {
				peak >>= (uint32_t)halvings;
			}
		}
	}

	return peak;
}

static uint64_t mycelDhtTransportBaseCost(uint8_t transport) {
	uint64_t base = 2500ULL;

	switch ((MycelTransportKind)transport) {
	case MYCEL_TRANSPORT_ETHERNET_L2:
		base = 1000ULL;
		break;
	case MYCEL_TRANSPORT_RAW_IP_L3:
		base = 1200ULL;
		break;
	case MYCEL_TRANSPORT_UDP:
		base = 1400ULL;
		break;
	case MYCEL_TRANSPORT_TCP:
		base = 1700ULL;
		break;
	default:
		break;
	}

	return base;
}

static uint64_t mycelDhtBurstThroughputBonus(uint32_t peak_bps) {
	uint64_t bonus = 0ULL;

	if (peak_bps >= 100000000U) {
		bonus = 250ULL;
	}
	else if (peak_bps >= 10000000U) {
		bonus = 175ULL;
	}
	else if (peak_bps >= 1000000U) {
		bonus = 100ULL;
	}
	else if (peak_bps >= 100000U) {
		bonus = 40ULL;
	}

	return bonus;
}

static bool mycelDhtBucketFindPos(const MycelDhtBucket* bucket, const MycelPeerId* peer_id, size_t* out_pos) {
	bool found = false;

	if ((bucket != nullptr) && (peer_id != nullptr) && (out_pos != nullptr)) {
		for (size_t i = 0U; (i < bucket->count) && (!found); i++) {
			if (bucket->entries[i].active && mycelPeerIdEquals(&bucket->entries[i].peer_id, peer_id)) {
				*out_pos = i;
				found = true;
			}
		}
	}

	return found;
}

static void mycelDhtBucketRemoveAt(MycelDhtTablePtr table, MycelDhtBucketPtr bucket, size_t pos) {
	if ((table != nullptr) && (bucket != nullptr) && (pos < bucket->count)) {
		for (size_t i = pos; (i + 1U) < bucket->count; i++) {
			bucket->entries[i] = bucket->entries[i + 1U];
		}
		bucket->count--;
		memset(&bucket->entries[bucket->count], 0, sizeof(bucket->entries[bucket->count]));
		if (table->total_entries > 0U) {
			table->total_entries--;
		}
	}
}

static MycelDhtErr mycelDhtMapWireErr(MycelWireErr w_err) {
	MycelDhtErr output = MYCEL_DHT_ERR_WIRE;

	if (w_err == MYCEL_WIRE_OK) {
		output = MYCEL_DHT_OK;
	}
	else if (w_err == MYCEL_WIRE_ERR_OVERFLOW) {
		output = MYCEL_DHT_ERR_BUFFER;
	}

	return output;
}

static bool mycelDhtContactIsValid(const MycelDhtContact* contact) {
	bool valid = false;

	if (contact != nullptr) {
		valid = (!mycelPeerIdIsZero(&contact->peer_id)) &&
			(contact->transport != (uint8_t)MYCEL_TRANSPORT_UNKNOWN) &&
			(contact->addr_len > 0U) &&
			(contact->addr_len <= (uint8_t)MYCEL_SESSION_MAX_ADDR_LEN);
	}

	return valid;
}

#pragma endregion

#pragma region Distance helpers

MycelDhtErr mycelDhtXorDistance(const MycelPeerId* a, const MycelPeerId* b, MycelPeerIdPtr out_dist) {
	MycelDhtErr output = MYCEL_DHT_ERR_NULL;

	if ((a != nullptr) && (b != nullptr) && (out_dist != nullptr)) {
		for (size_t i = 0U; i < (size_t)MYCEL_PEER_ID_SIZE; i++) {
			out_dist->bytes[i] = (uint8_t)(a->bytes[i] ^ b->bytes[i]);
		}
		output = MYCEL_DHT_OK;
	}

	return output;
}

int mycelDhtCompareDistance(const MycelPeerId* dist_a, const MycelPeerId* dist_b) {
	int cmp = 0;

	if ((dist_a == nullptr) && (dist_b != nullptr)) {
		cmp = -1;
	}
	else if ((dist_a != nullptr) && (dist_b == nullptr)) {
		cmp = 1;
	}
	else if ((dist_a != nullptr) && (dist_b != nullptr)) {
		const int raw = memcmp(dist_a->bytes, dist_b->bytes, (size_t)MYCEL_PEER_ID_SIZE);
		if (raw < 0) {
			cmp = -1;
		}
		else if (raw > 0) {
			cmp = 1;
		}
	}

	return cmp;
}

int mycelDhtBucketIndex(const MycelPeerId* local_id, const MycelPeerId* peer_id) {
	int index = -1;

	if ((local_id != nullptr) && (peer_id != nullptr)) {
		for (size_t byte_idx = 0U; (byte_idx < (size_t)MYCEL_PEER_ID_SIZE) && (index < 0); byte_idx++) {
			const uint8_t diff = (uint8_t)(local_id->bytes[byte_idx] ^ peer_id->bytes[byte_idx]);
			if (diff != 0U) {
				for (int bit = 7; (bit >= 0) && (index < 0); bit--) {
					if (((diff >> (unsigned)bit) & 1U) != 0U) {
						index = (int)((((size_t)MYCEL_PEER_ID_SIZE - 1U - byte_idx) * 8U) + (size_t)bit);
					}
				}
			}
		}
	}

	return index;
}

#pragma endregion

#pragma region Routing table and link metrics API

MycelDhtErr mycelDhtInit(MycelDhtTablePtr table, const MycelPeerId* local_id, uint64_t stale_timeout_ms) {
	MycelDhtErr output = MYCEL_DHT_ERR_NULL;

	if ((table != nullptr) && (local_id != nullptr)) {
		memset(table, 0, sizeof(*table));
		output = (!mycelPeerIdIsZero(local_id)) ? MYCEL_DHT_OK : MYCEL_DHT_ERR_INVALID_ARG;

		if (output == MYCEL_DHT_OK) {
			table->buckets = (MycelDhtBucketPtr)calloc((size_t)MYCEL_DHT_BUCKET_COUNT, sizeof(MycelDhtBucket));
			output = (table->buckets != nullptr) ? MYCEL_DHT_OK : MYCEL_DHT_ERR_NOMEM;
		}

		if (output == MYCEL_DHT_OK) {
			table->local_id = *local_id;
			table->stale_timeout_ms = (stale_timeout_ms > 0ULL)
				? stale_timeout_ms
				: (uint64_t)MYCEL_DHT_DEFAULT_STALE_TIMEOUT_MS;
			table->total_entries = 0U;
		}
	}

	return output;
}

void mycelDhtDestroy(MycelDhtTablePtr table) {
	if (table != nullptr) {
		free(table->buckets);
		memset(table, 0, sizeof(*table));
	}
}

size_t mycelDhtCount(const MycelDhtTable* table) {
	size_t count = 0U;

	if ((table != nullptr) && (table->buckets != nullptr)) {
		count = table->total_entries;
	}

	return count;
}

MycelDhtErr mycelDhtUpsert(
	MycelDhtTablePtr table,
	const MycelPeerId* peer_id,
	const MycelEndpoint* endpoint,
	uint64_t now_ms,
	uint32_t rtt_ms,
	MycelDhtEntryPtr out_evict_candidate
) {
	MycelDhtErr output = MYCEL_DHT_ERR_NULL;

	if (out_evict_candidate != nullptr) {
		memset(out_evict_candidate, 0, sizeof(*out_evict_candidate));
	}

	if ((table != nullptr) && (table->buckets != nullptr) && (peer_id != nullptr) && (endpoint != nullptr)) {
		const bool valid_args = (!mycelPeerIdIsZero(peer_id)) &&
			(endpoint->transport != (uint8_t)MYCEL_TRANSPORT_UNKNOWN) &&
			(endpoint->addr_len > 0U) &&
			(endpoint->addr_len <= (uint8_t)MYCEL_SESSION_MAX_ADDR_LEN);
		output = valid_args ? MYCEL_DHT_OK : MYCEL_DHT_ERR_INVALID_ARG;

		int bucket_idx = -1;

		if (output == MYCEL_DHT_OK) {
			bucket_idx = mycelDhtBucketIndex(&table->local_id, peer_id);
			output = (bucket_idx >= 0) ? MYCEL_DHT_OK : MYCEL_DHT_ERR_SELF_PEER;
		}

		if (output == MYCEL_DHT_OK) {
			MycelDhtBucketPtr bucket = &table->buckets[bucket_idx];
			size_t existing_pos = 0U;

			if (mycelDhtBucketFindPos(bucket, peer_id, &existing_pos)) {
				MycelDhtEntry updated = bucket->entries[existing_pos];
				updated.endpoint = *endpoint;
				updated.last_seen_ms = now_ms;
				updated.failed_probes = 0U;

				if (rtt_ms > 0U) {
					if ((updated.metrics.sample_count == 0U) && (updated.metrics.rtt_ewma_ms == 0U)) {
						updated.metrics.rtt_ewma_ms = rtt_ms;
					}
					else {
						updated.metrics.rtt_ewma_ms = mycelDhtEwmaU32(updated.metrics.rtt_ewma_ms, rtt_ms);
					}
					if (updated.metrics.sample_count < UINT32_MAX) {
						updated.metrics.sample_count++;
					}
				}

				for (size_t i = existing_pos; (i + 1U) < bucket->count; i++) {
					bucket->entries[i] = bucket->entries[i + 1U];
				}
				bucket->entries[bucket->count - 1U] = updated;
			}
			else if (bucket->count < (size_t)MYCEL_DHT_K) {
				MycelDhtEntry fresh = {};
				fresh.peer_id = *peer_id;
				fresh.endpoint = *endpoint;
				fresh.last_seen_ms = now_ms;
				fresh.failed_probes = 0U;
				fresh.active = true;
				if (rtt_ms > 0U) {
					fresh.metrics.rtt_ewma_ms = rtt_ms;
					fresh.metrics.sample_count = 1U;
				}
				bucket->entries[bucket->count] = fresh;
				bucket->count++;
				table->total_entries++;
			}
			else {
				bool has_replaceable = false;
				size_t replace_pos = 0U;

				for (size_t i = 0U; (i < bucket->count) && (!has_replaceable); i++) {
					const MycelDhtEntry* cand = &bucket->entries[i];
					const bool is_stale = (now_ms >= cand->last_seen_ms) &&
						((now_ms - cand->last_seen_ms) >= table->stale_timeout_ms);
					if ((cand->failed_probes >= (uint8_t)MYCEL_DHT_MAX_FAILED_PROBES) || is_stale) {
						replace_pos = i;
						has_replaceable = true;
					}
				}

				if (has_replaceable) {
					MycelDhtEntry fresh = {};
					fresh.peer_id = *peer_id;
					fresh.endpoint = *endpoint;
					fresh.last_seen_ms = now_ms;
					fresh.failed_probes = 0U;
					fresh.active = true;
					if (rtt_ms > 0U) {
						fresh.metrics.rtt_ewma_ms = rtt_ms;
						fresh.metrics.sample_count = 1U;
					}

					for (size_t i = replace_pos; (i + 1U) < bucket->count; i++) {
						bucket->entries[i] = bucket->entries[i + 1U];
					}
					bucket->entries[bucket->count - 1U] = fresh;
				}
				else {
					if (out_evict_candidate != nullptr) {
						*out_evict_candidate = bucket->entries[0];
					}
					output = MYCEL_DHT_ERR_BUCKET_FULL;
				}
			}
		}
	}

	return output;
}

MycelDhtErr mycelDhtRecordLinkSample(
	MycelDhtTablePtr table,
	const MycelPeerId* peer_id,
	uint32_t rtt_ms,
	bool packet_lost,
	bool congested,
	uint32_t burst_bps,
	uint64_t now_ms
) {
	MycelDhtErr output = MYCEL_DHT_ERR_NULL;

	if ((table != nullptr) && (table->buckets != nullptr) && (peer_id != nullptr)) {
		const int bucket_idx = mycelDhtBucketIndex(&table->local_id, peer_id);
		output = (bucket_idx >= 0) ? MYCEL_DHT_OK : MYCEL_DHT_ERR_NOT_FOUND;

		MycelDhtBucketPtr bucket = nullptr;
		size_t pos = 0U;

		if (output == MYCEL_DHT_OK) {
			bucket = &table->buckets[bucket_idx];
			output = mycelDhtBucketFindPos(bucket, peer_id, &pos) ? MYCEL_DHT_OK : MYCEL_DHT_ERR_NOT_FOUND;
		}

		if (output == MYCEL_DHT_OK) {
			MycelDhtEntryPtr entry = &bucket->entries[pos];
			MycelLinkMetricsPtr m = &entry->metrics;
			const uint32_t loss_sample = packet_lost ? (uint32_t)MYCEL_DHT_LOSS_SCALE : 0U;

			if (rtt_ms > 0U) {
				if ((m->sample_count == 0U) && (m->rtt_ewma_ms == 0U)) {
					m->rtt_ewma_ms = rtt_ms;
				}
				else {
					m->rtt_ewma_ms = mycelDhtEwmaU32(m->rtt_ewma_ms, rtt_ms);
				}
			}

			if (m->sample_count == 0U) {
				m->loss_ewma_permille = (uint16_t)loss_sample;
			}
			else {
				const uint32_t next_loss = mycelDhtEwmaU32((uint32_t)m->loss_ewma_permille, loss_sample);
				m->loss_ewma_permille = (uint16_t)((next_loss > (uint32_t)MYCEL_DHT_LOSS_SCALE)
					? (uint32_t)MYCEL_DHT_LOSS_SCALE
					: next_loss);
			}

			if (congested) {
				if (m->congestion_events < UINT16_MAX) {
					m->congestion_events++;
				}
			}
			else if ((!packet_lost) && (m->congestion_events > 0U)) {
				m->congestion_events--;
			}

			if (burst_bps > 0U) {
				const uint32_t decayed_peak = mycelDhtDecayedPeakBps(m, now_ms);
				if (burst_bps >= decayed_peak) {
					m->peak_bps = burst_bps;
					m->peak_observed_ms = now_ms;
				}
			}

			if (m->sample_count < UINT32_MAX) {
				m->sample_count++;
			}

			if (!packet_lost) {
				entry->last_seen_ms = now_ms;
				entry->failed_probes = 0U;
			}
		}
	}

	return output;
}

uint32_t mycelDhtComputeLinkCost(const MycelDhtEntry* entry, uint64_t now_ms) {
	uint32_t cost = (uint32_t)MYCEL_DHT_COST_UNREACHABLE;

	if ((entry != nullptr) && entry->active) {
		const uint64_t base_cost = mycelDhtTransportBaseCost(entry->endpoint.transport);
		const uint64_t rtt_cost = (entry->metrics.rtt_ewma_ms > 0U)
			? ((uint64_t)entry->metrics.rtt_ewma_ms * 10ULL)
			: 500ULL;
		const uint64_t loss_cost = (uint64_t)entry->metrics.loss_ewma_permille * 20ULL;
		const uint64_t congestion_cost = (uint64_t)entry->metrics.congestion_events * 300ULL;
		const uint64_t probe_cost = (uint64_t)entry->failed_probes * 2000ULL;
		const uint32_t decayed_peak = mycelDhtDecayedPeakBps(&entry->metrics, now_ms);
		const uint64_t burst_bonus = mycelDhtBurstThroughputBonus(decayed_peak);

		const uint64_t gross = base_cost + rtt_cost + loss_cost + congestion_cost + probe_cost;
		const uint64_t net = (gross > burst_bonus) ? (gross - burst_bonus) : 1ULL;
		const uint64_t max_valid = (uint64_t)MYCEL_DHT_COST_UNREACHABLE - 1ULL;

		cost = (net > max_valid) ? (uint32_t)max_valid : (uint32_t)net;
	}

	return cost;
}

MycelDhtErr mycelDhtRemove(MycelDhtTablePtr table, const MycelPeerId* peer_id) {
	MycelDhtErr output = MYCEL_DHT_ERR_NULL;

	if ((table != nullptr) && (table->buckets != nullptr) && (peer_id != nullptr)) {
		const int bucket_idx = mycelDhtBucketIndex(&table->local_id, peer_id);
		output = (bucket_idx >= 0) ? MYCEL_DHT_OK : MYCEL_DHT_ERR_NOT_FOUND;

		if (output == MYCEL_DHT_OK) {
			MycelDhtBucketPtr bucket = &table->buckets[bucket_idx];
			size_t pos = 0U;

			if (mycelDhtBucketFindPos(bucket, peer_id, &pos)) {
				mycelDhtBucketRemoveAt(table, bucket, pos);
			}
			else {
				output = MYCEL_DHT_ERR_NOT_FOUND;
			}
		}
	}

	return output;
}

MycelDhtErr mycelDhtMarkFailed(MycelDhtTablePtr table, const MycelPeerId* peer_id, bool* out_evicted) {
	MycelDhtErr output = MYCEL_DHT_ERR_NULL;

	if (out_evicted != nullptr) {
		*out_evicted = false;
	}

	if ((table != nullptr) && (table->buckets != nullptr) && (peer_id != nullptr)) {
		const int bucket_idx = mycelDhtBucketIndex(&table->local_id, peer_id);
		output = (bucket_idx >= 0) ? MYCEL_DHT_OK : MYCEL_DHT_ERR_NOT_FOUND;

		if (output == MYCEL_DHT_OK) {
			MycelDhtBucketPtr bucket = &table->buckets[bucket_idx];
			size_t pos = 0U;

			if (mycelDhtBucketFindPos(bucket, peer_id, &pos)) {
				MycelDhtEntryPtr entry = &bucket->entries[pos];
				if (entry->failed_probes < UINT8_MAX) {
					entry->failed_probes++;
				}
				if (entry->failed_probes >= (uint8_t)MYCEL_DHT_MAX_FAILED_PROBES) {
					mycelDhtBucketRemoveAt(table, bucket, pos);
					if (out_evicted != nullptr) {
						*out_evicted = true;
					}
				}
			}
			else {
				output = MYCEL_DHT_ERR_NOT_FOUND;
			}
		}
	}

	return output;
}

const MycelDhtEntry* mycelDhtFindExact(const MycelDhtTable* table, const MycelPeerId* peer_id) {
	const MycelDhtEntry* found = nullptr;

	if ((table != nullptr) && (table->buckets != nullptr) && (peer_id != nullptr)) {
		const int bucket_idx = mycelDhtBucketIndex(&table->local_id, peer_id);
		if (bucket_idx >= 0) {
			const MycelDhtBucket* bucket = &table->buckets[bucket_idx];
			size_t pos = 0U;
			if (mycelDhtBucketFindPos(bucket, peer_id, &pos)) {
				found = &bucket->entries[pos];
			}
		}
	}

	return found;
}

MycelDhtErr mycelDhtFindClosest(
	const MycelDhtTable* table,
	const MycelPeerId* target_id,
	const MycelPeerId* exclude_id,
	MycelDhtEntryPtr out_entries,
	size_t max_entries,
	size_t* out_count
) {
	MycelDhtErr output = MYCEL_DHT_ERR_NULL;

	if (out_count != nullptr) {
		*out_count = 0U;
	}

	if ((table != nullptr) && (table->buckets != nullptr) && (target_id != nullptr) &&
		(out_entries != nullptr) && (out_count != nullptr)) {
		output = (max_entries > 0U) ? MYCEL_DHT_OK : MYCEL_DHT_ERR_INVALID_ARG;

		if (output == MYCEL_DHT_OK) {
			size_t found = 0U;

			for (size_t b = 0U; b < (size_t)MYCEL_DHT_BUCKET_COUNT; b++) {
				const MycelDhtBucket* bucket = &table->buckets[b];

				for (size_t i = 0U; i < bucket->count; i++) {
					const MycelDhtEntry* entry = &bucket->entries[i];
					const bool excluded = (exclude_id != nullptr) && mycelPeerIdEquals(&entry->peer_id, exclude_id);

					if (entry->active && (!excluded)) {
						MycelPeerId cand_dist = {};
						(void)mycelDhtXorDistance(&entry->peer_id, target_id, &cand_dist);

						size_t insert_pos = found;
						bool pos_found = false;

						while ((insert_pos > 0U) && (!pos_found)) {
							MycelPeerId prev_dist = {};
							(void)mycelDhtXorDistance(&out_entries[insert_pos - 1U].peer_id, target_id, &prev_dist);
							if (mycelDhtCompareDistance(&cand_dist, &prev_dist) < 0) {
								insert_pos--;
							}
							else {
								pos_found = true;
							}
						}

						if (insert_pos < max_entries) {
							const size_t new_found = (found < max_entries) ? (found + 1U) : max_entries;
							for (size_t shift = new_found - 1U; shift > insert_pos; shift--) {
								out_entries[shift] = out_entries[shift - 1U];
							}
							out_entries[insert_pos] = *entry;
							found = new_found;
						}
					}
				}
			}

			*out_count = found;
		}
	}

	return output;
}

size_t mycelDhtEvictStale(MycelDhtTablePtr table, uint64_t now_ms) {
	size_t evicted = 0U;

	if ((table != nullptr) && (table->buckets != nullptr)) {
		for (size_t b = 0U; b < (size_t)MYCEL_DHT_BUCKET_COUNT; b++) {
			MycelDhtBucketPtr bucket = &table->buckets[b];
			size_t write_idx = 0U;

			for (size_t i = 0U; i < bucket->count; i++) {
				const MycelDhtEntry* entry = &bucket->entries[i];
				const bool is_stale = (now_ms >= entry->last_seen_ms) &&
					((now_ms - entry->last_seen_ms) >= table->stale_timeout_ms);

				if (entry->active && (!is_stale)) {
					if (write_idx != i) {
						bucket->entries[write_idx] = bucket->entries[i];
					}
					write_idx++;
				}
				else if (entry->active) {
					evicted++;
					if (table->total_entries > 0U) {
						table->total_entries--;
					}
				}
			}

			for (size_t i = write_idx; i < bucket->count; i++) {
				memset(&bucket->entries[i], 0, sizeof(bucket->entries[i]));
			}
			bucket->count = write_idx;
		}
	}

	return evicted;
}

#pragma endregion

#pragma region Wire payload codecs

MycelDhtErr mycelDhtEntryToContact(const MycelDhtEntry* entry, MycelDhtContactPtr out_contact) {
	MycelDhtErr output = MYCEL_DHT_ERR_NULL;

	if (out_contact != nullptr) {
		memset(out_contact, 0, sizeof(*out_contact));
	}

	if ((entry != nullptr) && (out_contact != nullptr)) {
		const bool valid = entry->active &&
			(!mycelPeerIdIsZero(&entry->peer_id)) &&
			(entry->endpoint.transport != (uint8_t)MYCEL_TRANSPORT_UNKNOWN) &&
			(entry->endpoint.addr_len > 0U) &&
			(entry->endpoint.addr_len <= (uint8_t)MYCEL_SESSION_MAX_ADDR_LEN);
		output = valid ? MYCEL_DHT_OK : MYCEL_DHT_ERR_INVALID_ARG;

		if (output == MYCEL_DHT_OK) {
			out_contact->peer_id = entry->peer_id;
			out_contact->transport = entry->endpoint.transport;
			out_contact->addr_len = entry->endpoint.addr_len;
			memcpy(out_contact->addr, entry->endpoint.addr, (size_t)entry->endpoint.addr_len);
		}
	}

	return output;
}

MycelDhtErr mycelDhtEncodeFindNode(MycelWireWriterPtr w, const MycelPeerId* target_id) {
	MycelDhtErr output = MYCEL_DHT_ERR_NULL;

	if ((w != nullptr) && (target_id != nullptr)) {
		output = (!mycelPeerIdIsZero(target_id)) ? MYCEL_DHT_OK : MYCEL_DHT_ERR_INVALID_ARG;

		if (output == MYCEL_DHT_OK) {
			output = mycelDhtMapWireErr(mycelWireWriteBytes(w, target_id->bytes, (size_t)MYCEL_PEER_ID_SIZE));
		}
	}

	return output;
}

MycelDhtErr mycelDhtDecodeFindNode(MycelWireReaderPtr r, MycelPeerIdPtr out_target_id) {
	MycelDhtErr output = MYCEL_DHT_ERR_NULL;

	if (out_target_id != nullptr) {
		memset(out_target_id, 0, sizeof(*out_target_id));
	}

	if ((r != nullptr) && (out_target_id != nullptr)) {
		output = mycelDhtMapWireErr(mycelWireReadBytes(r, out_target_id->bytes, (size_t)MYCEL_PEER_ID_SIZE));

		if (output == MYCEL_DHT_OK) {
			const bool valid = (!mycelPeerIdIsZero(out_target_id)) && (mycelWireReaderRemaining(r) == 0U);
			output = valid ? MYCEL_DHT_OK : MYCEL_DHT_ERR_WIRE;
		}

		if (output != MYCEL_DHT_OK) {
			memset(out_target_id, 0, sizeof(*out_target_id));
		}
	}

	return output;
}

MycelDhtErr mycelDhtEncodeFindNodeResp(
	MycelWireWriterPtr w,
	const MycelPeerId* target_id,
	const MycelDhtContact* contacts,
	size_t count
) {
	MycelDhtErr output = MYCEL_DHT_ERR_NULL;

	if ((w != nullptr) && (target_id != nullptr) && ((count == 0U) || (contacts != nullptr))) {
		const bool valid_hdr = (!mycelPeerIdIsZero(target_id)) && (count <= (size_t)MYCEL_DHT_K);
		output = valid_hdr ? MYCEL_DHT_OK : MYCEL_DHT_ERR_INVALID_ARG;

		for (size_t i = 0U; (i < count) && (output == MYCEL_DHT_OK); i++) {
			if (!mycelDhtContactIsValid(&contacts[i])) {
				output = MYCEL_DHT_ERR_INVALID_ARG;
			}
		}

		if (output == MYCEL_DHT_OK) {
			output = mycelDhtMapWireErr(mycelWireWriteBytes(w, target_id->bytes, (size_t)MYCEL_PEER_ID_SIZE));
		}

		if (output == MYCEL_DHT_OK) {
			output = mycelDhtMapWireErr(mycelWireWriteU8(w, (uint8_t)count));
		}

		for (size_t i = 0U; (i < count) && (output == MYCEL_DHT_OK); i++) {
			const MycelDhtContact* c = &contacts[i];
			output = mycelDhtMapWireErr(mycelWireWriteBytes(w, c->peer_id.bytes, (size_t)MYCEL_PEER_ID_SIZE));

			if (output == MYCEL_DHT_OK) {
				output = mycelDhtMapWireErr(mycelWireWriteU8(w, c->transport));
			}
			if (output == MYCEL_DHT_OK) {
				output = mycelDhtMapWireErr(mycelWireWriteU8(w, c->addr_len));
			}
			if (output == MYCEL_DHT_OK) {
				output = mycelDhtMapWireErr(mycelWireWriteBytes(w, c->addr, (size_t)c->addr_len));
			}
		}
	}

	return output;
}

MycelDhtErr mycelDhtDecodeFindNodeResp(
	MycelWireReaderPtr r,
	MycelPeerIdPtr out_target_id,
	MycelDhtContactPtr out_contacts,
	size_t max_contacts,
	size_t* out_count
) {
	MycelDhtErr output = MYCEL_DHT_ERR_NULL;

	if (out_target_id != nullptr) {
		memset(out_target_id, 0, sizeof(*out_target_id));
	}
	if (out_count != nullptr) {
		*out_count = 0U;
	}

	if ((r != nullptr) && (out_target_id != nullptr) && (out_count != nullptr)) {
		uint8_t count = 0U;

		output = mycelDhtMapWireErr(mycelWireReadBytes(r, out_target_id->bytes, (size_t)MYCEL_PEER_ID_SIZE));

		if ((output == MYCEL_DHT_OK) && mycelPeerIdIsZero(out_target_id)) {
			output = MYCEL_DHT_ERR_WIRE;
		}

		if (output == MYCEL_DHT_OK) {
			output = mycelDhtMapWireErr(mycelWireReadU8(r, &count));
		}

		if ((output == MYCEL_DHT_OK) && (count > (uint8_t)MYCEL_DHT_K)) {
			output = MYCEL_DHT_ERR_WIRE;
		}

		if ((output == MYCEL_DHT_OK) && ((size_t)count > max_contacts)) {
			output = MYCEL_DHT_ERR_BUFFER;
		}

		if ((output == MYCEL_DHT_OK) && (count > 0U) && (out_contacts == nullptr)) {
			output = MYCEL_DHT_ERR_NULL;
		}

		for (size_t i = 0U; (i < (size_t)count) && (output == MYCEL_DHT_OK); i++) {
			MycelDhtContactPtr c = &out_contacts[i];
			memset(c, 0, sizeof(*c));

			output = mycelDhtMapWireErr(mycelWireReadBytes(r, c->peer_id.bytes, (size_t)MYCEL_PEER_ID_SIZE));

			if (output == MYCEL_DHT_OK) {
				output = mycelDhtMapWireErr(mycelWireReadU8(r, &c->transport));
			}
			if (output == MYCEL_DHT_OK) {
				output = mycelDhtMapWireErr(mycelWireReadU8(r, &c->addr_len));
			}
			if ((output == MYCEL_DHT_OK) &&
				(mycelPeerIdIsZero(&c->peer_id) ||
					(c->transport == (uint8_t)MYCEL_TRANSPORT_UNKNOWN) ||
					(c->addr_len == 0U) ||
					(c->addr_len > (uint8_t)MYCEL_SESSION_MAX_ADDR_LEN))) {
				output = MYCEL_DHT_ERR_WIRE;
			}
			if (output == MYCEL_DHT_OK) {
				output = mycelDhtMapWireErr(mycelWireReadBytes(r, c->addr, (size_t)c->addr_len));
			}
		}

		if ((output == MYCEL_DHT_OK) && (mycelWireReaderRemaining(r) != 0U)) {
			output = MYCEL_DHT_ERR_WIRE;
		}

		if (output == MYCEL_DHT_OK) {
			*out_count = (size_t)count;
		}
		else {
			memset(out_target_id, 0, sizeof(*out_target_id));
			if ((out_contacts != nullptr) && (max_contacts > 0U)) {
				memset(out_contacts, 0, max_contacts * sizeof(MycelDhtContact));
			}
			*out_count = 0U;
		}
	}

	return output;
}

#pragma endregion