#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <cmocka.h>

#include "common/wire.h"
#include "transport/fragment.h"

#pragma region Helpers

typedef struct test_frag_capture {
	uint8_t frags[MYCEL_FRAG_MAX_FRAGS][1500];
	size_t lens[MYCEL_FRAG_MAX_FRAGS];
	size_t count;
} TestFragCapture;

static bool testFragEmitCb(void* user_ctx, const uint8_t* frag_wire, size_t frag_len) {
	bool ok = false;
	TestFragCapture* cap = (TestFragCapture*)user_ctx;

	if ((cap != nullptr) && (frag_wire != nullptr) &&
		(cap->count < (size_t)MYCEL_FRAG_MAX_FRAGS) &&
		(frag_len <= sizeof(cap->frags[0]))) {
		memcpy(cap->frags[cap->count], frag_wire, frag_len);
		cap->lens[cap->count] = frag_len;
		cap->count++;
		ok = true;
	}

	return ok;
}

#pragma endregion

#pragma region Fragment unit tests

static void test_frag_header_roundtrip(void** state) {
	(void)state;

	uint8_t buf[32] = {};
	MycelWireWriter w = {};
	MycelWireReader r = {};

	const MycelFragHeader hdr_in = {
		.msg_id = 0xDEADBEEFU,
		.frag_index = 2U,
		.frag_count = 8U,
		.frag_offset = 2936U,
		.total_len = 11804U,
		.payload_len = 1468U
	};
	MycelFragHeader hdr_out = {};

	assert_int_equal(mycelWireWriterInit(&w, buf, sizeof(buf)), MYCEL_WIRE_OK);
	assert_int_equal(mycelFragHeaderEncode(&w, &hdr_in), MYCEL_FRAG_OK);
	assert_int_equal(mycelWireWriterLen(&w), MYCEL_FRAG_HDR_SIZE);

	assert_int_equal(mycelWireReaderInit(&r, buf, mycelWireWriterLen(&w)), MYCEL_WIRE_OK);
	assert_int_equal(mycelFragHeaderDecode(&r, &hdr_out), MYCEL_FRAG_OK);
	assert_int_equal(hdr_out.msg_id, hdr_in.msg_id);
	assert_int_equal(hdr_out.frag_index, hdr_in.frag_index);
	assert_int_equal(hdr_out.frag_count, hdr_in.frag_count);
	assert_int_equal(hdr_out.frag_offset, hdr_in.frag_offset);
	assert_int_equal(hdr_out.total_len, hdr_in.total_len);
	assert_int_equal(hdr_out.payload_len, hdr_in.payload_len);

	const MycelFragHeader bad_hdr = {
		.msg_id = 1U,
		.frag_index = 3U,
		.frag_count = 3U,
		.frag_offset = 0U,
		.total_len = 100U,
		.payload_len = 100U
	};
	assert_int_equal(mycelWireWriterInit(&w, buf, sizeof(buf)), MYCEL_WIRE_OK);
	assert_int_equal(mycelFragHeaderEncode(&w, &bad_hdr), MYCEL_FRAG_ERR_INVALID_ARG);
}

static void test_frag_split_and_reassemble_pq_handshake(void** state) {
	(void)state;

	const size_t msg_len = 11804U;
	uint8_t* orig = (uint8_t*)malloc(msg_len);
	uint8_t* out_msg = (uint8_t*)malloc(MYCEL_FRAG_MAX_MSG_SIZE);
	TestFragCapture* cap = (TestFragCapture*)calloc(1U, sizeof(TestFragCapture));
	MycelFragReassemblerPtr reasm = (MycelFragReassemblerPtr)calloc(1U, sizeof(MycelFragReassembler));

	assert_non_null(orig);
	assert_non_null(out_msg);
	assert_non_null(cap);
	assert_non_null(reasm);

	for (size_t i = 0U; i < msg_len; i++) {
		orig[i] = (uint8_t)((i * 31U) ^ 0x5AU);
	}

	assert_int_equal(mycelFragSplit(42U, orig, msg_len, 1480U, testFragEmitCb, cap), MYCEL_FRAG_OK);
	assert_true(cap->count > 1U);
	assert_true(cap->count <= (size_t)MYCEL_FRAG_MAX_FRAGS);

	assert_int_equal(mycelFragReassemblerInit(reasm, 5000ULL), MYCEL_FRAG_OK);

	uint8_t src_hash[MYCEL_CRYPTO_HASH_SIZE] = {};
	memset(src_hash, 0xA5, sizeof(src_hash));

	size_t out_len = 0U;

	for (size_t i = cap->count; i > 1U; i--) {
		const size_t idx = i - 1U;
		assert_int_equal(
			mycelFragReassemblerFeed(reasm, src_hash, cap->frags[idx], cap->lens[idx], 1000ULL, out_msg, MYCEL_FRAG_MAX_MSG_SIZE, &out_len),
			MYCEL_FRAG_OK
		);
		assert_int_equal(out_len, 0U);
	}

	assert_int_equal(
		mycelFragReassemblerFeed(reasm, src_hash, cap->frags[cap->count - 1U], cap->lens[cap->count - 1U], 1010ULL, out_msg, MYCEL_FRAG_MAX_MSG_SIZE, &out_len),
		MYCEL_FRAG_OK
	);
	assert_int_equal(reasm->active_count, 1U);

	assert_int_equal(
		mycelFragReassemblerFeed(reasm, src_hash, cap->frags[0], cap->lens[0], 1020ULL, out_msg, MYCEL_FRAG_MAX_MSG_SIZE, &out_len),
		MYCEL_FRAG_COMPLETE
	);
	assert_int_equal(out_len, msg_len);
	assert_memory_equal(out_msg, orig, msg_len);
	assert_int_equal(reasm->active_count, 0U);

	mycelFragReassemblerDestroy(reasm);
	free(reasm);
	free(cap);
	free(out_msg);
	free(orig);
}

static void test_frag_single_fragment_passthrough(void** state) {
	(void)state;

	const uint8_t msg[64] = { 0x11U, 0x22U, 0x33U, 0x44U };
	uint8_t out_msg[128] = {};
	size_t out_len = 0U;
	uint8_t src_hash[MYCEL_CRYPTO_HASH_SIZE] = {};
	memset(src_hash, 0x3C, sizeof(src_hash));

	TestFragCapture* cap = (TestFragCapture*)calloc(1U, sizeof(TestFragCapture));
	MycelFragReassemblerPtr reasm = (MycelFragReassemblerPtr)calloc(1U, sizeof(MycelFragReassembler));
	assert_non_null(cap);
	assert_non_null(reasm);

	assert_int_equal(mycelFragSplit(7U, msg, sizeof(msg), 1480U, testFragEmitCb, cap), MYCEL_FRAG_OK);
	assert_int_equal(cap->count, 1U);

	assert_int_equal(mycelFragReassemblerInit(reasm, 5000ULL), MYCEL_FRAG_OK);
	assert_int_equal(
		mycelFragReassemblerFeed(reasm, src_hash, cap->frags[0], cap->lens[0], 500ULL, out_msg, sizeof(out_msg), &out_len),
		MYCEL_FRAG_COMPLETE
	);
	assert_int_equal(out_len, sizeof(msg));
	assert_memory_equal(out_msg, msg, sizeof(msg));
	assert_int_equal(reasm->active_count, 0U);

	mycelFragReassemblerDestroy(reasm);
	free(reasm);
	free(cap);
}

static void test_frag_timeout_eviction_and_corrupt(void** state) {
	(void)state;

	uint8_t msg[3000] = {};
	uint8_t out_msg[4096] = {};
	size_t out_len = 0U;
	uint8_t src_hash[MYCEL_CRYPTO_HASH_SIZE] = {};
	memset(msg, 0x77, sizeof(msg));
	memset(src_hash, 0x99, sizeof(src_hash));

	TestFragCapture* cap = (TestFragCapture*)calloc(1U, sizeof(TestFragCapture));
	MycelFragReassemblerPtr reasm = (MycelFragReassemblerPtr)calloc(1U, sizeof(MycelFragReassembler));
	assert_non_null(cap);
	assert_non_null(reasm);

	assert_int_equal(mycelFragSplit(99U, msg, sizeof(msg), 1480U, testFragEmitCb, cap), MYCEL_FRAG_OK);
	assert_true(cap->count >= 3U);

	assert_int_equal(mycelFragReassemblerInit(reasm, 2000ULL), MYCEL_FRAG_OK);
	assert_int_equal(
		mycelFragReassemblerFeed(reasm, src_hash, cap->frags[0], cap->lens[0], 1000ULL, out_msg, sizeof(out_msg), &out_len),
		MYCEL_FRAG_OK
	);
	assert_int_equal(reasm->active_count, 1U);

	cap->frags[1][8] ^= 0x01U;
	assert_int_equal(
		mycelFragReassemblerFeed(reasm, src_hash, cap->frags[1], cap->lens[1], 1100ULL, out_msg, sizeof(out_msg), &out_len),
		MYCEL_FRAG_ERR_CORRUPT
	);

	assert_int_equal(mycelFragReassemblerTick(reasm, 2500ULL), 0U);
	assert_int_equal(mycelFragReassemblerTick(reasm, 3000ULL), 1U);
	assert_int_equal(reasm->active_count, 0U);

	mycelFragReassemblerDestroy(reasm);
	free(reasm);
	free(cap);
}

#pragma endregion

int main(void) {
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(test_frag_header_roundtrip),
		cmocka_unit_test(test_frag_split_and_reassemble_pq_handshake),
		cmocka_unit_test(test_frag_single_fragment_passthrough),
		cmocka_unit_test(test_frag_timeout_eviction_and_corrupt)
	};

	return cmocka_run_group_tests(tests, nullptr, nullptr);
}