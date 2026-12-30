#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <setjmp.h>
#include <cmocka.h>
#include <string.h>

#include "common/wire.h"

#pragma region Wire unit tests

static void testWireInitAndInspection(void** state) {
	(void)state;

	uint8_t buf[16] = { 0 };
	MycelWireWriter w;
	MycelWireReader r;

	assert_int_equal((int)mycelWireWriterInit(nullptr, buf, sizeof(buf)), (int)MYCEL_WIRE_ERR_NULL);
	assert_int_equal((int)mycelWireWriterInit(&w, nullptr, sizeof(buf)), (int)MYCEL_WIRE_ERR_NULL);
	assert_int_equal((int)mycelWireWriterInit(&w, buf, 0U), (int)MYCEL_WIRE_OK);
	assert_int_equal((int)mycelWireWriterInit(&w, buf, sizeof(buf)), (int)MYCEL_WIRE_OK);
	assert_int_equal((uintmax_t)mycelWireWriterLen(&w), (uintmax_t)0U);
	assert_int_equal((uintmax_t)mycelWireWriterLen(nullptr), (uintmax_t)0U);

	assert_int_equal((int)mycelWireReaderInit(nullptr, buf, sizeof(buf)), (int)MYCEL_WIRE_ERR_NULL);
	assert_int_equal((int)mycelWireReaderInit(&r, nullptr, sizeof(buf)), (int)MYCEL_WIRE_ERR_NULL);
	assert_int_equal((int)mycelWireReaderInit(&r, buf, 0U), (int)MYCEL_WIRE_OK);
	assert_int_equal((uintmax_t)mycelWireReaderRemaining(&r), (uintmax_t)0U);

	assert_int_equal((int)mycelWireReaderInit(&r, buf, sizeof(buf)), (int)MYCEL_WIRE_OK);
	assert_int_equal((uintmax_t)mycelWireReaderRemaining(&r), (uintmax_t)16U);
	assert_int_equal((int)mycelWireReaderSkip(nullptr, 4U), (int)MYCEL_WIRE_ERR_NULL);
	assert_int_equal((int)mycelWireReaderSkip(&r, 17U), (int)MYCEL_WIRE_ERR_UNDERFLOW);
	assert_int_equal((uintmax_t)mycelWireReaderRemaining(&r), (uintmax_t)16U);
	assert_int_equal((int)mycelWireReaderSkip(&r, 6U), (int)MYCEL_WIRE_OK);
	assert_int_equal((uintmax_t)mycelWireReaderRemaining(&r), (uintmax_t)10U);
	assert_int_equal((uintmax_t)mycelWireReaderRemaining(nullptr), (uintmax_t)0U);
}

static void testWireIntegersBigEndianRoundtrip(void** state) {
	(void)state;

	uint8_t buf[15] = { 0 };
	const uint8_t expected_wire[15] = {
		0xABU,
		0x12U, 0x34U,
		0x56U, 0x78U, 0x9AU, 0xBCU,
		0x01U, 0x02U, 0x03U, 0x04U, 0x05U, 0x06U, 0x07U, 0x08U
	};
	MycelWireWriter w;
	MycelWireReader r;
	uint8_t out_u8 = 0U;
	uint16_t out_u16 = 0U;
	uint32_t out_u32 = 0U;
	uint64_t out_u64 = 0U;

	assert_int_equal((int)mycelWireWriterInit(&w, buf, sizeof(buf)), (int)MYCEL_WIRE_OK);
	assert_int_equal((int)mycelWireWriteU8(&w, 0xABU), (int)MYCEL_WIRE_OK);
	assert_int_equal((int)mycelWireWriteU16(&w, 0x1234U), (int)MYCEL_WIRE_OK);
	assert_int_equal((int)mycelWireWriteU32(&w, 0x56789ABCU), (int)MYCEL_WIRE_OK);
	assert_int_equal((int)mycelWireWriteU64(&w, 0x0102030405060708ULL), (int)MYCEL_WIRE_OK);
	assert_int_equal((uintmax_t)mycelWireWriterLen(&w), (uintmax_t)15U);
	assert_memory_equal(buf, expected_wire, sizeof(expected_wire));

	assert_int_equal((int)mycelWireReaderInit(&r, buf, sizeof(buf)), (int)MYCEL_WIRE_OK);
	assert_int_equal((int)mycelWireReadU8(&r, &out_u8), (int)MYCEL_WIRE_OK);
	assert_int_equal((int)mycelWireReadU16(&r, &out_u16), (int)MYCEL_WIRE_OK);
	assert_int_equal((int)mycelWireReadU32(&r, &out_u32), (int)MYCEL_WIRE_OK);
	assert_int_equal((int)mycelWireReadU64(&r, &out_u64), (int)MYCEL_WIRE_OK);
	assert_int_equal((uintmax_t)out_u8, (uintmax_t)0xABU);
	assert_int_equal((uintmax_t)out_u16, (uintmax_t)0x1234U);
	assert_int_equal((uintmax_t)out_u32, (uintmax_t)0x56789ABCU);
	assert_int_equal((uintmax_t)out_u64, (uintmax_t)0x0102030405060708ULL);
	assert_int_equal((uintmax_t)mycelWireReaderRemaining(&r), (uintmax_t)0U);
}

static void testWireOverflowAndAtomicity(void** state) {
	(void)state;

	uint8_t buf[5] = { 0 };
	const uint8_t payload[4] = { 0x10U, 0x20U, 0x30U, 0x40U };
	MycelWireWriter w;

	assert_int_equal((int)mycelWireWriterInit(&w, buf, sizeof(buf)), (int)MYCEL_WIRE_OK);
	assert_int_equal((int)mycelWireWriteU64(&w, 1ULL), (int)MYCEL_WIRE_ERR_OVERFLOW);
	assert_int_equal((uintmax_t)mycelWireWriterLen(&w), (uintmax_t)0U);

	assert_int_equal((int)mycelWireWriteVarBytes(&w, payload, 4U), (int)MYCEL_WIRE_ERR_OVERFLOW);
	assert_int_equal((uintmax_t)mycelWireWriterLen(&w), (uintmax_t)0U);

	assert_int_equal((int)mycelWireWriteU32(&w, 0xAABBCCDDU), (int)MYCEL_WIRE_OK);
	assert_int_equal((int)mycelWireWriteU16(&w, 0x1122U), (int)MYCEL_WIRE_ERR_OVERFLOW);
	assert_int_equal((uintmax_t)mycelWireWriterLen(&w), (uintmax_t)4U);
	assert_int_equal((int)mycelWireWriteU8(&w, 0xEEU), (int)MYCEL_WIRE_OK);
	assert_int_equal((int)mycelWireWriteU8(&w, 0xFFU), (int)MYCEL_WIRE_ERR_OVERFLOW);
}

static void testWireUnderflowAndNullGuards(void** state) {
	(void)state;

	const uint8_t buf[3] = { 0x01U, 0x02U, 0x03U };
	MycelWireReader r;
	uint8_t u8_val = 0U;
	uint16_t u16_val = 0U;
	uint32_t u32_val = 0U;
	uint64_t u64_val = 0U;

	assert_int_equal((int)mycelWireReaderInit(&r, buf, sizeof(buf)), (int)MYCEL_WIRE_OK);
	assert_int_equal((int)mycelWireReadU16(&r, nullptr), (int)MYCEL_WIRE_ERR_NULL);
	assert_int_equal((int)mycelWireReadU32(&r, nullptr), (int)MYCEL_WIRE_ERR_NULL);
	assert_int_equal((int)mycelWireReadU64(&r, nullptr), (int)MYCEL_WIRE_ERR_NULL);
	assert_int_equal((uintmax_t)mycelWireReaderRemaining(&r), (uintmax_t)3U);

	assert_int_equal((int)mycelWireReadU32(&r, &u32_val), (int)MYCEL_WIRE_ERR_UNDERFLOW);
	assert_int_equal((int)mycelWireReadU64(&r, &u64_val), (int)MYCEL_WIRE_ERR_UNDERFLOW);
	assert_int_equal((int)mycelWireReadU16(&r, &u16_val), (int)MYCEL_WIRE_OK);
	assert_int_equal((int)mycelWireReadU16(&r, &u16_val), (int)MYCEL_WIRE_ERR_UNDERFLOW);
	assert_int_equal((int)mycelWireReadU8(&r, &u8_val), (int)MYCEL_WIRE_OK);
	assert_int_equal((int)mycelWireReadU8(&r, &u8_val), (int)MYCEL_WIRE_ERR_UNDERFLOW);
}

static void testWireBytesSliceAndVarBytes(void** state) {
	(void)state;

	uint8_t buf[32] = { 0 };
	const uint8_t fixed_in[4] = { 0xDEU, 0xADU, 0xBEU, 0xEFU };
	const uint8_t var_in[5] = { 'm', 'y', 'c', 'e', 'l' };
	uint8_t fixed_out[4] = { 0 };
	const uint8_t* slice_ptr = nullptr;
	const uint8_t* var_ptr = nullptr;
	uint16_t var_len = 0U;
	MycelWireWriter w;
	MycelWireReader r;

	assert_int_equal((int)mycelWireWriterInit(&w, buf, sizeof(buf)), (int)MYCEL_WIRE_OK);
	assert_int_equal((int)mycelWireWriteBytes(&w, nullptr, 1U), (int)MYCEL_WIRE_ERR_NULL);
	assert_int_equal((int)mycelWireWriteBytes(&w, nullptr, 0U), (int)MYCEL_WIRE_OK);
	assert_int_equal((int)mycelWireWriteBytes(&w, fixed_in, sizeof(fixed_in)), (int)MYCEL_WIRE_OK);
	assert_int_equal((int)mycelWireWriteVarBytes(&w, nullptr, 0U), (int)MYCEL_WIRE_OK);
	assert_int_equal((int)mycelWireWriteVarBytes(&w, var_in, (uint16_t)sizeof(var_in)), (int)MYCEL_WIRE_OK);
	assert_int_equal((uintmax_t)mycelWireWriterLen(&w), (uintmax_t)13U);

	assert_int_equal((int)mycelWireReaderInit(&r, buf, mycelWireWriterLen(&w)), (int)MYCEL_WIRE_OK);
	assert_int_equal((int)mycelWireReadBytes(&r, nullptr, 1U), (int)MYCEL_WIRE_ERR_NULL);
	assert_int_equal((int)mycelWireReadBytes(&r, nullptr, 0U), (int)MYCEL_WIRE_OK);
	assert_int_equal((int)mycelWireReadBytes(&r, fixed_out, sizeof(fixed_out)), (int)MYCEL_WIRE_OK);
	assert_memory_equal(fixed_out, fixed_in, sizeof(fixed_in));

	assert_int_equal((int)mycelWireReadVarSlice(&r, &slice_ptr, &var_len), (int)MYCEL_WIRE_OK);
	assert_int_equal((uintmax_t)var_len, (uintmax_t)0U);

	assert_int_equal((int)mycelWireReadVarSlice(&r, &var_ptr, &var_len), (int)MYCEL_WIRE_OK);
	assert_int_equal((uintmax_t)var_len, (uintmax_t)5U);
	assert_ptr_equal(var_ptr, &buf[8]);
	assert_memory_equal(var_ptr, var_in, sizeof(var_in));
	assert_int_equal((uintmax_t)mycelWireReaderRemaining(&r), (uintmax_t)0U);
}

#pragma endregion

int main(void) {
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(testWireInitAndInspection),
		cmocka_unit_test(testWireIntegersBigEndianRoundtrip),
		cmocka_unit_test(testWireOverflowAndAtomicity),
		cmocka_unit_test(testWireUnderflowAndNullGuards),
		cmocka_unit_test(testWireBytesSliceAndVarBytes),
	};

	return cmocka_run_group_tests(tests, nullptr, nullptr);
}