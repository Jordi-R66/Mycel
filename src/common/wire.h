#pragma once

#ifndef MYCEL_COMMON_WIRE_H
#define MYCEL_COMMON_WIRE_H 1

#include <stddef.h>
#include <stdint.h>

#pragma region Types and Structures declarations

typedef enum mycel_wire_err : int8_t {
	MYCEL_WIRE_OK = 0,
	MYCEL_WIRE_ERR_NULL = -1,
	MYCEL_WIRE_ERR_OVERFLOW = -2,
	MYCEL_WIRE_ERR_UNDERFLOW = -3
} MycelWireErr;

typedef struct mycel_wire_writer {
	uint8_t* buf;
	size_t cap;
	size_t offset;
} MycelWireWriter, *MycelWireWriterPtr;

typedef struct mycel_wire_reader {
	const uint8_t* buf;
	size_t len;
	size_t offset;
} MycelWireReader, *MycelWireReaderPtr;

#define MYCEL_WIRE_ERR_SIZE sizeof(MycelWireErr)
#define MYCEL_WIRE_WRITER_SIZE sizeof(MycelWireWriter)
#define MYCEL_WIRE_READER_SIZE sizeof(MycelWireReader)

#pragma endregion

#pragma region Cursor Init and Inspection functions declarations

MycelWireErr mycelWireWriterInit(MycelWireWriterPtr w, uint8_t* buf, size_t cap);
MycelWireErr mycelWireReaderInit(MycelWireReaderPtr r, const uint8_t* buf, size_t len);

size_t mycelWireWriterLen(const MycelWireWriter* w);
size_t mycelWireReaderRemaining(const MycelWireReader* r);
MycelWireErr mycelWireReaderSkip(MycelWireReaderPtr r, size_t count);

#pragma endregion

#pragma region Serialization primitives

MycelWireErr mycelWireWriteU8(MycelWireWriterPtr w, uint8_t val);
MycelWireErr mycelWireWriteU16(MycelWireWriterPtr w, uint16_t val);
MycelWireErr mycelWireWriteU32(MycelWireWriterPtr w, uint32_t val);
MycelWireErr mycelWireWriteU64(MycelWireWriterPtr w, uint64_t val);
MycelWireErr mycelWireWriteBytes(MycelWireWriterPtr w, const uint8_t* src, size_t len);
MycelWireErr mycelWireWriteVarBytes(MycelWireWriterPtr w, const uint8_t* src, uint16_t len);

#pragma endregion

#pragma region Deserialization primitives

MycelWireErr mycelWireReadU8(MycelWireReaderPtr r, uint8_t* out);
MycelWireErr mycelWireReadU16(MycelWireReaderPtr r, uint16_t* out);
MycelWireErr mycelWireReadU32(MycelWireReaderPtr r, uint32_t* out);
MycelWireErr mycelWireReadU64(MycelWireReaderPtr r, uint64_t* out);
MycelWireErr mycelWireReadBytes(MycelWireReaderPtr r, uint8_t* dst, size_t len);
MycelWireErr mycelWireReadSlice(MycelWireReaderPtr r, const uint8_t** out_ptr, size_t len);
MycelWireErr mycelWireReadVarSlice(MycelWireReaderPtr r, const uint8_t** out_ptr, uint16_t* out_len);

#pragma endregion

#endif
