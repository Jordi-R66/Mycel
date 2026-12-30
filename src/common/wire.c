#include "common/wire.h"
#include <endian.h>
#include <string.h>

#pragma region Internal helpers

static inline MycelWireErr writeFixed(MycelWireWriterPtr w, const void* data, size_t size) {
	MycelWireErr output = MYCEL_WIRE_ERR_NULL;

	if ((w != nullptr) && (data != nullptr)) {
		output = MYCEL_WIRE_ERR_OVERFLOW;

		if ((w->cap >= w->offset) && ((w->cap - w->offset) >= size)) {
			memcpy(&(w->buf[w->offset]), data, size);
			w->offset += size;
			output = MYCEL_WIRE_OK;
		}
	}

	return output;
}

static inline MycelWireErr readFixed(MycelWireReaderPtr r, void* out, size_t size) {
	MycelWireErr output = MYCEL_WIRE_ERR_NULL;

	if ((r != nullptr) && (out != nullptr)) {
		output = MYCEL_WIRE_ERR_UNDERFLOW;

		if ((r->len >= r->offset) && ((r->len - r->offset) >= size)) {
			memcpy(out, &(r->buf[r->offset]), size);
			r->offset += size;
			output = MYCEL_WIRE_OK;
		}
	}

	return output;
}

#pragma endregion

#pragma region Cursor Init and Inspection functions

MycelWireErr mycelWireWriterInit(MycelWireWriterPtr w, uint8_t* buf, size_t cap) {
	MycelWireErr output = MYCEL_WIRE_ERR_NULL;

	if ((w != nullptr) && (buf != nullptr)) {
		w->buf = buf;
		w->cap = cap;
		w->offset = 0;
		output = MYCEL_WIRE_OK;
	}

	return output;
}

MycelWireErr mycelWireReaderInit(MycelWireReaderPtr r, const uint8_t* buf, size_t len) {
	MycelWireErr output = MYCEL_WIRE_ERR_NULL;

	if ((r != nullptr) && (buf != nullptr)) {
		r->buf = buf;
		r->len = len;
		r->offset = 0;
		output = MYCEL_WIRE_OK;
	}

	return output;
}

size_t mycelWireWriterLen(const MycelWireWriter* w) {
	size_t output = 0;

	if (w != nullptr) {
		output = w->offset;
	}

	return output;
}

size_t mycelWireReaderRemaining(const MycelWireReader* r) {
	size_t output = 0;

	if ((r != nullptr) && (r->len >= r->offset)) {
		output = r->len - r->offset;
	}

	return output;
}

MycelWireErr mycelWireReaderSkip(MycelWireReaderPtr r, size_t count) {
	MycelWireErr output = MYCEL_WIRE_ERR_NULL;

	if (r != nullptr) {
		output = MYCEL_WIRE_ERR_UNDERFLOW;

		if ((r->len >= r->offset) && ((r->len - r->offset) >= count)) {
			r->offset += count;
			output = MYCEL_WIRE_OK;
		}
	}

	return output;
}

#pragma endregion

#pragma region Serialization primitives

MycelWireErr mycelWireWriteU8(MycelWireWriterPtr w, uint8_t val) {
	return writeFixed(w, &val, sizeof(val));
}

MycelWireErr mycelWireWriteU16(MycelWireWriterPtr w, uint16_t val) {
	val = htobe16(val);
	return writeFixed(w, &val, sizeof(val));
}

MycelWireErr mycelWireWriteU32(MycelWireWriterPtr w, uint32_t val) {
	val = htobe32(val);
	return writeFixed(w, &val, sizeof(val));
}

MycelWireErr mycelWireWriteU64(MycelWireWriterPtr w, uint64_t val) {
	val = htobe64(val);
	return writeFixed(w, &val, sizeof(val));
}

MycelWireErr mycelWireWriteBytes(MycelWireWriterPtr w, const uint8_t* src, size_t len) {
	MycelWireErr output = MYCEL_WIRE_ERR_NULL;

	if ((w != nullptr) && ((len == 0) || (src != nullptr))) {
		output = MYCEL_WIRE_ERR_OVERFLOW;

		if ((w->cap >= w->offset) && ((w->cap - w->offset) >= len)) {
			if (len > 0) {
				memcpy(&(w->buf[w->offset]), src, len);
				w->offset += len;
			}

			output = MYCEL_WIRE_OK;
		}
	}

	return output;
}

MycelWireErr mycelWireWriteVarBytes(MycelWireWriterPtr w, const uint8_t* src, uint16_t len) {
	MycelWireErr output = MYCEL_WIRE_ERR_NULL;
	const size_t total = sizeof(uint16_t) + (size_t)len;

	if ((w != nullptr) && ((len == 0) || (src != nullptr))) {
		output = MYCEL_WIRE_ERR_OVERFLOW;

		if ((w->cap >= w->offset) && ((w->cap - w->offset) >= total)) {
			uint16_t encoded_len = htobe16(len);

			memcpy(&(w->buf[w->offset]), &encoded_len, sizeof(encoded_len));
			w->offset += sizeof(encoded_len);

			if (len > 0) {
				memcpy(&(w->buf[w->offset]), src, len);
				w->offset += len;
			}

			output = MYCEL_WIRE_OK;
		}
	}

	return output;
}

#pragma endregion

#pragma region Deserialization primitives

MycelWireErr mycelWireReadU8(MycelWireReaderPtr r, uint8_t* out) {
	return readFixed(r, out, sizeof(*out));
}

MycelWireErr mycelWireReadU16(MycelWireReaderPtr r, uint16_t* out) {
	MycelWireErr output = MYCEL_WIRE_ERR_NULL;

	if (out != nullptr) {
		uint16_t raw = 0;
		output = readFixed(r, &raw, sizeof(raw));

		if (output == MYCEL_WIRE_OK) {
			*out = be16toh(raw);
		}
	}

	return output;
}

MycelWireErr mycelWireReadU32(MycelWireReaderPtr r, uint32_t* out) {
	MycelWireErr output = MYCEL_WIRE_ERR_NULL;

	if (out != nullptr) {
		uint32_t raw = 0;
		output = readFixed(r, &raw, sizeof(raw));

		if (output == MYCEL_WIRE_OK) {
			*out = be32toh(raw);
		}
	}

	return output;
}

MycelWireErr mycelWireReadU64(MycelWireReaderPtr r, uint64_t* out) {
	MycelWireErr output = MYCEL_WIRE_ERR_NULL;

	if (out != nullptr) {
		uint64_t raw = 0;
		output = readFixed(r, &raw, sizeof(raw));

		if (output == MYCEL_WIRE_OK) {
			*out = be64toh(raw);
		}
	}

	return output;
}

MycelWireErr mycelWireReadBytes(MycelWireReaderPtr r, uint8_t* dst, size_t len) {
	MycelWireErr output = MYCEL_WIRE_ERR_NULL;

	if ((r != nullptr) && ((len == 0) || (dst != nullptr))) {
		output = MYCEL_WIRE_ERR_UNDERFLOW;

		if ((r->len >= r->offset) && ((r->len - r->offset) >= len)) {
			if (len > 0) {
				memcpy(dst, &(r->buf[r->offset]), len);
				r->offset += len;
			}

			output = MYCEL_WIRE_OK;
		}
	}

	return output;
}

MycelWireErr mycelWireReadSlice(MycelWireReaderPtr r, const uint8_t** out_ptr, size_t len) {
	MycelWireErr output = MYCEL_WIRE_ERR_NULL;

	if ((r != nullptr) && (out_ptr != nullptr)) {
		output = MYCEL_WIRE_ERR_UNDERFLOW;

		if ((r->len >= r->offset) && ((r->len - r->offset) >= len)) {
			*out_ptr = &(r->buf[r->offset]);
			r->offset += len;
			output = MYCEL_WIRE_OK;
		}
	}

	return output;
}

MycelWireErr mycelWireReadVarSlice(MycelWireReaderPtr r, const uint8_t** out_ptr, uint16_t* out_len) {
	MycelWireErr output = MYCEL_WIRE_ERR_NULL;

	if ((r != nullptr) && (out_ptr != nullptr) && (out_len != nullptr)) {
		output = MYCEL_WIRE_ERR_UNDERFLOW;

		if ((r->len >= r->offset) && ((r->len - r->offset) >= sizeof(uint16_t))) {
			uint16_t raw = 0;

			memcpy(&raw, &(r->buf[r->offset]), sizeof(raw));

			uint16_t slice_len = be16toh(raw);
			const size_t total = sizeof(uint16_t) + (size_t)slice_len;

			if ((r->len - r->offset) >= total) {
				r->offset += sizeof(uint16_t);
				*out_ptr = &(r->buf[r->offset]);
				*out_len = slice_len;
				r->offset += slice_len;
				output = MYCEL_WIRE_OK;
			}
		}
	}

	return output;
}

#pragma endregion