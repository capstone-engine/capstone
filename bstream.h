/* Capstone Disassembly Engine */
/* Minimal endian-aware binary input stream (header-only) */

#ifndef CS_BSTREAM_H
#define CS_BSTREAM_H

#if defined(CAPSTONE_HAS_OSXKERNEL)
#include <libkern/libkern.h>
#else
#include <stddef.h>
#endif

#include "include/capstone/platform.h"

typedef struct cs_bstream {
	const uint8_t *code;
	size_t code_len;
	size_t pos;
	bool big_endian;
} cs_bstream;

static inline bool bs_avail(const cs_bstream *s, size_t nbytes)
{
	return s->pos <= s->code_len && s->code_len - s->pos >= nbytes;
}

static inline uint8_t bs_offset(const cs_bstream *s)
{
	return (uint8_t)s->pos;
}

static inline uint16_t bs_read_raw_16(const cs_bstream *s, const uint8_t *p)
{
	if (s->big_endian)
		return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
	return (uint16_t)(((uint16_t)p[1] << 8) | p[0]);
}

static inline uint32_t bs_read_raw_32(const cs_bstream *s, const uint8_t *p)
{
	if (s->big_endian)
		return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
		       ((uint32_t)p[2] << 8) | p[3];
	return ((uint32_t)p[3] << 24) | ((uint32_t)p[2] << 16) |
	       ((uint32_t)p[1] << 8) | p[0];
}

static inline uint64_t bs_read_raw_64(const cs_bstream *s, const uint8_t *p)
{
	if (s->big_endian)
		return ((uint64_t)p[0] << 56) | ((uint64_t)p[1] << 48) |
		       ((uint64_t)p[2] << 40) | ((uint64_t)p[3] << 32) |
		       ((uint64_t)p[4] << 24) | ((uint64_t)p[5] << 16) |
		       ((uint64_t)p[6] << 8) | p[7];
	return ((uint64_t)p[7] << 56) | ((uint64_t)p[6] << 48) |
	       ((uint64_t)p[5] << 40) | ((uint64_t)p[4] << 32) |
	       ((uint64_t)p[3] << 24) | ((uint64_t)p[2] << 16) |
	       ((uint64_t)p[1] << 8) | p[0];
}

static inline uint8_t bs_peek_u8(const cs_bstream *s)
{
	return s->pos < s->code_len ? s->code[s->pos] : 0;
}

static inline uint16_t bs_peek_u16(const cs_bstream *s)
{
	if (s->pos > s->code_len || s->code_len - s->pos < 2)
		return 0;
	return bs_read_raw_16(s, s->code + s->pos);
}

static inline uint32_t bs_peek_u32(const cs_bstream *s)
{
	if (s->pos > s->code_len || s->code_len - s->pos < 4)
		return 0;
	return bs_read_raw_32(s, s->code + s->pos);
}

static inline uint64_t bs_peek_u64(const cs_bstream *s)
{
	if (s->pos > s->code_len || s->code_len - s->pos < 8)
		return 0;
	return bs_read_raw_64(s, s->code + s->pos);
}

static inline uint8_t bs_read_u8(cs_bstream *s)
{
	uint8_t v = bs_peek_u8(s);
	s->pos += 1;
	return v;
}

static inline uint16_t bs_read_u16(cs_bstream *s)
{
	uint16_t v = bs_peek_u16(s);
	s->pos += 2;
	return v;
}

static inline uint32_t bs_read_u32(cs_bstream *s)
{
	uint32_t v = bs_peek_u32(s);
	s->pos += 4;
	return v;
}

static inline uint64_t bs_read_u64(cs_bstream *s)
{
	uint64_t v = bs_peek_u64(s);
	s->pos += 8;
	return v;
}

static inline bool bs_fetch_unit(const cs_bstream *s, uint8_t byte_offset,
				 uint8_t unit_bits, uint32_t *out)
{
	size_t off = s->pos + byte_offset;
	size_t nbytes = unit_bits / 8u;
	if (off < s->pos || off > s->code_len || s->code_len - off < nbytes)
		return false;
	switch (unit_bits) {
	case 8:
		*out = s->code[off];
		return true;
	case 16:
		*out = bs_read_raw_16(s, s->code + off);
		return true;
	case 32:
		*out = bs_read_raw_32(s, s->code + off);
		return true;
	default:
		return false;
	}
}

#endif
