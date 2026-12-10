/*
 * usb_10g_decomp.h — Boot image extractor (Android boot v0-v4 / raw Image),
 * RFC 1951/1952 gzip/deflate inflate, LZ4 frame & legacy decompressors,
 * SHA-1 (for .note.gnu.build-id), and atomic file write helper.
 */
#ifndef USB_10G_DECOMP_H
#define USB_10G_DECOMP_H

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static inline uint16_t rd_le16(const uint8_t *p)
{
	return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static inline uint32_t rd_le32(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
	       ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline int32_t rd_le32s(const uint8_t *p)
{
	return (int32_t)rd_le32(p);
}

static inline uint64_t rd_le64(const uint8_t *p)
{
	return (uint64_t)rd_le32(p) | ((uint64_t)rd_le32(p + 4) << 32);
}

static inline uint32_t rd_be32(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static inline void wr_le16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)(v & 0xffU);
	p[1] = (uint8_t)((v >> 8) & 0xffU);
}

static inline void wr_le32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v & 0xffU);
	p[1] = (uint8_t)((v >> 8) & 0xffU);
	p[2] = (uint8_t)((v >> 16) & 0xffU);
	p[3] = (uint8_t)((v >> 24) & 0xffU);
}

static inline void wr_le64(uint8_t *p, uint64_t v)
{
	wr_le32(p, (uint32_t)(v & 0xffffffffULL));
	wr_le32(p + 4, (uint32_t)(v >> 32));
}

static inline void wr_be32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)((v >> 24) & 0xffU);
	p[1] = (uint8_t)((v >> 16) & 0xffU);
	p[2] = (uint8_t)((v >> 8) & 0xffU);
	p[3] = (uint8_t)(v & 0xffU);
}

/* -------------------- Minimal SHA-1 for ELF GNU Build-ID -------------------- */
struct sha1_ctx {
	uint32_t h[5];
	uint64_t len;
	uint8_t  buf[64];
	size_t   buf_len;
};

static inline uint32_t rol32(uint32_t v, int n)
{
	return (v << n) | (v >> (32 - n));
}

static void sha1_block(struct sha1_ctx *c, const uint8_t blk[64])
{
	uint32_t w[80];
	uint32_t a, b, cc, d, e;
	int i;

	for (i = 0; i < 16; i++)
		w[i] = rd_be32(blk + i * 4);
	for (i = 16; i < 80; i++)
		w[i] = rol32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);

	a = c->h[0]; b = c->h[1]; cc = c->h[2]; d = c->h[3]; e = c->h[4];
	for (i = 0; i < 80; i++) {
		uint32_t f, k, tmp;
		if (i < 20)      { f = (b & cc) | ((~b) & d); k = 0x5a827999U; }
		else if (i < 40) { f = b ^ cc ^ d;            k = 0x6ed9eba1U; }
		else if (i < 60) { f = (b & cc) | (b & d) | (cc & d); k = 0x8f1bbcdcU; }
		else             { f = b ^ cc ^ d;            k = 0xca62c1d6U; }
		tmp = rol32(a, 5) + f + e + k + w[i];
		e = d; d = cc; cc = rol32(b, 30); b = a; a = tmp;
	}
	c->h[0] += a; c->h[1] += b; c->h[2] += cc; c->h[3] += d; c->h[4] += e;
}

static void sha1_init(struct sha1_ctx *c)
{
	c->h[0] = 0x67452301U;
	c->h[1] = 0xefcdab89U;
	c->h[2] = 0x98badcfeU;
	c->h[3] = 0x10325476U;
	c->h[4] = 0xc3d2e1f0U;
	c->len = 0;
	c->buf_len = 0;
}

static void sha1_update(struct sha1_ctx *c, const void *data, size_t n)
{
	const uint8_t *p = (const uint8_t *)data;
	c->len += (uint64_t)n;
	while (n > 0) {
		size_t take = 64 - c->buf_len;
		if (take > n) take = n;
		memcpy(c->buf + c->buf_len, p, take);
		c->buf_len += take;
		p += take;
		n -= take;
		if (c->buf_len == 64) {
			sha1_block(c, c->buf);
			c->buf_len = 0;
		}
	}
}

static void sha1_final(struct sha1_ctx *c, uint8_t out[20])
{
	uint64_t bits = c->len * 8ULL;
	uint8_t pad = 0x80;
	uint8_t zero = 0x00;
	uint8_t len_be[8];
	int i;

	sha1_update(c, &pad, 1);
	while (c->buf_len != 56)
		sha1_update(c, &zero, 1);
	wr_be32(len_be, (uint32_t)(bits >> 32));
	wr_be32(len_be + 4, (uint32_t)(bits & 0xffffffffULL));
	sha1_update(c, len_be, 8);
	for (i = 0; i < 5; i++)
		wr_be32(out + i * 4, c->h[i]);
}

/* -------------------- File I/O & Atomic Write -------------------- */
static int read_exact(int fd, uint8_t *buf, size_t len)
{
	size_t done = 0;
	while (done < len) {
		ssize_t r = read(fd, buf + done, len - done);
		if (r < 0) {
			if (errno == EINTR) continue;
			return -1;
		}
		if (r == 0) return -1;
		done += (size_t)r;
	}
	return 0;
}

static uint8_t *read_whole_file(const char *path, size_t *out_len)
{
	struct stat st;
	int fd = open(path, O_RDONLY);
	uint8_t *buf;
	if (fd < 0) return NULL;
	if (fstat(fd, &st) != 0 || st.st_size < 0 || (uint64_t)st.st_size > 256ULL * 1024 * 1024) {
		close(fd);
		return NULL;
	}
	buf = (uint8_t *)malloc((size_t)st.st_size + 1);
	if (!buf) { close(fd); return NULL; }
	if (st.st_size > 0 && read_exact(fd, buf, (size_t)st.st_size) != 0) {
		free(buf);
		close(fd);
		return NULL;
	}
	buf[st.st_size] = 0;
	close(fd);
	*out_len = (size_t)st.st_size;
	return buf;
}

static int write_file_atomic(const char *path, const uint8_t *data, size_t len, mode_t mode)
{
	char tmp[1024];
	char dir[1024];
	const char *slash;
	int fd, dfd;
	size_t off = 0;
	unsigned int attempt;

	for (attempt = 0; attempt < 64; attempt++) {
		int n = snprintf(tmp, sizeof(tmp), "%s.tmp.%u.%u",
				 path, (unsigned)getpid(), attempt);
		if (n < 0 || (size_t)n >= sizeof(tmp)) return -1;
		fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL, mode);
		if (fd >= 0) break;
		if (errno != EEXIST) return -1;
	}
	if (attempt == 64) return -1;

	while (off < len) {
		ssize_t w = write(fd, data + off, len - off);
		if (w < 0) {
			if (errno == EINTR) continue;
			close(fd);
			unlink(tmp);
			return -1;
		}
		off += (size_t)w;
	}
	if (fchmod(fd, mode) != 0 || fsync(fd) != 0) {
		close(fd);
		unlink(tmp);
		return -1;
	}
	if (close(fd) != 0) {
		unlink(tmp);
		return -1;
	}
	if (rename(tmp, path) != 0) {
		unlink(tmp);
		return -1;
	}

	slash = strrchr(path, '/');
	if (slash && slash != path) {
		size_t dlen = (size_t)(slash - path);
		if (dlen < sizeof(dir)) {
			memcpy(dir, path, dlen);
			dir[dlen] = '\0';
			dfd = open(dir, O_RDONLY);
			if (dfd >= 0) {
				(void)fsync(dfd);
				close(dfd);
			}
		}
	}
	return 0;
}

/* -------------------- Growable Output Buffer & Checksums -------------------- */
#define USB10G_MAX_DECOMP_SIZE (96U * 1024U * 1024U)

struct out_buf {
	uint8_t *data;
	size_t   len;
	size_t   cap;
	int      oom;
};

static int ob_reserve(struct out_buf *ob, size_t add)
{
	if (ob->oom) return -1;
	if (add > USB10G_MAX_DECOMP_SIZE || ob->len > USB10G_MAX_DECOMP_SIZE - add) {
		ob->oom = 1;
		return -1;
	}
	if (ob->len + add <= ob->cap) return 0;
	size_t need = ob->len + add;
	size_t ncap = ob->cap ? ob->cap : 4096U;
	while (ncap < need) {
		if (ncap >= USB10G_MAX_DECOMP_SIZE / 2U) {
			ncap = USB10G_MAX_DECOMP_SIZE;
			break;
		}
		ncap *= 2U;
	}
	uint8_t *nd = (uint8_t *)realloc(ob->data, ncap);
	if (!nd) {
		ob->oom = 1;
		return -1;
	}
	ob->data = nd;
	ob->cap = ncap;
	return 0;
}

static int ob_push_byte(struct out_buf *ob, uint8_t b)
{
	if (ob_reserve(ob, 1) != 0) return -1;
	ob->data[ob->len++] = b;
	return 0;
}

static int ob_push_mem(struct out_buf *ob, const uint8_t *src, size_t n)
{
	if (n == 0) return ob->oom ? -1 : 0;
	if (ob_reserve(ob, n) != 0) return -1;
	memcpy(ob->data + ob->len, src, n);
	ob->len += n;
	return 0;
}

static int ob_pad_to(struct out_buf *ob, size_t target)
{
	if (ob->oom) return -1;
	if (target <= ob->len) return 0;
	size_t pad = target - ob->len;
	if (ob_reserve(ob, pad) != 0) return -1;
	memset(ob->data + ob->len, 0, pad);
	ob->len += pad;
	return 0;
}

static uint32_t crc32_ieee(const uint8_t *data, size_t len)
{
	uint32_t crc = 0xffffffffU;
	for (size_t i = 0; i < len; i++) {
		crc ^= (uint32_t)data[i];
		for (int b = 0; b < 8; b++) {
			uint32_t mask = -(crc & 1U);
			crc = (crc >> 1) ^ (0xedb88320U & mask);
		}
	}
	return ~crc;
}

static uint32_t xxh32(const uint8_t *data, size_t len, uint32_t seed)
{
	static const uint32_t P1 = 0x9e3779b1U;
	static const uint32_t P2 = 0x85ebca77U;
	static const uint32_t P3 = 0xc2b2ae3dU;
	static const uint32_t P4 = 0x27d4eb2fU;
	static const uint32_t P5 = 0x165667b1U;
	size_t p = 0;
	uint32_t h;

	if (len >= 16) {
		uint32_t v1 = seed + P1 + P2;
		uint32_t v2 = seed + P2;
		uint32_t v3 = seed;
		uint32_t v4 = seed - P1;
		while (p + 16 <= len) {
			v1 = rol32(v1 + rd_le32(data + p + 0) * P2, 13) * P1;
			v2 = rol32(v2 + rd_le32(data + p + 4) * P2, 13) * P1;
			v3 = rol32(v3 + rd_le32(data + p + 8) * P2, 13) * P1;
			v4 = rol32(v4 + rd_le32(data + p + 12) * P2, 13) * P1;
			p += 16;
		}
		h = rol32(v1, 1) + rol32(v2, 7) + rol32(v3, 12) + rol32(v4, 18);
	} else {
		h = seed + P5;
	}
	h += (uint32_t)len;
	while (p + 4 <= len) {
		h = rol32(h + rd_le32(data + p) * P3, 17) * P4;
		p += 4;
	}
	while (p < len) {
		h = rol32(h + (uint32_t)data[p] * P5, 11) * P1;
		p++;
	}
	h ^= h >> 15;
	h *= P2;
	h ^= h >> 13;
	h *= P3;
	h ^= h >> 16;
	return h;
}

/* -------------------- RFC 1951 Inflate + RFC 1952 Gzip -------------------- */
struct bit_reader {
	const uint8_t *in;
	size_t         len;
	size_t         pos;
	uint64_t       bitbuf;
	int            bitcnt;
};

static int br_fill(struct bit_reader *br, int need)
{
	while (br->bitcnt < need) {
		if (br->pos >= br->len) return -1;
		br->bitbuf |= ((uint64_t)br->in[br->pos++]) << br->bitcnt;
		br->bitcnt += 8;
	}
	return 0;
}

static int br_bits(struct bit_reader *br, int n, uint32_t *out)
{
	if (n == 0) { *out = 0; return 0; }
	if (br_fill(br, n) != 0) return -1;
	*out = (uint32_t)(br->bitbuf & ((1ULL << n) - 1ULL));
	br->bitbuf >>= n;
	br->bitcnt -= n;
	return 0;
}

struct huff_tbl {
	uint16_t count[16];
	uint16_t sym[288];
};

static int huff_build(struct huff_tbl *t, const uint8_t *lens, int n)
{
	uint16_t offs[16];
	int i;
	uint32_t left = 1U;

	memset(t->count, 0, sizeof(t->count));
	for (i = 0; i < n; i++) {
		if (lens[i] > 15) return -1;
		t->count[lens[i]]++;
	}
	if (t->count[0] == n) return 0;
	for (i = 1; i <= 15; i++) {
		left <<= 1;
		if (left < (uint32_t)t->count[i]) return -1;
		left -= (uint32_t)t->count[i];
	}
	offs[1] = 0;
	for (i = 1; i < 15; i++)
		offs[i + 1] = (uint16_t)(offs[i] + t->count[i]);
	for (i = 0; i < n; i++) {
		if (lens[i] != 0)
			t->sym[offs[lens[i]]++] = (uint16_t)i;
	}
	return 0;
}

static int huff_decode(struct bit_reader *br, const struct huff_tbl *t, int *out_sym)
{
	uint32_t code = 0, first = 0, index = 0;
	int len;
	for (len = 1; len <= 15; len++) {
		uint32_t bit, cnt;
		if (br_bits(br, 1, &bit) != 0) return -1;
		code |= bit;
		cnt = t->count[len];
		if (code - first < cnt) {
			*out_sym = t->sym[index + (code - first)];
			return 0;
		}
		index += cnt;
		first = (first + cnt) << 1;
		code <<= 1;
	}
	return -1;
}

static int inflate_codes(struct bit_reader *br, const struct huff_tbl *lt,
			 const struct huff_tbl *dt, struct out_buf *ob)
{
	static const uint16_t lbase[29] = {
		3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,
		35,43,51,59,67,83,99,115,131,163,195,227,258
	};
	static const uint8_t lextra[29] = {
		0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,
		3,3,3,3,4,4,4,4,5,5,5,5,0
	};
	static const uint16_t dbase[30] = {
		1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,
		257,385,513,769,1025,1537,2049,3073,4097,6145,8193,12289,16385,24577
	};
	static const uint8_t dextra[30] = {
		0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,
		7,7,8,8,9,9,10,10,11,11,12,12,13,13
	};

	for (;;) {
		int sym;
		if (huff_decode(br, lt, &sym) != 0) return -1;
		if (sym < 256) {
			if (ob_push_byte(ob, (uint8_t)sym) != 0) return -1;
		} else if (sym == 256) {
			return 0;
		} else {
			uint32_t ex, length, dist;
			int dsym;
			sym -= 257;
			if (sym < 0 || sym >= 29) return -1;
			if (br_bits(br, lextra[sym], &ex) != 0) return -1;
			length = lbase[sym] + ex;
			if (huff_decode(br, dt, &dsym) != 0) return -1;
			if (dsym < 0 || dsym >= 30) return -1;
			if (br_bits(br, dextra[dsym], &ex) != 0) return -1;
			dist = dbase[dsym] + ex;
			if (dist == 0 || dist > ob->len) return -1;
			if (ob_reserve(ob, length) != 0) return -1;
			while (length--) {
				uint8_t b = ob->data[ob->len - dist];
				ob->data[ob->len++] = b;
			}
		}
	}
}

static int gunzip_buffer(const uint8_t *in, size_t in_len, uint8_t **out_buf, size_t *out_len)
{
	size_t pos = 10;
	uint8_t flg;
	struct bit_reader br;
	struct out_buf ob = {NULL, 0, 0, 0};

	if (in_len < 18 || in[0] != 0x1f || in[1] != 0x8b || in[2] != 0x08)
		return -1;
	flg = in[3];
	if (flg & 0x04) { /* FEXTRA */
		uint16_t xlen;
		if (in_len - pos < 2) return -1;
		xlen = rd_le16(in + pos);
		pos += 2;
		if (in_len - pos < xlen) return -1;
		pos += xlen;
	}
	if (flg & 0x08) { /* FNAME */
		const void *z = memchr(in + pos, 0, in_len - pos);
		if (!z) return -1;
		pos = (size_t)((const uint8_t *)z - in) + 1;
	}
	if (flg & 0x10) { /* FCOMMENT */
		const void *z = memchr(in + pos, 0, in_len - pos);
		if (!z) return -1;
		pos = (size_t)((const uint8_t *)z - in) + 1;
	}
	if (flg & 0x02) { /* FHCRC */
		if (in_len - pos < 2) return -1;
		pos += 2;
	}
	if (in_len - pos < 8) return -1;

	br.in = in + pos;
	br.len = in_len - pos;
	br.pos = 0;
	br.bitbuf = 0;
	br.bitcnt = 0;

	for (;;) {
		uint32_t bfinal, btype;
		if (br_bits(&br, 1, &bfinal) != 0 || br_bits(&br, 2, &btype) != 0)
			goto fail;
		if (btype == 0) {
			uint16_t slen, nlen;
			size_t unread;
			/* Align to byte boundary without discarding buffered whole bytes */
			unread = (size_t)(br.bitcnt >> 3);
			if (unread > br.pos) goto fail;
			br.pos -= unread;
			br.bitbuf = 0;
			br.bitcnt = 0;
			if (br.len - br.pos < 4) goto fail;
			slen = rd_le16(br.in + br.pos);
			nlen = rd_le16(br.in + br.pos + 2);
			br.pos += 4;
			if ((uint16_t)(slen ^ 0xffffU) != nlen || br.len - br.pos < slen)
				goto fail;
			if (ob_push_mem(&ob, br.in + br.pos, slen) != 0) goto fail;
			br.pos += slen;
		} else if (btype == 1) {
			uint8_t ll[288], dl[30];
			struct huff_tbl lt, dt;
			int i;
			for (i = 0; i <= 143; i++) ll[i] = 8;
			for (; i <= 255; i++) ll[i] = 9;
			for (; i <= 279; i++) ll[i] = 7;
			for (; i <= 287; i++) ll[i] = 8;
			for (i = 0; i < 30; i++) dl[i] = 5;
			if (huff_build(&lt, ll, 288) != 0 || huff_build(&dt, dl, 30) != 0)
				goto fail;
			if (inflate_codes(&br, &lt, &dt, &ob) != 0) goto fail;
		} else if (btype == 2) {
			static const uint8_t order[19] = {
				16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15
			};
			uint32_t hlit, hdist, hclen, i;
			uint8_t cl[19], lens[288 + 32];
			struct huff_tbl ct, lt, dt;
			if (br_bits(&br, 5, &hlit) != 0 ||
			    br_bits(&br, 5, &hdist) != 0 ||
			    br_bits(&br, 4, &hclen) != 0)
				goto fail;
			hlit += 257; hdist += 1; hclen += 4;
			if (hlit > 286 || hdist > 30) goto fail;
			memset(cl, 0, sizeof(cl));
			for (i = 0; i < hclen; i++) {
				uint32_t v;
				if (br_bits(&br, 3, &v) != 0) goto fail;
				cl[order[i]] = (uint8_t)v;
			}
			if (huff_build(&ct, cl, 19) != 0) goto fail;
			i = 0;
			while (i < hlit + hdist) {
				int sym;
				uint32_t rep = 0, ex;
				uint8_t val = 0;
				if (huff_decode(&br, &ct, &sym) != 0) goto fail;
				if (sym < 16) {
					lens[i++] = (uint8_t)sym;
					continue;
				} else if (sym == 16) {
					if (i == 0 || br_bits(&br, 2, &ex) != 0) goto fail;
					val = lens[i - 1];
					rep = 3 + ex;
				} else if (sym == 17) {
					if (br_bits(&br, 3, &ex) != 0) goto fail;
					val = 0;
					rep = 3 + ex;
				} else if (sym == 18) {
					if (br_bits(&br, 7, &ex) != 0) goto fail;
					val = 0;
					rep = 11 + ex;
				} else {
					goto fail;
				}
				if (i + rep > hlit + hdist) goto fail;
				while (rep--) lens[i++] = val;
			}
			if (huff_build(&lt, lens, (int)hlit) != 0 ||
			    huff_build(&dt, lens + hlit, (int)hdist) != 0)
				goto fail;
			if (inflate_codes(&br, &lt, &dt, &ob) != 0) goto fail;
		} else {
			goto fail;
		}
		if (bfinal) break;
	}

	/* Validate mandatory RFC 1952 8-byte trailer: CRC32 + ISIZE */
	{
		size_t unread = (size_t)(br.bitcnt >> 3);
		size_t tpos;
		uint32_t exp_crc, exp_isize, got_crc;
		if (unread > br.pos) goto fail;
		tpos = br.pos - unread;
		if (tpos > br.len || br.len - tpos < 8) goto fail;
		exp_crc = rd_le32(br.in + tpos);
		exp_isize = rd_le32(br.in + tpos + 4);
		got_crc = crc32_ieee(ob.data, ob.len);
		if (got_crc != exp_crc || (uint32_t)ob.len != exp_isize) goto fail;
	}

	*out_buf = ob.data;
	*out_len = ob.len;
	return 0;
fail:
	free(ob.data);
	return -1;
}

/* -------------------- LZ4 Block / Frame / Legacy Decompressor -------------------- */
static int lz4_decompress_block(const uint8_t *src, size_t src_len, struct out_buf *ob)
{
	size_t p = 0;
	while (p < src_len) {
		uint8_t tok = src[p++];
		size_t lit_len = (size_t)(tok >> 4);
		size_t match_len = (size_t)(tok & 0x0fU);
		uint16_t off;

		if (lit_len == 15) {
			uint8_t b;
			do {
				if (p >= src_len) return -1;
				b = src[p++];
				if (lit_len > USB10G_MAX_DECOMP_SIZE - b) return -1;
				lit_len += b;
			} while (b == 255);
		}
		if (lit_len > src_len - p) return -1;
		if (lit_len > 0) {
			if (ob_push_mem(ob, src + p, lit_len) != 0) return -1;
			p += lit_len;
		}
		if (p >= src_len) break;
		if (src_len - p < 2) return -1;
		off = rd_le16(src + p);
		p += 2;
		if (off == 0 || off > ob->len) return -1;
		if (match_len == 15) {
			uint8_t b;
			do {
				if (p >= src_len) return -1;
				b = src[p++];
				if (match_len > USB10G_MAX_DECOMP_SIZE - b) return -1;
				match_len += b;
			} while (b == 255);
		}
		if (match_len > USB10G_MAX_DECOMP_SIZE - 4) return -1;
		match_len += 4;
		if (ob_reserve(ob, match_len) != 0) return -1;
		while (match_len--) {
			uint8_t b = ob->data[ob->len - off];
			ob->data[ob->len++] = b;
		}
	}
	return 0;
}

static int lz4_decompress_buffer(const uint8_t *in, size_t in_len,
				 uint8_t **out_buf, size_t *out_len)
{
	struct out_buf ob = {NULL, 0, 0, 0};
	uint32_t magic;
	size_t p = 0;

	if (in_len < 8) return -1;
	magic = rd_le32(in);

	if (magic == 0x184d2204U) {
		/* Standard LZ4 Frame format */
		uint8_t flg, has_bchk, has_csize, has_dict, has_cchk, hc, got_hc;
		uint64_t exp_csize = 0;
		size_t hdr_end;
		int saw_endmark = 0;

		p = 4;
		if (in_len - p < 3) goto fail;
		flg = in[p++];
		(void)in[p++]; /* BD */
		if (((flg >> 6) & 3U) != 1U || (flg & 0x02U) != 0U) goto fail;
		has_bchk  = (flg >> 4) & 1U;
		has_csize = (flg >> 3) & 1U;
		has_cchk  = (flg >> 2) & 1U;
		has_dict  = flg & 1U;
		if (has_csize) {
			if (in_len - p < 8) goto fail;
			exp_csize = rd_le64(in + p);
			if (exp_csize > USB10G_MAX_DECOMP_SIZE) goto fail;
			p += 8;
		}
		if (has_dict) {
			if (in_len - p < 4) goto fail;
			p += 4;
		}
		hdr_end = p;
		if (in_len - p < 1) goto fail;
		hc = in[p++];
		got_hc = (uint8_t)((xxh32(in + 4, hdr_end - 4, 0U) >> 8) & 0xffU);
		if (got_hc != hc) goto fail;

		while (in_len - p >= 4) {
			uint32_t bsz = rd_le32(in + p);
			uint32_t uncomp = (bsz >> 31) & 1U;
			uint32_t sz = bsz & 0x7fffffffU;
			const uint8_t *blk;
			p += 4;
			if (bsz == 0U) {
				saw_endmark = 1;
				break;
			}
			if (sz == 0U || sz > in_len - p) goto fail;
			blk = in + p;
			if (uncomp) {
				if (ob_push_mem(&ob, blk, sz) != 0) goto fail;
			} else {
				if (lz4_decompress_block(blk, sz, &ob) != 0) goto fail;
			}
			p += sz;
			if (has_bchk) {
				uint32_t exp_bchk;
				if (in_len - p < 4) goto fail;
				exp_bchk = rd_le32(in + p);
				if (xxh32(blk, sz, 0U) != exp_bchk) goto fail;
				p += 4;
			}
		}
		if (!saw_endmark) goto fail;
		if (has_csize && (uint64_t)ob.len != exp_csize) goto fail;
		if (has_cchk) {
			uint32_t exp_cchk;
			if (in_len - p < 4) goto fail;
			exp_cchk = rd_le32(in + p);
			if (xxh32(ob.data, ob.len, 0U) != exp_cchk) goto fail;
			p += 4;
		}
		*out_buf = ob.data;
		*out_len = ob.len;
		return 0;
	} else if (magic == 0x184c2102U) {
		/* LZ4 Legacy format (Linux kernel lz4c -l) */
		p = 4;
		while (p < in_len) {
			uint32_t bsz;
			if (in_len - p < 4) goto fail;
			bsz = rd_le32(in + p);
			p += 4;
			if (bsz == 0U) {
				/* Accept trailing zero padding only */
				while (p < in_len) {
					if (in[p] != 0) goto fail;
					p++;
				}
				break;
			}
			if (bsz == 0x184c2102U) continue;
			if (bsz > 16U * 1024U * 1024U || bsz > in_len - p) goto fail;
			if (lz4_decompress_block(in + p, bsz, &ob) != 0) goto fail;
			p += bsz;
		}
		if (ob.len == 0) goto fail;
		*out_buf = ob.data;
		*out_len = ob.len;
		return 0;
	}

fail:
	free(ob.data);
	return -1;
}

/* -------------------- Load ARM64 Kernel Image from boot.img or raw Image -------------------- */
static int is_arm64_image(const uint8_t *buf, size_t len)
{
	return len >= 0x40 && rd_le32(buf + 0x38) == 0x644d5241U; /* "ARMd" */
}

static int load_kernel_image(const char *path, uint8_t **out_img, size_t *out_len)
{
	int fd = open(path, O_RDONLY);
	uint8_t hdr[4096];
	uint8_t *payload = NULL;
	size_t payload_len = 0;

	if (fd < 0) {
		fprintf(stderr, "error: cannot open boot/Image '%s': %s\n", path, strerror(errno));
		return -1;
	}

	if (read_exact(fd, hdr, sizeof(hdr)) != 0) {
		fprintf(stderr, "error: '%s' too small (<4096 bytes)\n", path);
		close(fd);
		return -1;
	}

	if (memcmp(hdr, "ANDROID!", 8) == 0) {
		uint32_t ksize = rd_le32(hdr + 8);
		uint32_t hdr_ver = rd_le32(hdr + 40);
		uint32_t page_sz = (hdr_ver >= 3U) ? 4096U : rd_le32(hdr + 36);

		if (page_sz == 0 || (page_sz & (page_sz - 1U)) != 0 || page_sz > 65536U ||
		    ksize < 0x1000 || ksize > 128U * 1024U * 1024U) {
			fprintf(stderr, "error: invalid Android boot header (ver=%u page=%u ksize=%u)\n",
				hdr_ver, page_sz, ksize);
			close(fd);
			return -1;
		}
		if (lseek(fd, (off_t)page_sz, SEEK_SET) != (off_t)page_sz) {
			fprintf(stderr, "error: lseek to page %u failed in '%s'\n", page_sz, path);
			close(fd);
			return -1;
		}
		payload = (uint8_t *)malloc(ksize);
		if (!payload) { close(fd); return -1; }
		if (read_exact(fd, payload, ksize) != 0) {
			fprintf(stderr, "error: short read of %uB kernel from '%s'\n", ksize, path);
			free(payload);
			close(fd);
			return -1;
		}
		payload_len = ksize;
		close(fd);
	} else {
		close(fd);
		payload = read_whole_file(path, &payload_len);
		if (!payload) {
			fprintf(stderr, "error: failed to read raw Image '%s'\n", path);
			return -1;
		}
	}

	if (is_arm64_image(payload, payload_len)) {
		*out_img = payload;
		*out_len = payload_len;
		return 0;
	}

	/* Try gzip */
	if (payload_len > 18 && payload[0] == 0x1f && payload[1] == 0x8b && payload[2] == 0x08) {
		uint8_t *dec = NULL;
		size_t dec_len = 0;
		if (gunzip_buffer(payload, payload_len, &dec, &dec_len) == 0 &&
		    is_arm64_image(dec, dec_len)) {
			free(payload);
			*out_img = dec;
			*out_len = dec_len;
			return 0;
		}
		free(dec);
	}

	/* Try LZ4 frame or legacy */
	if (payload_len > 8) {
		uint32_t m = rd_le32(payload);
		if (m == 0x184d2204U || m == 0x184c2102U) {
			uint8_t *dec = NULL;
			size_t dec_len = 0;
			if (lz4_decompress_buffer(payload, payload_len, &dec, &dec_len) == 0 &&
			    is_arm64_image(dec, dec_len)) {
				free(payload);
				*out_img = dec;
				*out_len = dec_len;
				return 0;
			}
			free(dec);
		}
	}

	fprintf(stderr, "error: payload in '%s' is not a recognized ARM64 Image (raw/gzip/lz4)\n", path);
	free(payload);
	return -1;
}

#endif /* USB_10G_DECOMP_H */
