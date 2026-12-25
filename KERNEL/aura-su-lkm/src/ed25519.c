/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Clean-room, zero-dependency RFC 8032 SHA-512 + strict Ed25519 verifier.
 * Field arithmetic uses 16-limb radix-2^16 representation over GF(2^255 - 19),
 * portable across ARM64/x86_64 kernel space and host C11 builds.
 */
#include "ed25519.h"

#ifdef __KERNEL__
#include <linux/errno.h>
#include <linux/string.h>
#else
#include <errno.h>
#include <string.h>
#endif

typedef int64_t gf[16];

static const u64 SHA512_K[80] = {
	0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
	0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
	0xd807aa98a3030242ULL, 0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
	0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
	0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
	0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
	0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
	0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL, 0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
	0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
	0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
	0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
	0xd192e819d6ef5218ULL, 0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
	0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
	0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
	0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
	0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
	0xca273eceea26619cULL, 0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
	0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
	0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
	0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL
};

static inline u64 rotr64(u64 x, unsigned int n)
{
	return (x >> n) | (x << (64U - n));
}

static u64 load_be64(const u8 *p)
{
	return ((u64)p[0] << 56) | ((u64)p[1] << 48) | ((u64)p[2] << 40) |
	       ((u64)p[3] << 32) | ((u64)p[4] << 24) | ((u64)p[5] << 16) |
	       ((u64)p[6] << 8) | (u64)p[7];
}

static void store_be64(u8 *p, u64 v)
{
	p[0] = (u8)(v >> 56);
	p[1] = (u8)(v >> 48);
	p[2] = (u8)(v >> 40);
	p[3] = (u8)(v >> 32);
	p[4] = (u8)(v >> 24);
	p[5] = (u8)(v >> 16);
	p[6] = (u8)(v >> 8);
	p[7] = (u8)v;
}

struct sha512_ctx {
	u64 state[8];
	u64 count_lo;
	u64 count_hi;
	u8  buf[128];
	size_t buf_len;
};

static void sha512_compress(u64 state[8], const u8 block[128])
{
	u64 w[80];
	u64 a, b, c, d, e, f, g, h;
	int i;

	for (i = 0; i < 16; i++)
		w[i] = load_be64(block + (size_t)i * 8U);
	for (i = 16; i < 80; i++) {
		u64 s0 = rotr64(w[i - 15], 1) ^ rotr64(w[i - 15], 8) ^ (w[i - 15] >> 7);
		u64 s1 = rotr64(w[i - 2], 19) ^ rotr64(w[i - 2], 61) ^ (w[i - 2] >> 6);
		w[i] = w[i - 16] + s0 + w[i - 7] + s1;
	}

	a = state[0]; b = state[1]; c = state[2]; d = state[3];
	e = state[4]; f = state[5]; g = state[6]; h = state[7];

	for (i = 0; i < 80; i++) {
		u64 S1 = rotr64(e, 14) ^ rotr64(e, 18) ^ rotr64(e, 41);
		u64 ch = (e & f) ^ ((~e) & g);
		u64 t1 = h + S1 + ch + SHA512_K[i] + w[i];
		u64 S0 = rotr64(a, 28) ^ rotr64(a, 34) ^ rotr64(a, 39);
		u64 maj = (a & b) ^ (a & c) ^ (b & c);
		u64 t2 = S0 + maj;

		h = g; g = f; f = e; e = d + t1;
		d = c; c = b; b = a; a = t1 + t2;
	}

	state[0] += a; state[1] += b; state[2] += c; state[3] += d;
	state[4] += e; state[5] += f; state[6] += g; state[7] += h;
}

static void sha512_init(struct sha512_ctx *ctx)
{
	ctx->state[0] = 0x6a09e667f3bcc908ULL;
	ctx->state[1] = 0xbb67ae8584caa73bULL;
	ctx->state[2] = 0x3c6ef372fe94f82bULL;
	ctx->state[3] = 0xa54ff53a5f1d36f1ULL;
	ctx->state[4] = 0x510e527fade682d1ULL;
	ctx->state[5] = 0x9b05688c2b3e6c1fULL;
	ctx->state[6] = 0x1f83d9abfb41bd6bULL;
	ctx->state[7] = 0x5be0cd19137e2179ULL;
	ctx->count_lo = 0;
	ctx->count_hi = 0;
	ctx->buf_len = 0;
}

static void sha512_update(struct sha512_ctx *ctx, const u8 *data, size_t len)
{
	u64 bits_lo = (u64)len << 3;
	u64 bits_hi = (u64)len >> 61;

	ctx->count_lo += bits_lo;
	if (ctx->count_lo < bits_lo)
		ctx->count_hi++;
	ctx->count_hi += bits_hi;

	while (len > 0) {
		size_t take = 128U - ctx->buf_len;
		if (take > len)
			take = len;
		memcpy(ctx->buf + ctx->buf_len, data, take);
		ctx->buf_len += take;
		data += take;
		len -= take;
		if (ctx->buf_len == 128U) {
			sha512_compress(ctx->state, ctx->buf);
			ctx->buf_len = 0;
		}
	}
}

static void sha512_final(struct sha512_ctx *ctx, u8 out[64])
{
	u8 pad[128];
	size_t i;

	memset(pad, 0, sizeof(pad));
	pad[0] = 0x80;

	{
		size_t pad_len = (ctx->buf_len < 112U) ? (112U - ctx->buf_len) : (240U - ctx->buf_len);
		u8 len_bytes[16];
		store_be64(len_bytes, ctx->count_hi);
		store_be64(len_bytes + 8, ctx->count_lo);
		while (pad_len > 0) {
			size_t take = 128U - ctx->buf_len;
			if (take > pad_len)
				take = pad_len;
			memcpy(ctx->buf + ctx->buf_len, pad, take);
			ctx->buf_len += take;
			pad_len -= take;
			pad[0] = 0;
			if (ctx->buf_len == 128U) {
				sha512_compress(ctx->state, ctx->buf);
				ctx->buf_len = 0;
			}
		}
		memcpy(ctx->buf + ctx->buf_len, len_bytes, 16);
		sha512_compress(ctx->state, ctx->buf);
	}

	for (i = 0; i < 8; i++)
		store_be64(out + i * 8U, ctx->state[i]);
}

/* Basepoint B = (Bx, By) in GF(2^255 - 19) */
static const gf GF0 = { 0 };
static const gf GF1 = { 1 };
static const gf D2 = {
	0xf159, 0x26b2, 0x9b94, 0xebd6, 0xb156, 0x8283, 0x149a, 0x00e0,
	0xd130, 0xeef3, 0x80f2, 0x198e, 0xfce7, 0x56df, 0xd9dc, 0x2406
};
static const gf D = {
	0x78a3, 0x1359, 0x4dca, 0x75eb, 0xd8ab, 0x4141, 0x0a4d, 0x0070,
	0xe898, 0x7779, 0x4079, 0x8cc7, 0xfe73, 0x2b6f, 0x6cee, 0x5203
};
static const gf SQRT_M1 = {
	0xa0b0, 0x4a0e, 0x1b27, 0xc4ee, 0xe478, 0xad2f, 0x1806, 0x2f43,
	0xd7a7, 0x3dfb, 0x0099, 0x2b4d, 0xdf0b, 0x4fc1, 0x2480, 0x2b83
};
static const gf BX = {
	0xd51a, 0x8f25, 0x2d60, 0xc956, 0xa7b2, 0x9525, 0xc760, 0x692c,
	0xdc5c, 0xfdd6, 0xe231, 0xc0a4, 0x53fe, 0xcd6e, 0x36d3, 0x2169
};
static const gf BY = {
	0x6658, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666,
	0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666
};

/* Curve group order L (little-endian) */
static const u8 ED_L[32] = {
	0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
	0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10
};

static const u8 ED_P[32] = {
	0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f
};

static int lt_u256_le(const u8 a[32], const u8 b[32])
{
	int i;
	for (i = 31; i >= 0; i--) {
		if (a[i] != b[i])
			return a[i] < b[i];
	}
	return 0;
}

static void fe_copy(gf o, const gf a)
{
	int i;
	for (i = 0; i < 16; i++)
		o[i] = a[i];
}

static void fe_carry(gf o)
{
	int i;
	int64_t c;
	for (i = 0; i < 16; i++) {
		o[i] += (1LL << 16);
		c = o[i] >> 16;
		o[(i + 1) * (i < 15)] += c - 1 + 37 * (c - 1) * (i == 15);
		o[i] -= c << 16;
	}
}

static void fe_sel(gf p, gf q, int b)
{
	int64_t t, i, c = ~(b - 1);
	for (i = 0; i < 16; i++) {
		t = c & (p[i] ^ q[i]);
		p[i] ^= t;
		q[i] ^= t;
	}
}

static void fe_pack(u8 o[32], const gf n)
{
	int i, j, b;
	gf m, t;
	fe_copy(t, n);
	fe_carry(t);
	fe_carry(t);
	fe_carry(t);
	for (j = 0; j < 2; j++) {
		m[0] = t[0] - 0xffed;
		for (i = 1; i < 15; i++) {
			m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
			m[i - 1] &= 0xffff;
		}
		m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
		b = (int)((m[15] >> 16) & 1);
		m[14] &= 0xffff;
		fe_sel(t, m, 1 - b);
	}
	for (i = 0; i < 16; i++) {
		o[2 * i] = (u8)(t[i] & 0xff);
		o[2 * i + 1] = (u8)(t[i] >> 8);
	}
}

static void fe_unpack(gf o, const u8 n[32])
{
	int i;
	for (i = 0; i < 16; i++)
		o[i] = (int64_t)n[2 * i] + ((int64_t)n[2 * i + 1] << 8);
	o[15] &= 0x7fff;
}

static void fe_add(gf o, const gf a, const gf b)
{
	int i;
	for (i = 0; i < 16; i++)
		o[i] = a[i] + b[i];
}

static void fe_sub(gf o, const gf a, const gf b)
{
	int i;
	for (i = 0; i < 16; i++)
		o[i] = a[i] - b[i];
}

static void fe_mul(gf o, const gf a, const gf b)
{
	int64_t i, j, t[31];
	for (i = 0; i < 31; i++)
		t[i] = 0;
	for (i = 0; i < 16; i++)
		for (j = 0; j < 16; j++)
			t[i + j] += a[i] * b[j];
	for (i = 0; i < 15; i++)
		t[i] += 38 * t[i + 16];
	for (i = 0; i < 16; i++)
		o[i] = t[i];
	fe_carry(o);
	fe_carry(o);
}

static void fe_sq(gf o, const gf a)
{
	fe_mul(o, a, a);
}

static void fe_inv(gf o, const gf i)
{
	gf c;
	int a;
	fe_copy(c, i);
	for (a = 253; a >= 0; a--) {
		fe_sq(c, c);
		if (a != 2 && a != 4)
			fe_mul(c, c, i);
	}
	fe_copy(o, c);
}

static void fe_pow2523(gf o, const gf i)
{
	gf c;
	int a;
	fe_copy(c, i);
	for (a = 250; a >= 0; a--) {
		fe_sq(c, c);
		if (a != 1)
			fe_mul(c, c, i);
	}
	fe_copy(o, c);
}

static int fe_neq(const gf a, const gf b)
{
	u8 c[32], d[32];
	int i, diff = 0;
	fe_pack(c, a);
	fe_pack(d, b);
	for (i = 0; i < 32; i++)
		diff |= c[i] ^ d[i];
	return diff != 0;
}

static u8 fe_par(const gf a)
{
	u8 d[32];
	fe_pack(d, a);
	return d[0] & 1;
}

static void pt_add(gf p[4], const gf q[4])
{
	gf a, b, c, d, t, e, f, g, h;
	fe_sub(a, p[1], p[0]);
	fe_sub(t, q[1], q[0]);
	fe_mul(a, a, t);
	fe_add(b, p[0], p[1]);
	fe_add(t, q[0], q[1]);
	fe_mul(b, b, t);
	fe_mul(c, p[3], q[3]);
	fe_mul(c, c, D2);
	fe_mul(d, p[2], q[2]);
	fe_add(d, d, d);
	fe_sub(e, b, a);
	fe_sub(f, d, c);
	fe_add(g, d, c);
	fe_add(h, b, a);
	fe_mul(p[0], e, f);
	fe_mul(p[1], h, g);
	fe_mul(p[2], g, f);
	fe_mul(p[3], e, h);
}

static void pt_cswap(gf p[4], gf q[4], int b)
{
	int i;
	for (i = 0; i < 4; i++)
		fe_sel(p[i], q[i], b);
}

static void pt_scalarmult(gf p[4], const gf q[4], const u8 s[32])
{
	int i;
	gf tmp[4];
	fe_copy(p[0], GF0);
	fe_copy(p[1], GF1);
	fe_copy(p[2], GF1);
	fe_copy(p[3], GF0);
	for (i = 0; i < 4; i++)
		fe_copy(tmp[i], q[i]);
	for (i = 255; i >= 0; i--) {
		int b = (s[i / 8] >> (i & 7)) & 1;
		pt_cswap(p, tmp, b);
		pt_add(tmp, p);
		pt_add(p, p);
		pt_cswap(p, tmp, b);
	}
}

static void pt_pack(u8 r[32], gf p[4])
{
	gf tx, ty, zi;
	fe_inv(zi, p[2]);
	fe_mul(tx, p[0], zi);
	fe_mul(ty, p[1], zi);
	fe_pack(r, ty);
	r[31] ^= (u8)(fe_par(tx) << 7);
}

static int pt_unpack_neg(gf r[4], const u8 p[32])
{
	u8 y_bytes[32];
	gf t, chk, num, den, den2, den4, den6;
	memcpy(y_bytes, p, 32);
	y_bytes[31] &= 0x7f;
	/* Reject non-canonical y >= p */
	if (!lt_u256_le(y_bytes, ED_P))
		return -EINVAL;

	fe_copy(r[2], GF1);
	fe_unpack(r[1], p);
	fe_sq(num, r[1]);
	fe_mul(den, num, D);
	fe_sub(num, num, r[2]);
	fe_add(den, r[2], den);

	fe_sq(den2, den);
	fe_sq(den4, den2);
	fe_mul(den6, den4, den2);
	fe_mul(t, den6, num);
	fe_mul(t, t, den);
	fe_pow2523(t, t);
	fe_mul(t, t, num);
	fe_mul(t, t, den);
	fe_mul(t, t, den);
	fe_mul(r[0], t, den);

	fe_sq(chk, r[0]);
	fe_mul(chk, chk, den);
	if (fe_neq(chk, num))
		fe_mul(r[0], r[0], SQRT_M1);

	fe_sq(chk, r[0]);
	fe_mul(chk, chk, den);
	if (fe_neq(chk, num))
		return -EINVAL;

	if (fe_par(r[0]) == (p[31] >> 7))
		fe_sub(r[0], GF0, r[0]);

	fe_mul(r[3], r[0], r[1]);
	return 0;
}

static void mod_l(u8 r[32], int64_t x[64])
{
	int64_t carry, i, j;
	for (i = 63; i >= 32; i--) {
		carry = 0;
		for (j = i - 32; j < i - 12; j++) {
			x[j] += carry - 16 * x[i] * (int64_t)ED_L[j - (i - 32)];
			carry = (x[j] + 128) >> 8;
			x[j] -= carry << 8;
		}
		x[j] += carry;
		x[i] = 0;
	}
	carry = 0;
	for (j = 0; j < 32; j++) {
		x[j] += carry - (x[31] >> 4) * (int64_t)ED_L[j];
		carry = x[j] >> 8;
		x[j] &= 255;
	}
	for (j = 0; j < 32; j++)
		x[j] -= carry * (int64_t)ED_L[j];
	for (i = 0; i < 32; i++) {
		x[i + 1] += x[i] >> 8;
		r[i] = (u8)(x[i] & 255);
	}
}

static void reduce_scalar(u8 r[64])
{
	int64_t x[64];
	int i;
	for (i = 0; i < 64; i++)
		x[i] = (int64_t)r[i];
	for (i = 0; i < 64; i++)
		r[i] = 0;
	mod_l(r, x);
}

int aura_su_ed25519_verify(const u8 sig[64], const u8 *msg, size_t msg_len,
			   const u8 pk[32])
{
	struct sha512_ctx hctx;
	u8 h[64], r_enc[32];
	gf p[4], q[4], base[4];
	int i, diff = 0;

	if (!sig || !pk || (!msg && msg_len > 0))
		return -EINVAL;

	/* Strict RFC 8032 check: reject malleable signatures with S >= L */
	if (!lt_u256_le(sig + 32, ED_L))
		return -EPERM;

	if (pt_unpack_neg(q, pk) != 0)
		return -EINVAL;

	sha512_init(&hctx);
	sha512_update(&hctx, sig, 32);
	sha512_update(&hctx, pk, 32);
	if (msg_len > 0)
		sha512_update(&hctx, msg, msg_len);
	sha512_final(&hctx, h);
	reduce_scalar(h);

	fe_copy(base[0], BX);
	fe_copy(base[1], BY);
	fe_copy(base[2], GF1);
	fe_mul(base[3], BX, BY);

	pt_scalarmult(p, q, h);
	pt_scalarmult(q, base, sig + 32);
	pt_add(p, q);
	pt_pack(r_enc, p);

	for (i = 0; i < 32; i++)
		diff |= r_enc[i] ^ sig[i];

	return diff == 0 ? 0 : -EPERM;
}

void aura_su_build_auth_msg(u8 out[AURA_SU_AUTH_MSG_LEN], u64 session_id,
			    const u8 nonce[AURA_SU_NONCE_LEN], u32 pid,
			    const u8 binary_sha256[AURA_SU_SHA256_LEN])
{
	size_t off = 0;
	int i;

	memcpy(out + off, AURA_SU_AUTH_DOMAIN, AURA_SU_AUTH_DOMAIN_LEN);
	off += AURA_SU_AUTH_DOMAIN_LEN;
	for (i = 0; i < 8; i++)
		out[off++] = (u8)((session_id >> (i * 8)) & 0xffU);
	memcpy(out + off, nonce, AURA_SU_NONCE_LEN);
	off += AURA_SU_NONCE_LEN;
	for (i = 0; i < 4; i++)
		out[off++] = (u8)((pid >> (i * 8)) & 0xffU);
	memcpy(out + off, binary_sha256, AURA_SU_SHA256_LEN);
}
