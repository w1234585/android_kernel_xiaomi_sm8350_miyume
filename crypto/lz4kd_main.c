/*
 * LZ4KD compression algorithm - Crypto API wrapper
 *
 * Ported from lzghzr/APatch_kpm (upstream: 2108282/hyperos-lz4kd).
 * The lz4kd_encode()/lz4kd_decode() algorithm lives in lz4kd_encode.c
 * and lz4kd_decode.c; this file registers it as a crypto compression
 * algorithm so that zram's zcomp can use it via crypto_alloc_comp().
 *
 * Copyright (C) 2022 Huawei Technologies Co., Ltd.
 */

#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>
#include <linux/lz4kd.h>
#include <crypto/internal/scompress.h>

/* lz4kd_encode() needs a state buffer of at least this size */
#define LZ4KD_STATE_BYTES	4096	/* = lz4kd_encode_state_bytes_min() */

/* The algorithm accepts at most one 4K page per block */
#define LZ4KD_BLOCK_MAX		4096

struct lz4kd_ctx {
	void *state;	/* scratch state for lz4kd_encode() */
};

static void *lz4kd_alloc_ctx(struct crypto_scomp *tfm)
{
	void *state;

	state = kzalloc(LZ4KD_STATE_BYTES, GFP_KERNEL);
	if (!state)
		return ERR_PTR(-ENOMEM);

	return state;
}

static void lz4kd_free_ctx(struct crypto_scomp *tfm, void *ctx)
{
	kfree(ctx);
}

static int lz4kd_init(struct crypto_tfm *tfm)
{
	struct lz4kd_ctx *ctx = crypto_tfm_ctx(tfm);

	ctx->state = lz4kd_alloc_ctx(NULL);
	if (IS_ERR(ctx->state))
		return -ENOMEM;

	return 0;
}

static void lz4kd_exit(struct crypto_tfm *tfm)
{
	struct lz4kd_ctx *ctx = crypto_tfm_ctx(tfm);

	lz4kd_free_ctx(NULL, ctx->state);
	ctx->state = NULL;
}

static int __lz4kd_compress(const u8 *src, unsigned int slen,
			    u8 *dst, unsigned int *dlen, void *state)
{
	int out_len;

	if (!state)
		return -EINVAL;

	if (slen > LZ4KD_BLOCK_MAX)
		slen = LZ4KD_BLOCK_MAX;

	/*
	 * out_limit == out_max means "must fit", out_max is the hard cap.
	 * lz4kd_encode() returns >0 on success (size), <=0 otherwise.
	 */
	out_len = lz4kd_encode(state, src, dst, slen, *dlen, *dlen);
	if (out_len <= 0)
		return -EINVAL;

	*dlen = out_len;
	return 0;
}

static int lz4kd_scompress(struct crypto_scomp *tfm, const u8 *src,
			   unsigned int slen, u8 *dst, unsigned int *dlen,
			   void *ctx)
{
	return __lz4kd_compress(src, slen, dst, dlen, ctx);
}

static int lz4kd_compress_crypto(struct crypto_tfm *tfm, const u8 *src,
				 unsigned int slen, u8 *dst, unsigned int *dlen)
{
	struct lz4kd_ctx *ctx = crypto_tfm_ctx(tfm);

	return __lz4kd_compress(src, slen, dst, dlen, ctx->state);
}

static int __lz4kd_decompress(const u8 *src, unsigned int slen,
			      u8 *dst, unsigned int *dlen)
{
	int out_len;

	out_len = lz4kd_decode(src, dst, slen, *dlen);
	if (out_len <= 0)
		return -EINVAL;

	*dlen = out_len;
	return 0;
}

static int lz4kd_sdecompress(struct crypto_scomp *tfm, const u8 *src,
			     unsigned int slen, u8 *dst, unsigned int *dlen,
			     void *ctx)
{
	return __lz4kd_decompress(src, slen, dst, dlen);
}

static int lz4kd_decompress_crypto(struct crypto_tfm *tfm, const u8 *src,
				   unsigned int slen, u8 *dst,
				   unsigned int *dlen)
{
	return __lz4kd_decompress(src, slen, dst, dlen);
}

static struct crypto_alg alg_lz4kd = {
	.cra_name		= "lz4kd",
	.cra_driver_name	= "lz4kd-generic",
	.cra_flags		= CRYPTO_ALG_TYPE_COMPRESS,
	.cra_ctxsize		= sizeof(struct lz4kd_ctx),
	.cra_module		= THIS_MODULE,
	.cra_init		= lz4kd_init,
	.cra_exit		= lz4kd_exit,
	.cra_u			= { .compress = {
	.coa_compress		= lz4kd_compress_crypto,
	.coa_decompress		= lz4kd_decompress_crypto } }
};

static struct scomp_alg scomp = {
	.alloc_ctx		= lz4kd_alloc_ctx,
	.free_ctx		= lz4kd_free_ctx,
	.compress		= lz4kd_scompress,
	.decompress		= lz4kd_sdecompress,
	.base			= {
		.cra_name	= "lz4kd",
		.cra_driver_name = "lz4kd-scomp",
		.cra_module	= THIS_MODULE,
	}
};

static int __init lz4kd_mod_init(void)
{
	int ret;

	ret = crypto_register_alg(&alg_lz4kd);
	if (ret)
		return ret;

	ret = crypto_register_scomp(&scomp);
	if (ret) {
		crypto_unregister_alg(&alg_lz4kd);
		return ret;
	}

	return ret;
}

static void __exit lz4kd_mod_fini(void)
{
	crypto_unregister_alg(&alg_lz4kd);
	crypto_unregister_scomp(&scomp);
}

subsys_initcall(lz4kd_mod_init);
module_exit(lz4kd_mod_fini);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("LZ4KD Compression Algorithm");
MODULE_ALIAS_CRYPTO("lz4kd");
