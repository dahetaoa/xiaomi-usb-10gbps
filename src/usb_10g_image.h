/*
 * usb_10g_image.h — Pure-C raw ARM64 kernel Image analyzer (Linux 6.1 / 6.6 / 6.12):
 *   Stage 1: PREL32 __ksymtab/__ksymtab_gpl + __kcrctab/__kcrctab_gpl -> CRCs + offsets
 *   Stage 2: register_kprobe disassembler -> struct kprobe offsets & aggr_pre_handler
 *   Stage 3: aggr_pre_handler disassembler -> double-verified kCFI pre_handler tag
 *   Stage 4: Universal kallsyms + dwc3_gadget_{set_speed,run_stop,init} (for dual_role)
 */
#ifndef USB_10G_IMAGE_H
#define USB_10G_IMAGE_H

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "usb_10g_cfg.h"
#include "usb_10g_decomp.h"

struct image_abi {
	uint64_t image_size;
	size_t   sym_start, sym_end, gpl_start, gpl_end;
	size_t   n_sym, n_gpl;
	size_t   kcrctab, kcrctab_gpl;

	uint32_t crc_module_layout;
	uint32_t crc_printk;
	uint32_t crc_register_kprobe;
	uint32_t crc_unregister_kprobe;

	size_t   rk_off;
	size_t   urk_off;
	size_t   aggr_off;

	uint32_t kcfi_init;
	uint32_t kcfi_exit;
	uint32_t kcfi_pre;

	uint32_t kp_struct_size;
	uint32_t kp_off_list;
	uint32_t kp_off_addr;
	uint32_t kp_off_sym;
	uint32_t kp_off_offset;
	uint32_t kp_off_pre;
	uint32_t kp_off_flags;

	/* Dual-role built-in dwc3 info (populated when dual_role is requested) */
	uint32_t gadget_drvdata_off;
	uint32_t gadget_max_speed_off;
	uint32_t dwc_gadget_off;
	uint32_t dwc_regs_off;
	uint32_t dwc_max_speed_off;
	uint32_t dwc_gmax_speed_off;
	uint32_t dwc_lluctl_off;
	uint32_t run_stop_dwc_gpr;
	struct usb10g_probe_cfg probe_set_speed;
	struct usb10g_probe_cfg probe_run_stop;
};

/* Linux KSYM_NAME_LEN (512 since 6.1, accommodating Rust v0 mangled exports) */
#define USB10G_KSYM_NAME_LEN    512U
#define USB10G_KSYM_NS_LEN      128U
#define USB10G_KSYM_MOD_NS_LEN  512U

static inline int is_ksym_ident_char(uint8_t c)
{
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
	       (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-';
}

static int is_ksym_ident(const uint8_t *buf, size_t file_sz, size_t off, size_t max_len)
{
	size_t len = 0, limit;
	if (off == 0 || off >= file_sz) return 0;
	limit = file_sz - off;
	if (limit > max_len) limit = max_len;
	while (len < limit) {
		uint8_t c = buf[off + len];
		if (c == 0)
			return len > 0;
		if (!is_ksym_ident_char(c))
			return 0;
		if (len == 0 && (c >= '0' && c <= '9')) return 0;
		len++;
	}
	return 0;
}

/*
 * Validate Linux EXPORT_SYMBOL_GPL_FOR_MODULES() namespace syntax:
 *   "module:" pattern ("," pattern)*
 *   pattern := [a-zA-Z0-9_.-]+ ["*"]
 * Module names (e.g. 8021q) may begin with a digit, and only a single
 * trailing '*' tail-glob per comma-separated pattern is permitted.
 */
static int is_ksym_module_ns(const uint8_t *buf, size_t file_sz, size_t off)
{
	size_t limit, pos = 7, pat_chars = 0;
	int seen_star = 0;

	if (off == 0 || off >= file_sz) return 0;
	limit = file_sz - off;
	if (limit > USB10G_KSYM_MOD_NS_LEN) limit = USB10G_KSYM_MOD_NS_LEN;
	if (limit <= 7 || memcmp(buf + off, "module:", 7) != 0)
		return 0;

	while (pos < limit) {
		uint8_t c = buf[off + pos];
		if (c == 0)
			return pat_chars > 0;
		if (c == ',') {
			if (pat_chars == 0) return 0;
			pat_chars = 0;
			seen_star = 0;
		} else if (c == '*') {
			if (pat_chars == 0 || seen_star) return 0;
			seen_star = 1;
		} else if (is_ksym_ident_char(c)) {
			if (seen_star) return 0;
			pat_chars++;
		} else {
			return 0;
		}
		pos++;
	}
	return 0;
}

static int is_ksym_namespace(const uint8_t *buf, size_t file_sz, size_t off)
{
	if (off == 0 || off >= file_sz) return 0;
	if (buf[off] == 0) return 1;
	if (file_sz - off >= 7 && memcmp(buf + off, "module:", 7) == 0)
		return is_ksym_module_ns(buf, file_sz, off);
	return is_ksym_ident(buf, file_sz, off, USB10G_KSYM_NS_LEN);
}

static int valid_ksym(const uint8_t *buf, size_t file_sz, uint64_t img_sz, size_t pos)
{
	int32_t vo, no, nso;
	int64_t val, nam, ns;

	if (pos > file_sz || file_sz - pos < 12) return 0;
	if (img_sz > UINT64_MAX - 0x1000000ULL) return 0;
	vo = rd_le32s(buf + pos);
	no = rd_le32s(buf + pos + 4);
	nso = rd_le32s(buf + pos + 8);
	val = (int64_t)pos + vo;
	nam = (int64_t)pos + 4 + no;
	if (val < 0 || (uint64_t)val >= img_sz + 0x1000000ULL) return 0;
	if (nam <= 0 || (size_t)nam >= file_sz) return 0;
	if (!is_ksym_ident(buf, file_sz, (size_t)nam, USB10G_KSYM_NAME_LEN)) return 0;
	if (nso != 0) {
		ns = (int64_t)pos + 8 + nso;
		if (ns <= 0 || (size_t)ns >= file_sz) return 0;
		if (!is_ksym_namespace(buf, file_sz, (size_t)ns)) return 0;
	}
	return 1;
}

static const char *ksym_name(const uint8_t *buf, size_t pos)
{
	int32_t no = rd_le32s(buf + pos + 4);
	return (const char *)(buf + (int64_t)pos + 4 + no);
}

static size_t ksym_val(const uint8_t *buf, size_t pos)
{
	int32_t vo = rd_le32s(buf + pos);
	return (size_t)((int64_t)pos + vo);
}

static int ksym_bsearch(const uint8_t *buf, size_t tab_start, size_t count,
			size_t crc_tab, const char *target, size_t *out_val, uint32_t *out_crc)
{
	size_t lo = 0, hi = count;
	while (lo < hi) {
		size_t mid = lo + (hi - lo) / 2;
		size_t pos = tab_start + mid * 12;
		int cmp = strcmp(ksym_name(buf, pos), target);
		if (cmp == 0) {
			if (out_val) *out_val = ksym_val(buf, pos);
			if (out_crc) *out_crc = rd_le32(buf + crc_tab + mid * 4);
			return 0;
		}
		if (cmp < 0) lo = mid + 1;
		else         hi = mid;
	}
	return -1;
}

static int ksym_lookup_any(const uint8_t *buf, const struct image_abi *abi,
			   const char *name, size_t *out_val, uint32_t *out_crc)
{
	if (ksym_bsearch(buf, abi->sym_start, abi->n_sym, abi->kcrctab, name, out_val, out_crc) == 0)
		return 0;
	if (ksym_bsearch(buf, abi->gpl_start, abi->n_gpl, abi->kcrctab_gpl, name, out_val, out_crc) == 0)
		return 0;
	return -1;
}

static int decode_adrp_add(size_t pc, uint32_t w0, uint32_t w1,
			   uint32_t *out_rd, size_t *out_tgt)
{
	/* adrp xD, page */
	if ((w0 & 0x9f000000U) != 0x90000000U) return 0;
	uint32_t rd = w0 & 0x1fU;
	uint64_t immlo = (uint64_t)((w0 >> 29) & 3U);
	uint64_t immhi = (uint64_t)((w0 >> 5) & 0x7ffffU);
	uint64_t raw = (immhi << 2) | immlo;
	int64_t imm = (raw & (1ULL << 20)) ? (int64_t)(raw | ~((1ULL << 21) - 1ULL)) : (int64_t)raw;
	int64_t page = (int64_t)(pc & ~(size_t)0xfffU) + imm * 4096LL;

	/* add xD, xD, #lo12 */
	if ((w1 & 0xffc00000U) != 0x91000000U) return 0;
	if ((w1 & 0x1fU) != rd || ((w1 >> 5) & 0x1fU) != rd) return 0;
	uint32_t lo12 = (w1 >> 10) & 0xfffU;
	int64_t tgt = page + (int64_t)lo12;
	if (tgt < 0) return 0;
	*out_rd = rd;
	*out_tgt = (size_t)tgt;
	return 1;
}

static int image_stage1_ksymtab(const uint8_t *buf, size_t file_sz, struct image_abi *abi)
{
	const char *needle = "register_kprobe";
	size_t nlen = strlen(needle) + 1; /* include NUL */
	size_t anchor = 0;
	int anchor_cnt = 0;
	size_t cur;

	if (!is_arm64_image(buf, file_sz)) {
		fprintf(stderr, "error: invalid ARM64 Image magic\n");
		return -1;
	}
	abi->image_size = rd_le64(buf + 0x10);
	if (abi->image_size < file_sz) abi->image_size = file_sz;

	for (size_t s = 0; s + nlen <= file_sz; s++) {
		if (buf[s] != 'r' || memcmp(buf + s, needle, nlen) != 0)
			continue;
		for (size_t p = 4; p + 8 <= file_sz; p += 4) {
			int32_t no = rd_le32s(buf + p);
			if ((int64_t)p + no != (int64_t)s) continue;
			size_t e = p - 4;
			if (e < 12 || e + 24 > file_sz) continue;
			if (!valid_ksym(buf, file_sz, abi->image_size, e)) continue;
			if (strcmp(ksym_name(buf, e), needle) != 0) continue;
			size_t v = ksym_val(buf, e);
			if (v == 0 || v >= e || (v & 3U) != 0) continue;
			if (!valid_ksym(buf, file_sz, abi->image_size, e - 12)) continue;
			if (!valid_ksym(buf, file_sz, abi->image_size, e + 12)) continue;
			if (strcmp(ksym_name(buf, e - 12), needle) >= 0) continue;
			if (strcmp(needle, ksym_name(buf, e + 12)) >= 0) continue;
			anchor = e;
			anchor_cnt++;
		}
	}
	if (anchor_cnt != 1) {
		fprintf(stderr, "error: expected 1 register_kprobe ksymtab anchor, found %d\n", anchor_cnt);
		return -1;
	}

	cur = anchor;
	while (cur >= 12 && valid_ksym(buf, file_sz, abi->image_size, cur - 12) &&
	       strcmp(ksym_name(buf, cur - 12), ksym_name(buf, cur)) < 0)
		cur -= 12;
	abi->gpl_start = cur;

	cur = anchor;
	while (cur + 24 <= file_sz && valid_ksym(buf, file_sz, abi->image_size, cur + 12) &&
	       strcmp(ksym_name(buf, cur), ksym_name(buf, cur + 12)) < 0)
		cur += 12;
	abi->gpl_end = cur + 12;

	abi->sym_end = abi->gpl_start;
	if (abi->sym_end < 12 || !valid_ksym(buf, file_sz, abi->image_size, abi->sym_end - 12)) {
		fprintf(stderr, "error: failed to locate __ksymtab before __ksymtab_gpl\n");
		return -1;
	}
	cur = abi->sym_end - 12;
	while (cur >= 12 && valid_ksym(buf, file_sz, abi->image_size, cur - 12) &&
	       strcmp(ksym_name(buf, cur - 12), ksym_name(buf, cur)) < 0)
		cur -= 12;
	abi->sym_start = cur;

	abi->n_sym = (abi->sym_end - abi->sym_start) / 12;
	abi->n_gpl = (abi->gpl_end - abi->gpl_start) / 12;
	abi->kcrctab = abi->gpl_end;
	abi->kcrctab_gpl = abi->gpl_end + abi->n_sym * 4;
	if (abi->kcrctab_gpl + abi->n_gpl * 4 > file_sz) {
		fprintf(stderr, "error: kcrctab out of bounds\n");
		return -1;
	}

	if (ksym_lookup_any(buf, abi, "module_layout", NULL, &abi->crc_module_layout) != 0 ||
	    ksym_lookup_any(buf, abi, "_printk", NULL, &abi->crc_printk) != 0 ||
	    ksym_lookup_any(buf, abi, "register_kprobe", &abi->rk_off, &abi->crc_register_kprobe) != 0 ||
	    ksym_lookup_any(buf, abi, "unregister_kprobe", &abi->urk_off, &abi->crc_unregister_kprobe) != 0) {
		fprintf(stderr, "error: missing required kernel export in Image __ksymtab\n");
		return -1;
	}

	/* 3-way consensus for kCFI init_module (int (void)) and cleanup_module (void (void)) */
	{
		static const char *const init_syms[3] = {"console_trylock", "rtnl_trylock", "usb_disabled"};
		static const char *const exit_syms[3] = {"console_lock", "console_unlock", "synchronize_rcu"};
		uint32_t ti[3] = {0}, te[3] = {0};
		int ni = 0, ne = 0;
		for (int i = 0; i < 3; i++) {
			size_t fn = 0;
			if (ksym_lookup_any(buf, abi, init_syms[i], &fn, NULL) == 0 && fn >= 4 && fn < file_sz)
				ti[ni++] = rd_le32(buf + fn - 4);
			if (ksym_lookup_any(buf, abi, exit_syms[i], &fn, NULL) == 0 && fn >= 4 && fn < file_sz)
				te[ne++] = rd_le32(buf + fn - 4);
		}
		if (ni < 2 || ti[0] != ti[1] || (ni == 3 && ti[0] != ti[2])) {
			fprintf(stderr, "error: Image kCFI init_module 3-way consensus failed\n");
			return -1;
		}
		if (ne < 2 || te[0] != te[1] || (ne == 3 && te[0] != te[2])) {
			fprintf(stderr, "error: Image kCFI cleanup_module 3-way consensus failed\n");
			return -1;
		}
		abi->kcfi_init = ti[0];
		abi->kcfi_exit = te[0];
	}
	return 0;
}

static int image_stage2_3_kprobe_abi(const uint8_t *buf, size_t file_sz, struct image_abi *abi)
{
	size_t rk = abi->rk_off;
	uint32_t p_reg = 0xffffffffU;
	int got_addr = 0, got_off = 0, got_flags = 0, got_pre = 0, got_sz = 0;

	if (rk + 0x180 * 4 > file_sz) return -1;

	/* 1. Track p_reg: mov xD, x0 in first 16 insns */
	for (size_t i = 0; i < 16; i++) {
		uint32_t w = rd_le32(buf + rk + i * 4);
		if ((w & 0xffffffe0U) == 0xaa0003e0U) {
			p_reg = w & 0x1fU;
			break;
		}
	}
	if (p_reg > 30) return -1;

	/* 2. addr & symbol_name: ldp xT1, xT2, [x0|p_reg, #imm7*8] */
	for (size_t i = 0; i < 28; i++) {
		uint32_t w = rd_le32(buf + rk + i * 4);
		if ((w & 0xffc00000U) == 0xa9400000U) {
			uint32_t rn = (w >> 5) & 0x1fU;
			uint32_t u7 = (w >> 15) & 0x7fU;
			int32_t imm7 = (u7 & 0x40U) ? (int32_t)(u7 | ~0x7fU) : (int32_t)u7;
			if ((rn == 0 || rn == p_reg) && imm7 > 0) {
				abi->kp_off_addr = (uint32_t)imm7 * 8U;
				abi->kp_off_sym = abi->kp_off_addr + 8U;
				got_addr = 1;
				break;
			}
		}
	}
	if (!got_addr) return -1;

	/* 3. offset: ldr wT, [x0|p_reg, #imm12*4] == off_sym + 8 */
	for (size_t i = 0; i < 40; i++) {
		uint32_t w = rd_le32(buf + rk + i * 4);
		if ((w & 0xffc00000U) == 0xb9400000U) {
			uint32_t rn = (w >> 5) & 0x1fU;
			uint32_t imm = ((w >> 10) & 0xfffU) * 4U;
			if ((rn == 0 || rn == p_reg) && imm == abi->kp_off_sym + 8U) {
				abi->kp_off_offset = imm;
				got_off = 1;
				break;
			}
		}
	}
	if (!got_off) return -1;

	/* 4. flags: ldr wR, [p_reg, #imm] + and wR, wR, #2 + str wR, [p_reg, #imm] */
	for (size_t i = 0; i < 0x160; i++) {
		uint32_t w = rd_le32(buf + rk + i * 4);
		if ((w & 0xffc00000U) == 0xb9400000U && ((w >> 5) & 0x1fU) == p_reg) {
			uint32_t r = w & 0x1fU;
			uint32_t imm12 = (w >> 10) & 0xfffU;
			uint32_t want_and = 0x121f0000U | (r << 5) | r;
			uint32_t want_str = 0xb9000000U | (imm12 << 10) | (p_reg << 5) | r;
			int has_and = 0, has_str = 0;
			for (size_t j = 1; j <= 6 && i + j < 0x180; j++) {
				uint32_t wj = rd_le32(buf + rk + (i + j) * 4);
				if (wj == want_and) has_and = 1;
				if (wj == want_str) has_str = 1;
			}
			if (has_and && has_str) {
				abi->kp_off_flags = imm12 * 4U;
				got_flags = 1;
				break;
			}
		}
	}
	if (!got_flags) return -1;

	/* 5. pre_handler, aggr_pre_handler, sizeof(struct kprobe) */
	for (size_t i = 0; i < 0x150; i++) {
		uint32_t w = rd_le32(buf + rk + i * 4);
		if ((w & 0xffc00000U) != 0xf9400000U) continue;
		uint32_t rA = w & 0x1fU;
		uint32_t imm = ((w >> 10) & 0xfffU) * 8U;
		if (imm < 0x30U || imm > 0x70U) continue;

		/* Look within next 6 insns for adrp+add -> cmp rA, rB -> b.eq */
		for (size_t j = 1; j <= 5 && i + j + 2 < 0x170; j++) {
			uint32_t rB = 0;
			size_t tgt = 0;
			if (!decode_adrp_add(rk + (i + j) * 4,
					     rd_le32(buf + rk + (i + j) * 4),
					     rd_le32(buf + rk + (i + j + 1) * 4),
					     &rB, &tgt))
				continue;
			if (tgt <= 0x1000 || tgt >= abi->sym_start || (tgt & 3U) != 0)
				continue;
			int has_cmp_beq = 0;
			for (size_t k = j + 2; k <= j + 6 && i + k + 1 < 0x175; k++) {
				uint32_t wc = rd_le32(buf + rk + (i + k) * 4);
				uint32_t wb = rd_le32(buf + rk + (i + k + 1) * 4);
				uint32_t c1 = 0xeb00001fU | (rB << 16) | (rA << 5);
				uint32_t c2 = 0xeb00001fU | (rA << 16) | (rB << 5);
				if ((wc == c1 || wc == c2) && (wb & 0xff00001fU) == 0x54000000U) {
					has_cmp_beq = 1;
					break;
				}
			}
			if (!has_cmp_beq) continue;

			/* Mandatory cross-check within next 42 insns: str xB, [xAp, #imm] AND and w?, w?, #~4 */
			int has_str = 0, has_and_n4 = 0;
			uint32_t want_str_mask = 0xfffffc1fU;
			uint32_t want_str_val = 0xf9000000U | ((imm / 8U) << 10) | rB;
			for (size_t k = j + 2; k <= 44 && i + k < 0x180; k++) {
				uint32_t wk = rd_le32(buf + rk + (i + k) * 4);
				if ((wk & want_str_mask) == want_str_val) has_str = 1;
				if ((wk & 0xfffffc00U) == 0x121d7800U) has_and_n4 = 1;
				if (wk == 0x5281b801U) { /* mov w1, #0xdc0 (GFP_KERNEL) */
					for (int d = -3; d <= 3; d++) {
						if ((int)(i + k) + d < 0 || i + k + (size_t)d >= 0x180) continue;
						uint32_t ws = rd_le32(buf + rk + (i + k + (size_t)d) * 4);
						if ((ws & 0xffe0001fU) == 0x52800002U) {
							abi->kp_struct_size = (ws >> 5) & 0xffffU;
							got_sz = 1;
						}
					}
				}
			}
			if (has_str && has_and_n4) {
				abi->kp_off_pre = imm;
				abi->aggr_off = tgt;
				got_pre = 1;
				break;
			}
		}
		if (got_pre) break;
	}
	if (!got_pre) return -1;
	if (!got_sz) {
		/* Scan register_kprobe body for unique alloc_aggr_kprobe kmalloc(GFP_KERNEL, kp_size) */
		int sz_hits = 0;
		uint32_t cand_sz = 0;
		for (size_t k = 0; k < 0x180; k++) {
			if (rd_le32(buf + rk + k * 4) != 0x5281b801U) continue;
			for (int d = -3; d <= 3; d++) {
				if ((int)k + d < 0 || k + (size_t)d >= 0x180) continue;
				uint32_t ws = rd_le32(buf + rk + (k + (size_t)d) * 4);
				if ((ws & 0xffe0001fU) == 0x52800002U) {
					cand_sz = (ws >> 5) & 0xffffU;
					sz_hits++;
				}
			}
		}
		if (sz_hits == 1) {
			abi->kp_struct_size = cand_sz;
			got_sz = 1;
		}
	}
	if (!got_sz || abi->kp_struct_size < 0x60U ||
	    abi->kp_struct_size > USB10G_KPROBE_BUF_SIZE ||
	    (abi->kp_struct_size & 7U) != 0U ||
	    abi->kp_off_addr + 8U > abi->kp_struct_size ||
	    abi->kp_off_sym + 8U > abi->kp_struct_size ||
	    abi->kp_off_offset + 4U > abi->kp_struct_size ||
	    abi->kp_off_pre + 8U > abi->kp_struct_size ||
	    abi->kp_off_flags + 4U > abi->kp_struct_size) {
		fprintf(stderr, "error: failed to prove valid sizeof(struct kprobe) (got_sz=%d sz=%u)\n",
			got_sz, abi->kp_struct_size);
		return -1;
	}

	/* Stage 3: Double-verify kCFI pre_handler hash from aggr_pre_handler */
	if (abi->aggr_off < 4 || abi->aggr_off + 0x40 * 4 > file_sz) return -1;
	{
		uint32_t kcfi_callee = rd_le32(buf + abi->aggr_off - 4);
		uint32_t kcfi_caller = 0;
		int matched_call = 0;
		for (size_t i = 6; i < 0x40; i++) {
			uint32_t w = rd_le32(buf + abi->aggr_off + i * 4);
			if ((w & 0xfffffc1fU) != 0xd63f0000U) continue; /* blr xReg */
			uint32_t reg = (w >> 5) & 0x1fU;
			uint32_t w6 = rd_le32(buf + abi->aggr_off + (i - 6) * 4);
			uint32_t w5 = rd_le32(buf + abi->aggr_off + (i - 5) * 4);
			uint32_t w4 = rd_le32(buf + abi->aggr_off + (i - 4) * 4);
			uint32_t w3 = rd_le32(buf + abi->aggr_off + (i - 3) * 4);
			uint32_t w2 = rd_le32(buf + abi->aggr_off + (i - 2) * 4);
			uint32_t w1 = rd_le32(buf + abi->aggr_off + (i - 1) * 4);
			if (w6 != (0xb85fc010U | (reg << 5))) continue; /* ldur w16, [xReg, #-4] */
			if ((w5 & 0xffe0001fU) != 0x72800011U && (w5 & 0xffe0001fU) != 0x52800011U) continue;
			if ((w4 & 0xffe0001fU) != 0x72a00011U) continue;
			if (w3 != 0x6b11021fU || w2 != 0x54000040U) continue;
			if ((w1 & 0xffe0001fU) != 0xd4200000U || (((w1 >> 5) & 0xfc00U) != 0x8000U)) continue;
			uint32_t lo16 = (w5 >> 5) & 0xffffU;
			uint32_t hi16 = (w4 >> 5) & 0xffffU;
			kcfi_caller = (hi16 << 16) | lo16;

			/* Cross-check container_of(node, struct kprobe, list) + rel_pre == off_pre */
			uint32_t rel_pre = 0, off_list = 0;
			int got_rel = 0, got_list = 0;
			for (size_t back = 7; back <= 14 && i >= back; back++) {
				uint32_t wb = rd_le32(buf + abi->aggr_off + (i - back) * 4);
				if (!got_rel && (wb & 0xffc0001fU) == (0xf9400000U | reg)) {
					rel_pre = ((wb >> 10) & 0xfffU) * 8U;
					got_rel = 1;
				}
				if (!got_list && (wb & 0xffc0001fU) == 0xd1000000U) { /* sub x0, xNode, #imm */
					off_list = (wb >> 10) & 0xfffU;
					got_list = 1;
				}
			}
			if (got_rel && got_list && off_list + rel_pre == abi->kp_off_pre)
				abi->kp_off_list = off_list;
			matched_call = 1;
			break;
		}
		if (!matched_call || kcfi_callee != kcfi_caller) {
			fprintf(stderr, "error: aggr_pre_handler kCFI verify failed (callee=0x%08x caller=0x%08x)\n",
				kcfi_callee, kcfi_caller);
			return -1;
		}
		abi->kcfi_pre = kcfi_callee;
	}
	return 0;
}

/* -------------------- Stage 4: Universal kallsyms + built-in dwc3 (dual_role) -------------------- */
struct kallsyms_ctx {
	size_t   token_table;
	size_t   token_index;
	size_t   names_off;
	size_t   offsets_off;
	uint32_t num_syms;
};

static int kallsyms_find(const uint8_t *buf, size_t file_sz, size_t rk_off, struct kallsyms_ctx *ks)
{
	static const uint8_t pat[20] = {
		'0',0,'1',0,'2',0,'3',0,'4',0,'5',0,'6',0,'7',0,'8',0,'9',0
	};
	size_t tt = 0, ti = 0;

	/* 1. Locate token_table + token_index */
	for (size_t pos = 0; pos + sizeof(pat) <= file_sz; pos++) {
		if (buf[pos] != '0' || memcmp(buf + pos, pat, sizeof(pat)) != 0)
			continue;
		size_t start = (pos > 320) ? ((pos - 320) & ~(size_t)7) : 0;
		for (size_t cand = start; cand <= pos; cand += 8) {
			size_t cur = cand;
			uint16_t offs[256];
			int ok = 1;
			for (int k = 0; k < 256; k++) {
				offs[k] = (uint16_t)(cur - cand);
				size_t z = cur;
				while (z < file_sz && z < cur + 32 && buf[z] != 0) z++;
				if (z >= file_sz || z == cur || buf[z] != 0) { ok = 0; break; }
				cur = z + 1;
			}
			if (!ok) continue;
			size_t tic = (cur + 7) & ~(size_t)7;
			if (tic + 512 > file_sz) continue;
			int match = 1;
			for (int k = 0; k < 256; k++) {
				if (rd_le16(buf + tic + (size_t)k * 2) != offs[k]) { match = 0; break; }
			}
			if (match) { tt = cand; ti = tic; break; }
		}
		if (tt) break;
	}
	if (!tt) return -1;

	ks->token_table = tt;
	ks->token_index = ti;

	/* 2. Case A (6.6/6.12): kallsyms_offsets right after token_index + 512 */
	size_t after_ti = (ti + 512 + 7) & ~(size_t)7;
	if (after_ti + 16 <= file_sz) {
		uint32_t w0 = rd_le32(buf + after_ti);
		uint32_t w1 = rd_le32(buf + after_ti + 4);
		uint32_t w2 = rd_le32(buf + after_ti + 8);
		uint32_t w3 = rd_le32(buf + after_ti + 12);
		if (w0 <= w1 && w1 <= w2 && w2 <= w3 && w3 > 0 && w3 < 0x100000U) {
			size_t m_end = tt;
			if (m_end >= 4 && rd_le32(buf + m_end - 4) == 0) m_end -= 4;
			size_t m_cur = m_end - 4;
			while (m_cur >= 4 && rd_le32(buf + m_cur - 4) < rd_le32(buf + m_cur))
				m_cur -= 4;
			if (rd_le32(buf + m_cur) == 0 && m_end > m_cur + 8) {
				uint32_t nm = (uint32_t)((m_end - m_cur) / 4);
				uint32_t lo_ns = (nm - 1U) * 256U + 1U;
				uint32_t hi_ns = nm * 256U;
				uint32_t m1 = rd_le32(buf + m_cur + 4);
				uint32_t last_m = rd_le32(buf + m_end - 4);
				size_t approx = (m_cur > last_m) ? (m_cur - last_m) : 8;
				size_t lo_c = (approx > 0x4000) ? ((approx - 0x4000) & ~(size_t)7) : 8;
				for (size_t cand = lo_c; cand <= approx + 8 && cand < m_cur; cand += 8) {
					uint32_t ns = rd_le32(buf + cand - 8);
					if (ns < lo_ns || ns > hi_ns) continue;
					if (after_ti > file_sz || (size_t)ns * 4 > file_sz - after_ti) continue;
					size_t p = cand;
					int walk_ok = 1;
					for (int k = 0; k < 256 && p < m_cur; k++) {
						uint32_t l = buf[p++];
						if (l & 0x80U) {
							if (p >= m_cur) { walk_ok = 0; break; }
							l = (l & 0x7fU) | ((uint32_t)buf[p++] << 7);
						}
						if (l > m_cur - p) { walk_ok = 0; break; }
						p += l;
					}
					if (walk_ok && p - cand == m1) {
						ks->names_off = cand;
						ks->num_syms = ns;
						ks->offsets_off = after_ti;
						return 0;
					}
				}
			}
		}
	}

	/* 3. Case B (6.1): offsets + relative_base + num_syms + names before token_table */
	{
		size_t lo = (tt > 0x300000) ? (tt - 0x300000) : 16;
		size_t hi = (tt > 0x10000) ? (tt - 0x10000) : tt;
		for (size_t cand = lo; cand < hi; cand += 8) {
			if (cand < 16) continue;
			uint64_t rb = rd_le64(buf + cand - 16);
			uint32_t ns = rd_le32(buf + cand - 8);
			if ((rb >> 40) != 0xffffffULL || (rb & 0xfffffULL) != 0ULL) continue;
			if (ns < 20000U || ns > 500000U) continue;
			size_t sz = ((size_t)ns * 4 + 7) & ~(size_t)7;
			if (cand < 16 + sz) continue;
			size_t off0 = cand - 16 - sz;
			if (off0 > file_sz || (size_t)ns * 4 > file_sz - off0 || file_sz - off0 < 12) continue;
			uint32_t a = rd_le32(buf + off0);
			uint32_t b = rd_le32(buf + off0 + 4);
			uint32_t c = rd_le32(buf + off0 + 8);
			if (a <= b && b <= c && c > 0 && c < 0x100000U) {
				ks->names_off = cand;
				ks->num_syms = ns;
				ks->offsets_off = off0;
				/* Verify register_kprobe offset matches Stage 1 */
				(void)rk_off;
				return 0;
			}
		}
	}
	return -1;
}

static int kallsyms_lookup(const uint8_t *buf, size_t file_sz, const struct kallsyms_ctx *ks,
			   const char *target, size_t *out_off)
{
	const char *toks[256];
	size_t pos = ks->names_off;
	char namebuf[512];

	if (ks->token_index > file_sz || file_sz - ks->token_index < 512) return -1;
	if (ks->offsets_off > file_sz || (size_t)ks->num_syms * 4 > file_sz - ks->offsets_off)
		return -1;
	for (int i = 0; i < 256; i++) {
		uint16_t o = rd_le16(buf + ks->token_index + (size_t)i * 2);
		if (ks->token_table > file_sz || o >= file_sz - ks->token_table) return -1;
		toks[i] = (const char *)(buf + ks->token_table + o);
	}
	for (uint32_t idx = 0; idx < ks->num_syms && pos < file_sz; idx++) {
		uint32_t ln = buf[pos++];
		size_t out_n = 0;
		if (ln & 0x80U) {
			if (pos >= file_sz) return -1;
			ln = (ln & 0x7fU) | ((uint32_t)buf[pos++] << 7);
		}
		if (ln > file_sz - pos) return -1;
		for (uint32_t k = 0; k < ln; k++) {
			const char *t = toks[buf[pos++]];
			while (*t && out_n + 1 < sizeof(namebuf))
				namebuf[out_n++] = *t++;
		}
		namebuf[out_n] = '\0';
		if (out_n > 1 && strcmp(namebuf + 1, target) == 0) {
			*out_off = (size_t)rd_le32(buf + ks->offsets_off + (size_t)idx * 4);
			return 0;
		}
	}
	return -1;
}

static void probe_add_fp(struct usb10g_probe_cfg *pc, uint32_t off, uint32_t word)
{
	for (uint32_t i = 0; i < pc->num_words; i++) {
		if (pc->fp[i].byte_off == off) return;
	}
	if (pc->num_words < USB10G_MAX_FINGERPRINT) {
		pc->fp[pc->num_words].byte_off = off;
		pc->fp[pc->num_words].expected = word;
		pc->num_words++;
	}
}

static int image_stage4_dual_role(const uint8_t *buf, size_t file_sz, struct image_abi *abi)
{
	struct kallsyms_ctx ks;
	size_t rk_check = 0, ss_off = 0, rs_off = 0, gi_off = 0;

	if (kallsyms_find(buf, file_sz, abi->rk_off, &ks) != 0) {
		fprintf(stderr, "error: failed to parse Image kallsyms for dual_role mode\n");
		return -1;
	}
	if (kallsyms_lookup(buf, file_sz, &ks, "register_kprobe", &rk_check) != 0 ||
	    rk_check != abi->rk_off) {
		fprintf(stderr, "error: kallsyms cross-check failed (got 0x%zx vs 0x%zx)\n",
			rk_check, abi->rk_off);
		return -1;
	}
	if (kallsyms_lookup(buf, file_sz, &ks, "dwc3_gadget_set_speed", &ss_off) != 0 ||
	    kallsyms_lookup(buf, file_sz, &ks, "dwc3_gadget_run_stop", &rs_off) != 0 ||
	    kallsyms_lookup(buf, file_sz, &ks, "dwc3_gadget_init", &gi_off) != 0) {
		fprintf(stderr, "error: missing dwc3_gadget_{set_speed,run_stop,init} in Image kallsyms\n");
		return -1;
	}

	/* --- Analyze dwc3_gadget_run_stop --- */
	{
		uint32_t dwc_reg = 0xffffffffU, regs_reg = 0xffffffffU;
		uint32_t regs_off = 0, regs_delta = 0;
		uint32_t gmax_off = 0, max_off = 0, hook_off = 0;
		int got_regs = 0, got_delta = 0, spd_hits = 0;

		for (uint32_t o = 0; o < 0x120 && rs_off <= file_sz && o + 4 <= file_sz - rs_off; o += 4) {
			uint32_t w = rd_le32(buf + rs_off + o);
			if (o < 0x40 && (w & 0xffffffe0U) == 0xaa0003e0U) /* mov xD, x0 */
				dwc_reg = w & 0x1fU;
			if (dwc_reg <= 30 && !got_regs && (w & 0xffc00000U) == 0xf9400000U &&
			    ((w >> 5) & 0x1fU) == dwc_reg) {
				uint32_t rR = w & 0x1fU;
				uint32_t r_off = ((w >> 10) & 0xfffU) * 8U;
				if (o + 8 <= file_sz - rs_off) {
					uint32_t wn = rd_le32(buf + rs_off + o + 4);
					/* add x0, xR, #0x604 (DWC3_DCTL - 0xc100) */
					if ((wn & 0xffc003ffU) == (0x91000000U | (rR << 5)) &&
					    ((wn >> 10) & 0xfffU) == 0x604U) {
						regs_reg = rR;
						regs_off = r_off;
						got_regs = 1;
					}
				}
			}
			/* Explicitly prove 0xc100 (DWC3_GLOBALS_REGS_START) displacement:
			 * mov xNeg, #-0xc100 (movn xNeg, #0xc0ff = 0x92981fe0|rNeg)
			 * followed within 1..6 insns by add x?, x{regs_reg}, x{rNeg} */
			if (got_regs && !got_delta && (w & 0xffffffe0U) == 0x92981fe0U) {
				uint32_t rNeg = w & 0x1fU;
				uint32_t add1 = 0x8b000000U | (rNeg << 16) | (regs_reg << 5);
				uint32_t add2 = 0x8b000000U | (regs_reg << 16) | (rNeg << 5);
				for (uint32_t d = 4; d <= 24 && o + d + 4 <= file_sz - rs_off; d += 4) {
					uint32_t wn = rd_le32(buf + rs_off + o + d);
					if ((wn & 0xffffffe0U) == add1 || (wn & 0xffffffe0U) == add2) {
						regs_delta = 0xc100U;
						got_delta = 1;
						break;
					}
				}
			}
			/* Find speed selection: ldr wA, [xDwc, #gmax]; ... ldr wB, [xDwc, #max]; sub wC, wA, #1; cmp wC, wB; csel */
			if (dwc_reg <= 30 && o + 24 < 0x140 &&
			    (w & 0xffc00000U) == 0xb9400000U && ((w >> 5) & 0x1fU) == dwc_reg) {
				uint32_t rA = w & 0x1fU;
				uint32_t offA = ((w >> 10) & 0xfffU) * 4U;
				for (uint32_t d = 4; d <= 12; d += 4) {
					if (o + d + 16 > file_sz - rs_off) break;
					uint32_t wB = rd_le32(buf + rs_off + o + d);
					uint32_t wSub = rd_le32(buf + rs_off + o + d + 4);
					uint32_t wCmp = rd_le32(buf + rs_off + o + d + 8);
					uint32_t wCsel = rd_le32(buf + rs_off + o + d + 12);
					if ((wB & 0xffc00000U) != 0xb9400000U || ((wB >> 5) & 0x1fU) != dwc_reg)
						continue;
					uint32_t rB = wB & 0x1fU;
					uint32_t offB = ((wB >> 10) & 0xfffU) * 4U;
					/* sub wC, wA, #1 */
					if ((wSub & 0xffffffe0U) != (0x51000400U | (rA << 5))) continue;
					uint32_t rC = wSub & 0x1fU;
					/* cmp wC, wB */
					if (wCmp != (0x6b00001fU | (rB << 16) | (rC << 5))) continue;
					/* csel w?, wA, wB, lo */
					if ((wCsel & 0xffffffe0U) != (0x1a803000U | (rB << 16) | (rA << 5))) continue;
					gmax_off = offA;
					max_off = offB;
					hook_off = o;
					spd_hits++;
					break;
				}
			}
		}
		if (dwc_reg > 30 || !got_regs || !got_delta || spd_hits != 1 ||
		    rs_off > file_sz || hook_off + 24 > file_sz - rs_off) {
			fprintf(stderr, "error: failed to analyze dwc3_gadget_run_stop (dwc=%u regs=%d delta=%d spd=%d)\n",
				dwc_reg, got_regs, got_delta, spd_hits);
			return -1;
		}
		abi->run_stop_dwc_gpr = dwc_reg;
		abi->dwc_regs_off = regs_off;
		abi->dwc_lluctl_off = 0xd024U - regs_delta;
		abi->dwc_gmax_speed_off = gmax_off;
		abi->dwc_max_speed_off = max_off;

		memset(&abi->probe_run_stop, 0, sizeof(abi->probe_run_stop));
		snprintf(abi->probe_run_stop.symbol_name, sizeof(abi->probe_run_stop.symbol_name),
			 "dwc3_gadget_run_stop");
		abi->probe_run_stop.enabled = 1U;
		abi->probe_run_stop.hook_off = hook_off;
		abi->probe_run_stop.expected_opcode = rd_le32(buf + rs_off + hook_off);
		for (uint32_t k = 0; k < 6; k++)
			probe_add_fp(&abi->probe_run_stop, hook_off + k * 4,
				     rd_le32(buf + rs_off + hook_off + k * 4));
	}

	/* --- Analyze dwc3_gadget_set_speed --- */
	{
		uint32_t drv_off = 0, hook_off = 0, dwc_reg = 0xffffffffU;
		uint32_t spd_reg = 1U;
		int got_drv = 0, got_str = 0, prologue_ok = 1;

		for (uint32_t o = 0; o < 0x50 && ss_off <= file_sz && o + 4 <= file_sz - ss_off; o += 4) {
			uint32_t w = rd_le32(buf + ss_off + o);
			if (!got_drv) {
				/* ldr xDwc, [x0, #drvdata_off] */
				if (o >= 4 && (w & 0xffc003e0U) == 0xf9400000U) {
					uint32_t off = ((w >> 10) & 0xfffU) * 8U;
					if (off >= 0x80U && off <= 0x200U) {
						dwc_reg = w & 0x1fU;
						drv_off = off;
						hook_off = o;
						got_drv = 1;
						continue;
					}
				}
				/* Verify every prologue instruction before hook_off leaves x0/w1 untouched:
				 * allow hint/PAC/BTI/NOP, stp/str to [sp,...], sub sp,sp,#imm, mov x29,sp */
				int is_hint   = ((w & 0xfffff01fU) == 0xd503201fU);
				int is_sp_stp = ((w & 0xfe4003e0U) == 0xa80003e0U); /* stp ..., [sp, ...] */
				int is_sp_str = ((w & 0xffc003e0U) == 0xf90003e0U); /* str ..., [sp, #imm] */
				int is_sp_sub = ((w & 0xffc003ffU) == 0xd10003ffU); /* sub sp, sp, #imm */
				int is_fp_mov = (w == 0x910003fdU);                 /* mov x29, sp */
				if (!is_hint && !is_sp_stp && !is_sp_str && !is_sp_sub && !is_fp_mov) {
					prologue_ok = 0;
					break;
				}
			} else {
				/* Track mov wS, w1 (0x2a0103e0 | rS) before store */
				if (spd_reg == 1U && (w & 0xffffffe0U) == 0x2a0103e0U)
					spd_reg = w & 0x1fU;
				/* Cross-check str w{spd_reg}, [xDwc, #dwc_gmax_speed_off] */
				if ((w & 0xffc003ffU) == (0xb9000000U | (dwc_reg << 5) | spd_reg) &&
				    ((w >> 10) & 0xfffU) * 4U == abi->dwc_gmax_speed_off) {
					got_str = 1;
					break;
				}
			}
		}
		if (!prologue_ok || !got_drv || !got_str ||
		    ss_off > file_sz || hook_off + 12 > file_sz - ss_off) {
			fprintf(stderr, "error: failed to analyze dwc3_gadget_set_speed (pro=%d drv=%d str=%d)\n",
				prologue_ok, got_drv, got_str);
			return -1;
		}
		abi->gadget_drvdata_off = drv_off;
		memset(&abi->probe_set_speed, 0, sizeof(abi->probe_set_speed));
		snprintf(abi->probe_set_speed.symbol_name, sizeof(abi->probe_set_speed.symbol_name),
			 "dwc3_gadget_set_speed");
		abi->probe_set_speed.enabled = 1U;
		abi->probe_set_speed.hook_off = hook_off;
		abi->probe_set_speed.expected_opcode = rd_le32(buf + ss_off + hook_off);
		probe_add_fp(&abi->probe_set_speed, hook_off, rd_le32(buf + ss_off + hook_off));
		probe_add_fp(&abi->probe_set_speed, hook_off + 4, rd_le32(buf + ss_off + hook_off + 4));
		probe_add_fp(&abi->probe_set_speed, hook_off + 8, rd_le32(buf + ss_off + hook_off + 8));
		/* Also fingerprint the store to dwc->gadget_max_speed (skipping bl instructions) */
		for (uint32_t o = hook_off + 12; o < 0x48 && o + 4 <= file_sz - ss_off; o += 4) {
			uint32_t w = rd_le32(buf + ss_off + o);
			if ((w & 0xfc000000U) == 0x94000000U) continue; /* skip bl */
			if (w == 0xd503233fU || w == 0xd50323bfU) continue; /* skip pac/aut */
			probe_add_fp(&abi->probe_set_speed, o, w);
			if (abi->probe_set_speed.num_words >= 6) break;
		}
	}

	/* --- Analyze dwc3_gadget_init -> dwc->gadget & gadget->max_speed --- */
	{
		int gi_hits = 0;
		for (uint32_t o = 0; o < 0x500 && gi_off <= file_sz && o + 12 <= file_sz - gi_off; o += 4) {
			uint32_t w0 = rd_le32(buf + gi_off + o);
			uint32_t w1 = rd_le32(buf + gi_off + o + 4);
			uint32_t w2 = rd_le32(buf + gi_off + o + 8);
			/* ldr wA, [xDwc, #dwc_max_speed_off] */
			if ((w0 & 0xffc00000U) != 0xb9400000U) continue;
			if (((w0 >> 10) & 0xfffU) * 4U != abi->dwc_max_speed_off) continue;
			uint32_t rA = w0 & 0x1fU;
			uint32_t rDwc = (w0 >> 5) & 0x1fU;
			/* ldr xB, [xDwc, #dwc_gadget_off] */
			if ((w1 & 0xffc00000U) != 0xf9400000U || ((w1 >> 5) & 0x1fU) != rDwc) continue;
			uint32_t rB = w1 & 0x1fU;
			uint32_t gad_off = ((w1 >> 10) & 0xfffU) * 8U;
			/* str wA, [xB, #gadget_max_speed_off] */
			if ((w2 & 0xffc00000U) != 0xb9000000U) continue;
			if ((w2 & 0x1fU) != rA || ((w2 >> 5) & 0x1fU) != rB) continue;
			uint32_t gms_off = ((w2 >> 10) & 0xfffU) * 4U;
			if (gad_off >= 0x100U && gad_off <= 0x600U && gms_off >= 0x20U && gms_off <= 0x100U) {
				abi->dwc_gadget_off = gad_off;
				abi->gadget_max_speed_off = gms_off;
				gi_hits++;
			}
		}
		if (gi_hits != 1) {
			fprintf(stderr, "error: expected 1 dwc->gadget/max_speed site in dwc3_gadget_init, got %d\n", gi_hits);
			return -1;
		}
	}
	return 0;
}

#endif /* USB_10G_IMAGE_H */
