/*
 * usb_10g_elf.h — ELF64 donor GKI .ko analyzer, dwc3-msm.ko disassembler
 * (dwc3_otg_start_host + dwc3_resume_work), and canonical ELF64 ET_REL
 * usb_10g_otg.ko synthesizer.
 */
#ifndef USB_10G_ELF_H
#define USB_10G_ELF_H

#include <dirent.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include "usb_10g_cfg.h"
#include "usb_10g_decomp.h"
#include "usb_10g_image.h"
#include "usb_10g_template_blob.h"

/* Minimal ELF64 constants (no <elf.h> needed on macOS host builds) */
#define U_ET_REL      1U
#define U_EM_AARCH64  183U
#define U_SHT_NULL    0U
#define U_SHT_PROGBITS 1U
#define U_SHT_SYMTAB  2U
#define U_SHT_STRTAB  3U
#define U_SHT_RELA    4U
#define U_SHT_NOTE    7U
#define U_SHT_NOBITS  8U

#define U_SHF_WRITE     0x1ULL
#define U_SHF_ALLOC     0x2ULL
#define U_SHF_EXECINSTR 0x4ULL
#define U_SHF_INFO_LINK 0x40ULL

#define U_STB_LOCAL   0U
#define U_STB_GLOBAL  1U
#define U_STT_NOTYPE  0U
#define U_STT_OBJECT  1U
#define U_STT_FUNC    2U
#define U_STT_SECTION 3U
#define U_R_AARCH64_ABS64 257U

struct elf_shdr {
	uint32_t sh_name;
	uint32_t sh_type;
	uint64_t sh_flags;
	uint64_t sh_addr;
	uint64_t sh_offset;
	uint64_t sh_size;
	uint32_t sh_link;
	uint32_t sh_info;
	uint64_t sh_addralign;
	uint64_t sh_entsize;
	const char *name;
};

struct elf_view {
	uint8_t         *buf;
	size_t           len;
	struct elf_shdr *secs;
	uint16_t         shnum;
	uint16_t         shstrndx;
	int              symtab_idx;
	int              strtab_idx;
};

static void elf_free(struct elf_view *ev)
{
	free(ev->secs);
	free(ev->buf);
	memset(ev, 0, sizeof(*ev));
}

static inline int elf_range_ok(uint64_t off, uint64_t sz, size_t total)
{
	return off <= (uint64_t)total && sz <= (uint64_t)total - off;
}

static inline int elf_sec_has_bytes(const struct elf_view *ev, int idx)
{
	if (idx < 0 || idx >= (int)ev->shnum) return 0;
	if (ev->secs[idx].sh_type == U_SHT_NOBITS) return 0;
	return elf_range_ok(ev->secs[idx].sh_offset, ev->secs[idx].sh_size, ev->len);
}

static const char *elf_str_at(const struct elf_view *ev, int sec_idx, uint32_t off)
{
	const struct elf_shdr *s;
	const uint8_t *p;
	if (!elf_sec_has_bytes(ev, sec_idx)) return NULL;
	s = &ev->secs[sec_idx];
	if ((uint64_t)off >= s->sh_size) return NULL;
	p = ev->buf + s->sh_offset + off;
	if (!memchr(p, '\0', (size_t)(s->sh_size - off))) return NULL;
	return (const char *)p;
}

static int elf_load(const char *path, struct elf_view *ev)
{
	uint64_t shoff, sht_sz;
	uint16_t shentsize, shnum, shstrndx;

	memset(ev, 0, sizeof(*ev));
	ev->symtab_idx = -1;
	ev->strtab_idx = -1;
	ev->buf = read_whole_file(path, &ev->len);
	if (!ev->buf || ev->len < 64) goto fail;
	if (memcmp(ev->buf, "\x7f""ELF", 4) != 0 || ev->buf[4] != 2 || ev->buf[5] != 1)
		goto fail;
	if (rd_le16(ev->buf + 16) != U_ET_REL || rd_le16(ev->buf + 18) != U_EM_AARCH64)
		goto fail;

	shoff = rd_le64(ev->buf + 40);
	shentsize = rd_le16(ev->buf + 58);
	shnum = rd_le16(ev->buf + 60);
	shstrndx = rd_le16(ev->buf + 62);
	if (shentsize < 64 || shnum == 0 || shstrndx >= shnum) goto fail;
	sht_sz = (uint64_t)shnum * (uint64_t)shentsize;
	if (!elf_range_ok(shoff, sht_sz, ev->len)) goto fail;

	ev->secs = (struct elf_shdr *)calloc(shnum, sizeof(struct elf_shdr));
	if (!ev->secs) goto fail;
	ev->shnum = shnum;
	ev->shstrndx = shstrndx;

	for (uint16_t i = 0; i < shnum; i++) {
		const uint8_t *p = ev->buf + shoff + (size_t)i * shentsize;
		struct elf_shdr *s = &ev->secs[i];
		s->sh_name      = rd_le32(p + 0);
		s->sh_type      = rd_le32(p + 4);
		s->sh_flags     = rd_le64(p + 8);
		s->sh_addr      = rd_le64(p + 16);
		s->sh_offset    = rd_le64(p + 24);
		s->sh_size      = rd_le64(p + 32);
		s->sh_link      = rd_le32(p + 40);
		s->sh_info      = rd_le32(p + 44);
		s->sh_addralign = rd_le64(p + 48);
		s->sh_entsize   = rd_le64(p + 56);
		if (s->sh_type != U_SHT_NOBITS && !elf_range_ok(s->sh_offset, s->sh_size, ev->len))
			goto fail;
	}
	if (!elf_sec_has_bytes(ev, shstrndx) || ev->secs[shstrndx].sh_size == 0)
		goto fail;
	for (uint16_t i = 0; i < shnum; i++) {
		struct elf_shdr *s = &ev->secs[i];
		const char *nm = elf_str_at(ev, shstrndx, s->sh_name);
		if (!nm) goto fail;
		s->name = nm;
		if (s->sh_type == U_SHT_SYMTAB) {
			if (s->sh_link >= shnum ||
			    ev->secs[s->sh_link].sh_type != U_SHT_STRTAB ||
			    !elf_sec_has_bytes(ev, (int)s->sh_link))
				goto fail;
			ev->symtab_idx = (int)i;
			ev->strtab_idx = (int)s->sh_link;
		}
	}
	return 0;
fail:
	elf_free(ev);
	return -1;
}

static int elf_find_sec(const struct elf_view *ev, const char *name)
{
	for (uint16_t i = 0; i < ev->shnum; i++) {
		if (strcmp(ev->secs[i].name, name) == 0)
			return (int)i;
	}
	return -1;
}

static int elf_find_sym(const struct elf_view *ev, const char *name,
			uint16_t *out_shndx, uint64_t *out_val, uint64_t *out_size)
{
	if (!elf_sec_has_bytes(ev, ev->symtab_idx) || !elf_sec_has_bytes(ev, ev->strtab_idx))
		return -1;
	const struct elf_shdr *st = &ev->secs[ev->symtab_idx];
	size_t n = (size_t)(st->sh_size / 24);
	for (size_t i = 0; i < n; i++) {
		const uint8_t *p = ev->buf + st->sh_offset + i * 24;
		uint32_t st_name = rd_le32(p);
		const char *sn = elf_str_at(ev, ev->strtab_idx, st_name);
		if (sn && strcmp(sn, name) == 0) {
			if (out_shndx) *out_shndx = rd_le16(p + 6);
			if (out_val)   *out_val   = rd_le64(p + 8);
			if (out_size)  *out_size  = rd_le64(p + 16);
			return (int)i;
		}
	}
	return -1;
}

static const char *elf_sym_name(const struct elf_view *ev, uint32_t idx)
{
	if (!elf_sec_has_bytes(ev, ev->symtab_idx) || !elf_sec_has_bytes(ev, ev->strtab_idx))
		return "";
	const struct elf_shdr *st = &ev->secs[ev->symtab_idx];
	if ((uint64_t)idx >= st->sh_size / 24ULL) return "";
	uint32_t st_name = rd_le32(ev->buf + st->sh_offset + (size_t)idx * 24);
	const char *sn = elf_str_at(ev, ev->strtab_idx, st_name);
	return sn ? sn : "";
}

/* -------------------- Donor GKI .ko ABI Extractor -------------------- */
struct donor_abi {
	char     path[512];
	char     vermagic[256];
	uint32_t this_module_size;
	uint32_t init_reloc_off;
	uint32_t exit_reloc_off;
	int      has_ext_versions;
	int      has_init_eh_frame;
	uint32_t crc_module_layout;
	uint32_t crc_printk;
	int      has_crc_printk;
	uint32_t kcfi_init;
	uint32_t kcfi_exit;
};

static int parse_donor_ko(const char *path, struct donor_abi *da)
{
	struct elf_view ev;
	int s_modinfo, s_this, s_vers, s_rela_this = -1;
	int init_cnt = 0, exit_cnt = 0, got_ml = 0;

	memset(da, 0, sizeof(*da));
	if (elf_load(path, &ev) != 0) return -1;
	if (!elf_sec_has_bytes(&ev, ev.symtab_idx) || !elf_sec_has_bytes(&ev, ev.strtab_idx)) {
		elf_free(&ev);
		return -1;
	}

	s_modinfo = elf_find_sec(&ev, ".modinfo");
	s_this = elf_find_sec(&ev, ".gnu.linkonce.this_module");
	s_vers = elf_find_sec(&ev, "__versions");
	if (!elf_sec_has_bytes(&ev, s_modinfo) ||
	    !elf_sec_has_bytes(&ev, s_this) ||
	    !elf_sec_has_bytes(&ev, s_vers)) {
		elf_free(&ev);
		return -1;
	}

	/* Extract vermagic */
	{
		const uint8_t *m = ev.buf + ev.secs[s_modinfo].sh_offset;
		size_t mlen = (size_t)ev.secs[s_modinfo].sh_size;
		size_t pos = 0;
		while (pos < mlen) {
			const char *s = (const char *)(m + pos);
			size_t sl = strnlen(s, mlen - pos);
			if (sl >= 9 && strncmp(s, "vermagic=", 9) == 0) {
				size_t vlen = sl - 9;
				if (vlen >= sizeof(da->vermagic)) vlen = sizeof(da->vermagic) - 1;
				memcpy(da->vermagic, s + 9, vlen);
				da->vermagic[vlen] = '\0';
				break;
			}
			pos += sl + 1;
		}
		if (da->vermagic[0] == '\0') { elf_free(&ev); return -1; }
	}

	if (ev.secs[s_this].sh_size < 0x200ULL || ev.secs[s_this].sh_size > 0x2000ULL) {
		elf_free(&ev);
		return -1;
	}
	da->this_module_size = (uint32_t)ev.secs[s_this].sh_size;

	/* Verify donor's own module name at +0x18 is non-empty printable ASCII (len 1..55) */
	{
		const uint8_t *nm = ev.buf + ev.secs[s_this].sh_offset + 0x18;
		size_t nlen = strnlen((const char *)nm, 56);
		if (nlen < 1 || nlen > 55) { elf_free(&ev); return -1; }
		for (size_t i = 0; i < nlen; i++) {
			if (nm[i] < 0x21 || nm[i] > 0x7e) { elf_free(&ev); return -1; }
		}
	}

	/* Locate .rela.gnu.linkonce.this_module by sh_info */
	for (uint16_t i = 0; i < ev.shnum; i++) {
		if (ev.secs[i].sh_type == U_SHT_RELA && (int)ev.secs[i].sh_info == s_this) {
			s_rela_this = (int)i;
			break;
		}
	}
	if (!elf_sec_has_bytes(&ev, s_rela_this) ||
	    ev.secs[s_rela_this].sh_link != (uint32_t)ev.symtab_idx ||
	    (ev.secs[s_rela_this].sh_size % 24ULL) != 0ULL) {
		elf_free(&ev);
		return -1;
	}

	{
		const struct elf_shdr *rs = &ev.secs[s_rela_this];
		size_t n = (size_t)(rs->sh_size / 24ULL);
		for (size_t i = 0; i < n; i++) {
			const uint8_t *p = ev.buf + rs->sh_offset + i * 24;
			uint64_t r_off = rd_le64(p);
			uint64_t r_info = rd_le64(p + 8);
			int64_t r_addend = (int64_t)rd_le64(p + 16);
			uint32_t r_type = (uint32_t)(r_info & 0xffffffffULL);
			uint32_t sym_idx = (uint32_t)(r_info >> 32);
			const char *sn = elf_sym_name(&ev, sym_idx);
			if (strcmp(sn, "init_module") == 0) {
				if (r_type != U_R_AARCH64_ABS64 || r_addend != 0 ||
				    (r_off & 7ULL) != 0ULL || r_off > (uint64_t)da->this_module_size - 8ULL) {
					elf_free(&ev);
					return -1;
				}
				da->init_reloc_off = (uint32_t)r_off;
				init_cnt++;
			} else if (strcmp(sn, "cleanup_module") == 0) {
				if (r_type != U_R_AARCH64_ABS64 || r_addend != 0 ||
				    (r_off & 7ULL) != 0ULL || r_off > (uint64_t)da->this_module_size - 8ULL) {
					elf_free(&ev);
					return -1;
				}
				da->exit_reloc_off = (uint32_t)r_off;
				exit_cnt++;
			}
		}
	}
	if (init_cnt != 1 || exit_cnt != 1 || da->init_reloc_off == da->exit_reloc_off) {
		elf_free(&ev);
		return -1;
	}

	/* Read kCFI tags at [init_module - 4] and [cleanup_module - 4] */
	{
		uint16_t ish = 0, esh = 0;
		uint64_t ival = 0, eval = 0;
		if (elf_find_sym(&ev, "init_module", &ish, &ival, NULL) < 0 ||
		    elf_find_sym(&ev, "cleanup_module", &esh, &eval, NULL) < 0 ||
		    !elf_sec_has_bytes(&ev, ish) || !elf_sec_has_bytes(&ev, esh) ||
		    (ival & 3ULL) != 0ULL || (eval & 3ULL) != 0ULL ||
		    ival < 4 || eval < 4 ||
		    ival > ev.secs[ish].sh_size || eval > ev.secs[esh].sh_size) {
			elf_free(&ev);
			return -1;
		}
		da->kcfi_init = rd_le32(ev.buf + ev.secs[ish].sh_offset + ival - 4);
		da->kcfi_exit = rd_le32(ev.buf + ev.secs[esh].sh_offset + eval - 4);
	}

	/* Parse 64-byte __versions entries */
	{
		const struct elf_shdr *vs = &ev.secs[s_vers];
		if ((vs->sh_size % 64) != 0) { elf_free(&ev); return -1; }
		size_t n = (size_t)(vs->sh_size / 64);
		for (size_t i = 0; i < n; i++) {
			const uint8_t *e = ev.buf + vs->sh_offset + i * 64;
			uint32_t crc = (uint32_t)rd_le64(e);
			const char *nm = (const char *)(e + 8);
			if (strncmp(nm, "module_layout", 56) == 0) {
				da->crc_module_layout = crc;
				got_ml = 1;
			} else if (strncmp(nm, "_printk", 56) == 0) {
				da->crc_printk = crc;
				da->has_crc_printk = 1;
			}
		}
	}
	if (!got_ml) { elf_free(&ev); return -1; }

	da->has_ext_versions = (elf_find_sec(&ev, "__version_ext_crcs") >= 0 &&
				elf_find_sec(&ev, "__version_ext_names") >= 0);
	da->has_init_eh_frame = (elf_find_sec(&ev, ".init.eh_frame") >= 0);
	snprintf(da->path, sizeof(da->path), "%s", path);
	elf_free(&ev);
	return 0;
}

static int find_donor_in_dir(const char *dirpath, struct donor_abi *da, int depth)
{
	DIR *d;
	struct dirent *ent;
	if (depth > 5) return -1;
	d = opendir(dirpath);
	if (!d) return -1;
	while ((ent = readdir(d)) != NULL) {
		char sub[512];
		struct stat st;
		size_t len;
		if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0)
			continue;
		if (snprintf(sub, sizeof(sub), "%s/%s", dirpath, ent->d_name) >= (int)sizeof(sub))
			continue;
		if (stat(sub, &st) != 0) continue;
		if (S_ISDIR(st.st_mode)) {
			if (find_donor_in_dir(sub, da, depth + 1) == 0) {
				closedir(d);
				return 0;
			}
		} else if (S_ISREG(st.st_mode)) {
			len = strlen(ent->d_name);
			if (len > 3 && strcmp(ent->d_name + len - 3, ".ko") == 0) {
				if (parse_donor_ko(sub, da) == 0 && da->has_crc_printk) {
					closedir(d);
					return 0;
				}
			}
		}
	}
	closedir(d);
	return -1;
}

static int load_donor_abi(const char *path_or_dir, struct donor_abi *da)
{
	struct stat st;
	if (stat(path_or_dir, &st) != 0) {
		fprintf(stderr, "error: cannot stat donor path '%s'\n", path_or_dir);
		return -1;
	}
	if (S_ISDIR(st.st_mode)) {
		if (find_donor_in_dir(path_or_dir, da, 0) != 0) {
			fprintf(stderr, "error: no suitable GKI donor .ko found under '%s'\n", path_or_dir);
			return -1;
		}
		return 0;
	}
	if (parse_donor_ko(path_or_dir, da) != 0) {
		fprintf(stderr, "error: donor '%s' missing required GKI ABI sections/symbols\n", path_or_dir);
		return -1;
	}
	return 0;
}

/* -------------------- dwc3-msm.ko Analyzer -------------------- */
static uint8_t *build_text_dirty_mask(const struct elf_view *ev, int text_idx, size_t *out_nwords)
{
	if (!elf_sec_has_bytes(ev, text_idx) || !elf_sec_has_bytes(ev, ev->symtab_idx))
		return NULL;
	size_t tsz = (size_t)ev->secs[text_idx].sh_size;
	size_t nwords = tsz / 4;
	uint8_t *dirty = (uint8_t *)calloc(nwords + 1, 1);
	const uint8_t *tbuf = ev->buf + ev->secs[text_idx].sh_offset;
	int s_alt = elf_find_sec(ev, ".altinstructions");
	size_t symtab_n = (size_t)(ev->secs[ev->symtab_idx].sh_size / 24ULL);

	if (!dirty) return NULL;

	/* Mark all paciasp/autiasp words (patched by PAC-to-SCS) */
	for (size_t i = 0; i < nwords; i++) {
		uint32_t w = rd_le32(tbuf + i * 4);
		if (w == 0xd503233fU || w == 0xd50323bfU) dirty[i] = 1;
	}

	/* Mark all .rela.text offsets */
	for (uint16_t i = 0; i < ev->shnum; i++) {
		if (ev->secs[i].sh_type == U_SHT_RELA && (int)ev->secs[i].sh_info == text_idx &&
		    elf_sec_has_bytes(ev, (int)i)) {
			size_t n = (size_t)(ev->secs[i].sh_size / 24ULL);
			for (size_t j = 0; j < n; j++) {
				uint64_t roff = rd_le64(ev->buf + ev->secs[i].sh_offset + j * 24);
				if (roff / 4 < nwords) dirty[roff / 4] = 1;
			}
		}
	}

	/* Mark all .rela.altinstructions targets inside .text */
	if (s_alt >= 0 && elf_sec_has_bytes(ev, s_alt)) {
		const uint8_t *alt_buf = ev->buf + ev->secs[s_alt].sh_offset;
		size_t alt_sz = (size_t)ev->secs[s_alt].sh_size;
		for (uint16_t i = 0; i < ev->shnum; i++) {
			if (ev->secs[i].sh_type == U_SHT_RELA && (int)ev->secs[i].sh_info == s_alt &&
			    elf_sec_has_bytes(ev, (int)i)) {
				size_t n = (size_t)(ev->secs[i].sh_size / 24ULL);
				for (size_t j = 0; j < n; j++) {
					const uint8_t *rp = ev->buf + ev->secs[i].sh_offset + j * 24;
					uint64_t roff = rd_le64(rp);
					uint64_t rinfo = rd_le64(rp + 8);
					int64_t radd = (int64_t)rd_le64(rp + 16);
					uint32_t sym_idx = (uint32_t)(rinfo >> 32);
					if ((size_t)sym_idx >= symtab_n) continue;
					const uint8_t *sp = ev->buf + ev->secs[ev->symtab_idx].sh_offset +
							    (size_t)sym_idx * 24;
					uint16_t ssh = rd_le16(sp + 6);
					uint64_t sval = rd_le64(sp + 8);
					if ((int)ssh == text_idx && (roff % 12) == 0 &&
					    roff <= alt_sz && 12 <= alt_sz - roff) {
						if (sval > (uint64_t)tsz) continue;
						int64_t target = (int64_t)sval + radd;
						uint8_t orig_len = alt_buf[roff + 10];
						uint32_t span = (orig_len >= 4) ? orig_len : 4;
						for (uint32_t d = 0; d < span; d += 4) {
							if (target >= 0 &&
							    (uint64_t)target <= (uint64_t)tsz &&
							    d < tsz - (size_t)target) {
								size_t wi = ((size_t)target + d) / 4;
								if (wi < nwords) dirty[wi] = 1;
							}
						}
					}
				}
			}
		}
	}

	*out_nwords = nwords;
	return dirty;
}

static int decode_cond_branch_target(uint32_t pc, uint32_t w, uint32_t fn_sz,
				     uint32_t *out_tgt, int *out_kind)
{
	/* kind: 1=b.eq, 2=cbnz, 3=tbnz, 4=tbz */
	int64_t delta = 0;
	int kind = 0;
	if ((w & 0xff00001fU) == 0x54000000U) { /* b.eq */
		uint32_t u19 = (w >> 5) & 0x7ffffU;
		int32_t imm19 = (u19 & 0x40000U) ? (int32_t)(u19 | ~0x7ffffU) : (int32_t)u19;
		delta = (int64_t)imm19 * 4LL;
		kind = 1;
	} else if ((w & 0x7f000000U) == 0x35000000U) { /* cbnz */
		uint32_t u19 = (w >> 5) & 0x7ffffU;
		int32_t imm19 = (u19 & 0x40000U) ? (int32_t)(u19 | ~0x7ffffU) : (int32_t)u19;
		delta = (int64_t)imm19 * 4LL;
		kind = 2;
	} else if ((w & 0x7f000000U) == 0x37000000U) { /* tbnz */
		uint32_t u14 = (w >> 5) & 0x3fffU;
		int32_t imm14 = (u14 & 0x2000U) ? (int32_t)(u14 | ~0x3fffU) : (int32_t)u14;
		delta = (int64_t)imm14 * 4LL;
		kind = 3;
	} else if ((w & 0x7f000000U) == 0x36000000U) { /* tbz */
		uint32_t u14 = (w >> 5) & 0x3fffU;
		int32_t imm14 = (u14 & 0x2000U) ? (int32_t)(u14 | ~0x3fffU) : (int32_t)u14;
		delta = (int64_t)imm14 * 4LL;
		kind = 4;
	} else {
		return 0;
	}
	int64_t tgt = (int64_t)pc + delta;
	if (tgt < 0 || (uint64_t)tgt >= (uint64_t)fn_sz) return 0;
	*out_tgt = (uint32_t)tgt;
	*out_kind = kind;
	return 1;
}

/* Conservative check whether an AArch64 instruction writes GPR `reg` (0..28) */
static int aarch64_insn_writes_reg(uint32_t w, uint32_t reg)
{
	uint32_t rd = w & 0x1fU;
	uint32_t rn = (w >> 5) & 0x1fU;
	uint32_t rt2 = (w >> 10) & 0x1fU;

	/* Unconditional branch / call (AAPCS64 callee-saved x19..x28 preserved across bl) */
	if ((w & 0x7c000000U) == 0x14000000U) {
		if ((w & 0x80000000U) != 0U && reg < 19U) return 1; /* bl clobbers x0..x18 */
		return 0;
	}
	/* Conditional branches, cbz/cbnz, tbz/tbnz */
	if ((w & 0xff000010U) == 0x54000000U ||
	    (w & 0x7e000000U) == 0x34000000U ||
	    (w & 0x7e000000U) == 0x36000000U)
		return 0;
	/* Unconditional branch register (br/blr/ret) */
	if ((w & 0xfe000000U) == 0xd6000000U) {
		if ((w & 0xfffffc1fU) == 0xd63f0000U && reg < 19U) return 1; /* blr clobbers x0..x18 */
		return 0;
	}
	/* Hints / barriers / msr / sys (mrs is 0xd5300000 and writes rd) */
	if ((w & 0xff000000U) == 0xd5000000U) {
		if ((w & 0xfff00000U) == 0xd5300000U) return rd == reg;
		return 0;
	}
	/* Load/store pair (ldp/stp/ldnp/stnp) */
	if ((w & 0x3a000000U) == 0x28000000U) {
		int is_load = ((w & 0x00400000U) != 0U);
		uint32_t mode = (w >> 23) & 3U; /* 1=post, 3=pre writeback */
		if ((mode == 1U || mode == 3U) && rn == reg) return 1;
		if (is_load && (rd == reg || rt2 == reg)) return 1;
		return 0;
	}
	/* Single load/store unsigned offset / unscaled / pre / post / reg */
	if ((w & 0x3b000000U) == 0x38000000U || (w & 0x3b000000U) == 0x39000000U) {
		uint32_t opc = (w >> 22) & 3U; /* 0 = store; 1,2,3 = load */
		int is_uimm = ((w & 0x01000000U) != 0U);
		if (!is_uimm) {
			uint32_t idx = (w >> 10) & 3U; /* 1=post, 3=pre writeback */
			if ((idx == 1U || idx == 3U) && rn == reg) return 1;
		}
		if (opc != 0U && rd == reg) return 1;
		return 0;
	}
	/* Load/store exclusive / atomic: conservative check on rd / rs */
	if ((w & 0x3f000000U) == 0x08000000U) {
		uint32_t rs = (w >> 16) & 0x1fU;
		if (rd == reg) return 1;
		if ((w & 0x00400000U) == 0U && rs == reg) return 1; /* stxr status reg */
		return 0;
	}
	/* All other instructions (data-processing, adrp, mov, etc.): check rd */
	return rd == reg;
}

static void add_clean_fp(struct usb10g_probe_cfg *pc, const uint8_t *tbuf,
			 const uint8_t *dirty, uint32_t fn_off, uint32_t rel_off)
{
	size_t wi = (size_t)(fn_off + rel_off) / 4;
	if (dirty[wi]) return;
	probe_add_fp(pc, rel_off, rd_le32(tbuf + fn_off + rel_off));
}

static int analyze_dwc3_msm_ko(const char *ko_path, int dual_role,
			       const struct image_abi *iabi, struct usb10g_synth_cfg *cfg)
{
	struct elf_view ev;
	uint16_t fn_sh = 0;
	uint64_t fn_val = 0, fn_sz = 0;
	uint8_t *dirty = NULL;
	size_t nwords = 0;
	const uint8_t *tbuf;
	uint32_t mdwc_dwc3_off = 0, pdev_drv_off_proven = 0;

	if (elf_load(ko_path, &ev) != 0) {
		fprintf(stderr, "error: failed to load dwc3-msm.ko '%s'\n", ko_path);
		return -1;
	}
	if (elf_find_sym(&ev, "dwc3_otg_start_host", &fn_sh, &fn_val, &fn_sz) < 0 ||
	    !elf_sec_has_bytes(&ev, fn_sh) || (fn_val & 3ULL) != 0ULL ||
	    fn_sz < 0x40ULL || fn_val > ev.secs[fn_sh].sh_size ||
	    fn_sz > ev.secs[fn_sh].sh_size - fn_val ||
	    fn_val > UINT32_MAX || fn_sz > UINT32_MAX) {
		fprintf(stderr, "error: valid dwc3_otg_start_host slice not found in '%s'\n", ko_path);
		elf_free(&ev);
		return -1;
	}
	tbuf = ev.buf + ev.secs[fn_sh].sh_offset;
	dirty = build_text_dirty_mask(&ev, fn_sh, &nwords);
	if (!dirty) { elf_free(&ev); return -1; }

	/* ---------- Analyze dwc3_resume_work first (Probe 1, dual_role only) ---------- */
	if (dual_role) {
		uint16_t rw_sh = 0;
		uint64_t rw_val = 0, rw_sz = 0;
		uint32_t rw_off, sz;
		uint32_t work_gpr = 0xffffffffU, work_struct_off = 0;
		uint32_t hook_off = 0, hwspeed_rel = 0, dwc3_sub = 0, pdev_drv_off = 0;
		int rw_hits = 0, woff_hits = 0;

		if (elf_find_sym(&ev, "dwc3_resume_work", &rw_sh, &rw_val, &rw_sz) < 0 ||
		    rw_sh != fn_sh || !elf_sec_has_bytes(&ev, rw_sh) ||
		    (rw_val & 3ULL) != 0ULL || rw_sz < 0x80ULL ||
		    rw_val > ev.secs[rw_sh].sh_size ||
		    rw_sz > ev.secs[rw_sh].sh_size - rw_val ||
		    rw_val > UINT32_MAX || rw_sz > UINT32_MAX) {
			fprintf(stderr, "error: valid dwc3_resume_work slice not found in '%s'\n", ko_path);
			goto fail;
		}
		rw_off = (uint32_t)rw_val;
		sz = (uint32_t)rw_sz;

		for (uint32_t o = 4; o < 0x40 && o + 4 <= sz; o += 4) {
			uint32_t w = rd_le32(tbuf + rw_off + o);
			if ((w & 0xffffffe0U) == 0xaa0003e0U) /* mov xWork, x0 */
				work_gpr = w & 0x1fU;
			/* sub xMdwc, x0, #work_struct_off */
			if ((w & 0xffc003e0U) == 0xd1000000U) {
				uint32_t imm = (w >> 10) & 0xfffU;
				if (imm >= 0x100U && imm <= 0x600U) {
					work_struct_off = imm;
					woff_hits++;
				}
			}
		}
		if (work_gpr > 30 || woff_hits != 1) {
			fprintf(stderr, "error: dwc3_resume_work prologue analysis failed (gpr=%u woff_hits=%d)\n",
				work_gpr, woff_hits);
			goto fail;
		}

		/* Match uniquely: sub xT, xWork, #sub; ldr xP, [xT]; ldr wV, [xWork, #hws]; cbz xP; ldr xD, [xP, #drv]; str wV, [xD, #max] */
		for (uint32_t o = 0x40; o + 24 <= sz; o += 4) {
			uint32_t w0 = rd_le32(tbuf + rw_off + o);
			uint32_t w1 = rd_le32(tbuf + rw_off + o + 4);
			uint32_t w2 = rd_le32(tbuf + rw_off + o + 8);
			uint32_t w3 = rd_le32(tbuf + rw_off + o + 12);
			uint32_t w4 = rd_le32(tbuf + rw_off + o + 16);
			uint32_t w5 = rd_le32(tbuf + rw_off + o + 20);
			if ((w0 & 0xffc003e0U) != (0xd1000000U | (work_gpr << 5))) continue;
			uint32_t rT = w0 & 0x1fU;
			uint32_t sub_imm = (w0 >> 10) & 0xfffU;
			if ((w1 & 0xffffffe0U) != (0xf9400000U | (rT << 5))) continue;
			uint32_t rP = w1 & 0x1fU;
			if ((w2 & 0xffc003e0U) != (0xb9400000U | (work_gpr << 5))) continue;
			uint32_t rV = w2 & 0x1fU;
			uint32_t hws = ((w2 >> 10) & 0xfffU) * 4U;
			if ((w3 & 0xff00001fU) != (0xb4000000U | rP)) continue;
			if ((w4 & 0xffc003e0U) != (0xf9400000U | (rP << 5))) continue;
			uint32_t rD = w4 & 0x1fU;
			uint32_t pdrv = ((w4 >> 10) & 0xfffU) * 8U;
			if ((w5 & 0xffc003ffU) != (0xb9000000U | (rD << 5) | rV)) continue;
			if (((w5 >> 10) & 0xfffU) * 4U != iabi->dwc_max_speed_off) continue;

			dwc3_sub = sub_imm;
			hwspeed_rel = hws;
			pdev_drv_off = pdrv;
			hook_off = o + 8; /* ldr wV, [xWork, #hwspeed_rel] */
			rw_hits++;
		}
		if (rw_hits != 1 || work_struct_off <= dwc3_sub) {
			fprintf(stderr, "error: expected 1 hw_supp_speed copy in dwc3_resume_work, found %d\n", rw_hits);
			goto fail;
		}

		mdwc_dwc3_off = work_struct_off - dwc3_sub;
		pdev_drv_off_proven = pdev_drv_off;

		cfg->resume_work_gpr = work_gpr;
		cfg->resume_hwspeed_off = hwspeed_rel;
		cfg->mdwc_hwspeed_off = work_struct_off + hwspeed_rel;
		cfg->resume_dwc3_sub = dwc3_sub;
		cfg->pdev_drvdata_off = pdev_drv_off;

		{
			struct usb10g_probe_cfg *p1 = &cfg->probes[1];
			memset(p1, 0, sizeof(*p1));
			snprintf(p1->symbol_name, sizeof(p1->symbol_name), "dwc3_resume_work");
			p1->enabled = 1U;
			p1->hook_off = hook_off;
			p1->expected_opcode = rd_le32(tbuf + rw_off + hook_off);
			if (dirty[(rw_off + hook_off) / 4]) {
				fprintf(stderr, "error: dwc3_resume_work hook +0x%x is relocated/patched\n", hook_off);
				goto fail;
			}
			for (int k = -2; k <= 3; k++) {
				int64_t ro = (int64_t)hook_off + (int64_t)k * 4;
				if (ro >= 0 && (uint64_t)ro + 4 <= sz)
					add_clean_fp(p1, tbuf, dirty, rw_off, (uint32_t)ro);
			}
			if (p1->num_words < 6) {
				fprintf(stderr, "error: insufficient clean fingerprint words for dwc3_resume_work (%u)\n", p1->num_words);
				goto fail;
			}
		}
	}

	/* ---------- Analyze dwc3_otg_start_host (Probe 0) ---------- */
	{
		uint32_t fn_off = (uint32_t)fn_val;
		uint32_t sz = (uint32_t)fn_sz;
		uint32_t d024_off = 0, bit10_off = 0;
		int d024_cnt = 0;
		uint32_t mdwc_reg = 0xffffffffU, base_off = 0, base_insn_off = 0;
		uint32_t ssphy_off = USB10G_NO_OFFSET, ssphy_flags_off = 0;
		uint32_t ssphy_insn_off = 0, flags_insn_off = 0, tbz_insn_off = 0;
		uint32_t hook_off = 0, clear_gpr = 0xffffffffU;
		uint32_t mov_mdwc_off = 0, dwc_gpr = 31U;
		int got_hook = 0;

		/* 1. Locate unique movz w*, #0xd024 */
		for (uint32_t o = 0; o + 4 <= sz; o += 4) {
			uint32_t w = rd_le32(tbuf + fn_off + o);
			if ((w & 0xffffffe0U) == 0x529a0480U) {
				d024_off = o;
				d024_cnt++;
			}
		}
		if (d024_cnt != 1) {
			fprintf(stderr, "error: expected 1 mov w*, #0xd024 in dwc3_otg_start_host, got %d\n", d024_cnt);
			goto fail;
		}

		/* 2. Confirm BIT(10) (0x400) within +4..+24: movz w*, #0x400 OR orr w*, w*, #0x400 */
		for (uint32_t d = 4; d <= 24 && d024_off + d + 4 <= sz; d += 4) {
			uint32_t w = rd_le32(tbuf + fn_off + d024_off + d);
			if ((w & 0xffffffe0U) == 0x52808000U || (w & 0xfffffc00U) == 0x32160000U) {
				bit10_off = d024_off + d;
				break;
			}
		}
		if (bit10_off == 0) {
			fprintf(stderr, "error: BIT(10) (0x400) instruction not found near 0xd024\n");
			goto fail;
		}

		/* 3. Walk backward from d024_off to find ldr x*, [xMdwc, #base_off] */
		for (uint32_t d = 4; d <= 16 && d024_off >= d; d += 4) {
			uint32_t w = rd_le32(tbuf + fn_off + d024_off - d);
			if ((w & 0xffc00000U) == 0xf9400000U) {
				mdwc_reg = (w >> 5) & 0x1fU;
				base_off = ((w >> 10) & 0xfffU) * 8U;
				base_insn_off = d024_off - d;
				break;
			}
		}
		if (mdwc_reg > 30) {
			fprintf(stderr, "error: failed to locate mdwc->base load before 0xd024\n");
			goto fail;
		}

		/* 4. Check Pattern A (6.1 houji inline guard: unique tst wR, wM; b.eq > bit10_off) */
		{
			int pat_a_hits = 0;
			uint32_t pa_hook = 0, pa_gpr = 0xffffffffU;
			for (uint32_t d = 4; d <= 48 && d024_off >= d; d += 4) {
				uint32_t boff = d024_off - d;
				uint32_t wb = rd_le32(tbuf + fn_off + boff);
				uint32_t tgt = 0;
				int kind = 0;
				if (!decode_cond_branch_target(boff, wb, sz, &tgt, &kind)) continue;
				if (kind == 1 && tgt > bit10_off && boff >= 4) {
					uint32_t prev = rd_le32(tbuf + fn_off + boff - 4);
					if ((prev & 0xffe0fc1fU) == 0x6a00001fU) { /* tst wRn, wRm */
						uint32_t cg = (prev >> 5) & 0x1fU;
						if (cg < 31U && cg != mdwc_reg) {
							pa_hook = boff - 4;
							pa_gpr = cg;
							pat_a_hits++;
						}
					}
				}
			}
			if (pat_a_hits > 1) {
				fprintf(stderr, "error: ambiguous Pattern A tst/b.eq candidates (%d)\n", pat_a_hits);
				goto fail;
			}
			if (pat_a_hits == 1) {
				hook_off = pa_hook;
				clear_gpr = pa_gpr;
				ssphy_off = USB10G_NO_OFFSET;
				got_hook = 1;
			}
		}

		/* 5. Otherwise Pattern B (6.12 cmp+b.eq) or Pattern C (6.6 cbnz/tbnz) */
		if (!got_hook) {
			uint32_t scan_lo = (base_insn_off > 0x40) ? (base_insn_off - 0x40) : 0;
			int got_tbz = 0, got_fl = 0, got_ss = 0;
			uint32_t tbz_reg = 0xffffffffU, fl_base_reg = 0xffffffffU;

			/* Verify complete data-flow:
			 *   ldr  x{fl_base_reg}, [x{mdwc_reg}, #ssphy_off]
			 *   ldrb w{tbz_reg},     [x{fl_base_reg}, #ssphy_flags_off]
			 *   tbz  w{tbz_reg}, #0, <outside 0xd024 block> */
			for (uint32_t o = base_insn_off - 4; o >= scan_lo; o -= 4) {
				uint32_t w = rd_le32(tbuf + fn_off + o);
				if (!got_tbz) {
					if ((w & 0xfff80000U) == 0x36000000U) {
						uint32_t tgt = 0;
						int kind = 0;
						if (decode_cond_branch_target(o, w, sz, &tgt, &kind) &&
						    kind == 4 && !(tgt > o && tgt <= bit10_off)) {
							tbz_reg = w & 0x1fU;
							tbz_insn_off = o;
							got_tbz = 1;
						}
					}
				} else if (!got_fl) {
					if ((w & 0xffc00000U) == 0x39400000U &&
					    (w & 0x1fU) == tbz_reg) {
						fl_base_reg = (w >> 5) & 0x1fU;
						ssphy_flags_off = (w >> 10) & 0xfffU;
						flags_insn_off = o;
						got_fl = 1;
					} else if (aarch64_insn_writes_reg(w, tbz_reg)) {
						break; /* tbz_reg clobbered before flags load */
					}
				} else if (!got_ss) {
					if ((w & 0xffc00000U) == 0xf9400000U &&
					    ((w >> 5) & 0x1fU) == mdwc_reg &&
					    (w & 0x1fU) == fl_base_reg) {
						ssphy_off = ((w >> 10) & 0xfffU) * 8U;
						ssphy_insn_off = o;
						got_ss = 1;
						break;
					} else if (aarch64_insn_writes_reg(w, fl_base_reg)) {
						break; /* fl_base_reg clobbered before ss_phy load */
					}
				}
				if (o == 0) break;
			}
			if (!got_ss) {
				fprintf(stderr, "error: failed to prove ss_phy->flags->tbz data-flow before 0xd024\n");
				goto fail;
			}
			/* Walk back from ssphy_insn_off to basic-block boundary (unconditional b or ret) */
			uint32_t bb_start = ssphy_insn_off;
			for (uint32_t o = ssphy_insn_off; o >= 4; o -= 4) {
				uint32_t w = rd_le32(tbuf + fn_off + o - 4);
				if ((w & 0xfc000000U) == 0x14000000U || w == 0xd65f03c0U) {
					bb_start = o;
					break;
				}
				if (ssphy_insn_off - o > 0x60) {
					bb_start = o;
					break;
				}
			}
			/* Find unique conditional branch jumping into [bb_start .. ssphy_insn_off] */
			int br_hits = 0;
			for (uint32_t o = 4; o + 4 <= sz; o += 4) {
				uint32_t w = rd_le32(tbuf + fn_off + o);
				uint32_t tgt = 0;
				int kind = 0;
				if (!decode_cond_branch_target(o, w, sz, &tgt, &kind)) continue;
				if (tgt < bb_start || tgt > ssphy_insn_off) continue;
				if (kind == 1 && o >= 8) { /* b.eq preceded by cmp wR, #1 + ldrb wR, [xMdwc, #gen1] */
					uint32_t w_cmp = rd_le32(tbuf + fn_off + o - 4);
					uint32_t w_ldrb = rd_le32(tbuf + fn_off + o - 8);
					uint32_t cg = (w_cmp >> 5) & 0x1fU;
					if ((w_cmp & 0xfffffc1fU) == 0x7100041fU &&
					    (w_ldrb & 0xffc00000U) == 0x39400000U &&
					    ((w_ldrb >> 5) & 0x1fU) == mdwc_reg &&
					    (w_ldrb & 0x1fU) == cg && cg != mdwc_reg) {
						hook_off = o - 4;
						clear_gpr = cg;
						br_hits++;
					}
				} else if ((kind == 2 || kind == 3) && o >= 4) { /* cbnz/tbnz preceded by ldrb */
					uint32_t w_ldrb = rd_le32(tbuf + fn_off + o - 4);
					uint32_t rt = w & 0x1fU;
					if ((w_ldrb & 0xffc00000U) == 0x39400000U &&
					    ((w_ldrb >> 5) & 0x1fU) == mdwc_reg &&
					    (w_ldrb & 0x1fU) == rt && rt != mdwc_reg) {
						hook_off = o;
						clear_gpr = rt;
						br_hits++;
					}
				}
			}
			if (br_hits != 1) {
				fprintf(stderr, "error: expected 1 host_force_gen1 branch, found %d\n", br_hits);
				goto fail;
			}
			got_hook = 1;
		}
		if (!got_hook) goto fail;

		/* 6. Verify mov x{mdwc_reg}, x0 in prologue; in dual_role prove otg_dwc_gpr + liveness */
		{
			uint32_t pdev_reg = 0xffffffffU, dwc_load_off = 0;
			int dwc_hits = 0;

			for (uint32_t o = 4; o < 0x40 && o + 4 <= sz; o += 4) {
				uint32_t w = rd_le32(tbuf + fn_off + o);
				if (w == (0xaa0003e0U | mdwc_reg))
					mov_mdwc_off = o;
				if (dual_role) {
					/* ldr xPdev, [x0|xMdwc, #mdwc_dwc3_off] */
					if (pdev_reg > 30 && (w & 0xffc00000U) == 0xf9400000U &&
					    (((w >> 5) & 0x1fU) == 0U || ((w >> 5) & 0x1fU) == mdwc_reg) &&
					    ((w >> 10) & 0xfffU) * 8U == mdwc_dwc3_off) {
						pdev_reg = w & 0x1fU;
					} else if (pdev_reg <= 30 && (w & 0xffc00000U) == 0xf9400000U &&
						   ((w >> 5) & 0x1fU) == pdev_reg &&
						   ((w >> 10) & 0xfffU) * 8U == pdev_drv_off_proven) {
						uint32_t cand = w & 0x1fU;
						if (cand >= 19U && cand <= 28U &&
						    cand != mdwc_reg && cand != clear_gpr) {
							dwc_gpr = cand;
							dwc_load_off = o;
							dwc_hits++;
						}
					}
				}
			}
			if (mov_mdwc_off == 0) {
				fprintf(stderr, "error: prologue mov x%u, x0 not found in dwc3_otg_start_host\n", mdwc_reg);
				goto fail;
			}
			if (dual_role) {
				if (dwc_hits != 1 || dwc_load_off >= hook_off) {
					fprintf(stderr, "error: failed to prove unique otg_dwc_gpr (hits=%d)\n", dwc_hits);
					goto fail;
				}
				/* Verify x{dwc_gpr} is never clobbered between prologue load and hook_off */
				for (uint32_t o = dwc_load_off + 4; o < hook_off; o += 4) {
					uint32_t w = rd_le32(tbuf + fn_off + o);
					if (aarch64_insn_writes_reg(w, dwc_gpr)) {
						fprintf(stderr, "error: otg_dwc_gpr x%u clobbered at +0x%x before hook +0x%x\n",
							dwc_gpr, o, hook_off);
						goto fail;
					}
				}
			}
		}

		cfg->otg_clear_gpr = clear_gpr;
		cfg->otg_mdwc_gpr = mdwc_reg;
		cfg->otg_dwc_gpr = dual_role ? dwc_gpr : 31U;
		cfg->mdwc_base_off = base_off;
		cfg->mdwc_ssphy_off = ssphy_off;
		cfg->ssphy_flags_off = ssphy_flags_off;
		cfg->lluctl_off = 0xd024U;
		cfg->lluctl_gen1_bit = 0x400U;

		/* Populate Probe 0 cfg + relocation-free fingerprint words */
		{
			struct usb10g_probe_cfg *p0 = &cfg->probes[0];
			memset(p0, 0, sizeof(*p0));
			snprintf(p0->symbol_name, sizeof(p0->symbol_name), "dwc3_otg_start_host");
			p0->enabled = 1U;
			p0->hook_off = hook_off;
			p0->expected_opcode = rd_le32(tbuf + fn_off + hook_off);
			if (dirty[(fn_off + hook_off) / 4]) {
				fprintf(stderr, "error: hook site +0x%x is relocated/patched\n", hook_off);
				goto fail;
			}
			add_clean_fp(p0, tbuf, dirty, fn_off, mov_mdwc_off);
			if (hook_off >= 4) add_clean_fp(p0, tbuf, dirty, fn_off, hook_off - 4);
			add_clean_fp(p0, tbuf, dirty, fn_off, hook_off);
			if (hook_off + 4 < sz) add_clean_fp(p0, tbuf, dirty, fn_off, hook_off + 4);
			if (ssphy_off != USB10G_NO_OFFSET) {
				add_clean_fp(p0, tbuf, dirty, fn_off, ssphy_insn_off);
				add_clean_fp(p0, tbuf, dirty, fn_off, flags_insn_off);
				add_clean_fp(p0, tbuf, dirty, fn_off, tbz_insn_off);
			} else if (hook_off >= 16) {
				add_clean_fp(p0, tbuf, dirty, fn_off, hook_off - 16);
				add_clean_fp(p0, tbuf, dirty, fn_off, hook_off - 12);
				add_clean_fp(p0, tbuf, dirty, fn_off, hook_off - 8);
			}
			add_clean_fp(p0, tbuf, dirty, fn_off, base_insn_off);
			add_clean_fp(p0, tbuf, dirty, fn_off, d024_off);
			add_clean_fp(p0, tbuf, dirty, fn_off, bit10_off);
			if (p0->num_words < 6) {
				fprintf(stderr, "error: insufficient clean fingerprint words (%u)\n", p0->num_words);
				goto fail;
			}
		}
	}

	free(dirty);
	elf_free(&ev);
	return 0;
fail:
	free(dirty);
	elf_free(&ev);
	return -1;
}

/* -------------------- Canonical ELF64 ET_REL .ko Emitter -------------------- */
struct out_sec {
	const char *name;
	uint32_t    type;
	uint64_t    flags;
	uint64_t    align;
	uint64_t    entsize;
	uint32_t    link;
	uint32_t    info;
	uint8_t    *data;
	size_t      size;
	uint32_t    sh_name;
	uint64_t    sh_offset;
};

struct out_sym {
	const char *name;
	uint8_t     bind;
	uint8_t     type;
	uint16_t    shndx;
	uint64_t    value;
	uint64_t    size;
};

static size_t align_up(size_t v, size_t a)
{
	return (a > 1) ? ((v + a - 1) & ~(a - 1)) : v;
}

static uint32_t strtab_add(struct out_buf *st, const char *s)
{
	uint32_t off = (uint32_t)st->len;
	(void)ob_push_mem(st, (const uint8_t *)s, strlen(s) + 1);
	return off;
}

static void push_rela(struct out_buf *rb, uint64_t off, uint32_t sym, uint32_t type, int64_t addend)
{
	uint8_t e[24];
	wr_le64(e + 0, off);
	wr_le64(e + 8, ((uint64_t)sym << 32) | (uint64_t)type);
	wr_le64(e + 16, (uint64_t)addend);
	(void)ob_push_mem(rb, e, 24);
}

static int emit_ko_elf(const char *out_path, const struct donor_abi *da,
		       const struct image_abi *ia, const struct usb10g_synth_cfg *cfg)
{
	/* Section copies from template blob */
	uint8_t *b_text = (uint8_t *)malloc(tpl_text_len);
	uint8_t *b_init = (uint8_t *)malloc(tpl_init_text_len);
	uint8_t *b_exit = (uint8_t *)malloc(tpl_exit_text_len);
	uint8_t *b_ro   = (uint8_t *)malloc(tpl_rodata_len);
	uint8_t *b_this = (uint8_t *)calloc(1, da->this_module_size);
	uint8_t  b_plt[1] = {0}, b_iplt[1] = {0}, b_ftrace[1] = {0};
	uint8_t  b_buildid[36];
	struct out_buf b_modinfo = {0}, b_vers = {0}, b_vext_crc = {0}, b_vext_nam = {0};
	struct out_buf r_text = {0}, r_init = {0}, r_exit = {0}, r_ro = {0}, r_eh = {0}, r_this = {0};
	struct out_buf symtab_b = {0}, strtab_b = {0}, shstrtab_b = {0}, elf_out = {0};
	struct out_sec secs[32];
	int nsec = 0;
	int s_plt, s_iplt, s_ftrace, s_eh = -1, s_text, s_init, s_exit, s_ro, s_bss;
	int s_this, s_modinfo, s_vers, s_vext_c = -1, s_vext_n = -1, s_prop = -1, s_bid;
	int s_symtab, s_strtab, s_shstrtab;
	int sym_map[20];
	struct out_sym syms[48];
	int nsym = 0, first_global = 0;
	int rc = -1;

	if (!b_text || !b_init || !b_exit || !b_ro || !b_this) goto cleanup;
	memcpy(b_text, tpl_text, tpl_text_len);
	memcpy(b_init, tpl_init_text, tpl_init_text_len);
	memcpy(b_exit, tpl_exit_text, tpl_exit_text_len);
	memcpy(b_ro,   tpl_rodata, tpl_rodata_len);

	/* 1. Patch g_cfg inside .rodata */
	if (TPL_G_CFG_OFF + sizeof(*cfg) > tpl_rodata_len || TPL_G_CFG_SIZE != sizeof(*cfg)) {
		fprintf(stderr, "error: template g_cfg size mismatch (%u vs %zu)\n",
			TPL_G_CFG_SIZE, sizeof(*cfg));
		goto cleanup;
	}
	memcpy(b_ro + TPL_G_CFG_OFF, cfg, sizeof(*cfg));

	/* 2. Patch all 6 kCFI callee preamble words */
	wr_le32(b_init + TPL_FN_INIT_OFF - 4, ia->kcfi_init);
	wr_le32(b_exit + TPL_FN_EXIT_OFF - 4, ia->kcfi_exit);
	wr_le32(b_text + TPL_FN_PRE0_OFF - 4, ia->kcfi_pre);
	wr_le32(b_text + TPL_FN_PRE1_OFF - 4, ia->kcfi_pre);
	wr_le32(b_text + TPL_FN_PRE2_OFF - 4, ia->kcfi_pre);
	wr_le32(b_text + TPL_FN_PRE3_OFF - 4, ia->kcfi_pre);

	/* 3. Build .gnu.linkonce.this_module (name @ +0x18) */
	snprintf((char *)(b_this + 0x18), 56, "usb_10g_otg");

	/* 4. Build .modinfo */
	{
		char vm_line[300];
		const char *desc = cfg->dual_role_enable
			? "description=Xiaomi Universal USB 3.2 Gen 2 (10Gbps) Dual-Role Unlocker"
			: "description=Xiaomi Universal USB 3.2 Gen 2 (10Gbps) Host OTG Unlocker";
		ob_push_mem(&b_modinfo, (const uint8_t *)desc, strlen(desc) + 1);
		ob_push_mem(&b_modinfo, (const uint8_t *)"license=GPL", 12);
		ob_push_mem(&b_modinfo, (const uint8_t *)"name=usb_10g_otg", 17);
		ob_push_mem(&b_modinfo, (const uint8_t *)"depends=", 9);
		snprintf(vm_line, sizeof(vm_line), "vermagic=%s", da->vermagic);
		ob_push_mem(&b_modinfo, (const uint8_t *)vm_line, strlen(vm_line) + 1);
	}

	/* 5. Build __versions (+ __version_ext_{crcs,names} when donor uses extended modversions) */
	{
		struct { const char *name; uint32_t crc; } entries[4] = {
			{ "module_layout",     ia->crc_module_layout     },
			{ "_printk",           ia->crc_printk            },
			{ "register_kprobe",   ia->crc_register_kprobe   },
			{ "unregister_kprobe", ia->crc_unregister_kprobe },
		};
		for (int i = 0; i < 4; i++) {
			uint8_t row[64];
			memset(row, 0, sizeof(row));
			wr_le64(row, (uint64_t)entries[i].crc);
			snprintf((char *)(row + 8), 56, "%s", entries[i].name);
			ob_push_mem(&b_vers, row, 64);
			if (da->has_ext_versions) {
				uint8_t c4[4];
				wr_le32(c4, entries[i].crc);
				ob_push_mem(&b_vext_crc, c4, 4);
				ob_push_mem(&b_vext_nam, (const uint8_t *)entries[i].name,
					    strlen(entries[i].name) + 1);
			}
		}
	}

	/* 6. Build .note.gnu.build-id (deterministic SHA-1) */
	{
		struct sha1_ctx sh;
		uint8_t digest[20];
		sha1_init(&sh);
		sha1_update(&sh, b_text, tpl_text_len);
		sha1_update(&sh, b_init, tpl_init_text_len);
		sha1_update(&sh, b_exit, tpl_exit_text_len);
		sha1_update(&sh, b_ro, tpl_rodata_len);
		sha1_update(&sh, b_modinfo.data, b_modinfo.len);
		sha1_update(&sh, b_vers.data, b_vers.len);
		sha1_final(&sh, digest);
		wr_le32(b_buildid + 0, 4U);  /* namesz */
		wr_le32(b_buildid + 4, 20U); /* descsz */
		wr_le32(b_buildid + 8, 3U);  /* NT_GNU_BUILD_ID */
		memcpy(b_buildid + 12, "GNU", 4);
		memcpy(b_buildid + 16, digest, 20);
	}

	/* 7. Assemble section list */
	memset(secs, 0, sizeof(secs));
	nsec = 1; /* section 0 = NULL */

	s_plt    = nsec; secs[nsec++] = (struct out_sec){ ".plt", U_SHT_PROGBITS, U_SHF_ALLOC|U_SHF_EXECINSTR, 16, 0, 0, 0, b_plt, 1, 0, 0 };
	s_iplt   = nsec; secs[nsec++] = (struct out_sec){ ".init.plt", U_SHT_PROGBITS, U_SHF_ALLOC|U_SHF_EXECINSTR, 1, 0, 0, 0, b_iplt, 1, 0, 0 };
	s_ftrace = nsec; secs[nsec++] = (struct out_sec){ ".text.ftrace_trampoline", U_SHT_PROGBITS, U_SHF_ALLOC|U_SHF_EXECINSTR, 1, 0, 0, 0, b_ftrace, 1, 0, 0 };
	if (da->has_init_eh_frame && tpl_eh_frame_len > 0) {
		s_eh = nsec;
		secs[nsec++] = (struct out_sec){ ".init.eh_frame", U_SHT_PROGBITS, U_SHF_ALLOC, 8, 0, 0, 0, (uint8_t *)tpl_eh_frame, tpl_eh_frame_len, 0, 0 };
	}
	s_text   = nsec; secs[nsec++] = (struct out_sec){ ".text", U_SHT_PROGBITS, U_SHF_ALLOC|U_SHF_EXECINSTR, 4, 0, 0, 0, b_text, tpl_text_len, 0, 0 };
	s_init   = nsec; secs[nsec++] = (struct out_sec){ ".init.text", U_SHT_PROGBITS, U_SHF_ALLOC|U_SHF_EXECINSTR, 4, 0, 0, 0, b_init, tpl_init_text_len, 0, 0 };
	s_exit   = nsec; secs[nsec++] = (struct out_sec){ ".exit.text", U_SHT_PROGBITS, U_SHF_ALLOC|U_SHF_EXECINSTR, 4, 0, 0, 0, b_exit, tpl_exit_text_len, 0, 0 };
	s_ro     = nsec; secs[nsec++] = (struct out_sec){ ".rodata", U_SHT_PROGBITS, U_SHF_ALLOC, 8, 0, 0, 0, b_ro, tpl_rodata_len, 0, 0 };
	s_bss    = nsec; secs[nsec++] = (struct out_sec){ ".bss", U_SHT_NOBITS, U_SHF_ALLOC|U_SHF_WRITE, 16, 0, 0, 0, NULL, TPL_BSS_SIZE, 0, 0 };
	s_this   = nsec; secs[nsec++] = (struct out_sec){ ".gnu.linkonce.this_module", U_SHT_PROGBITS, U_SHF_ALLOC|U_SHF_WRITE, 64, 0, 0, 0, b_this, da->this_module_size, 0, 0 };
	s_modinfo = nsec; secs[nsec++] = (struct out_sec){ ".modinfo", U_SHT_PROGBITS, U_SHF_ALLOC, 1, 0, 0, 0, b_modinfo.data, b_modinfo.len, 0, 0 };
	s_vers   = nsec; secs[nsec++] = (struct out_sec){ "__versions", U_SHT_PROGBITS, U_SHF_ALLOC, 8, 0, 0, 0, b_vers.data, b_vers.len, 0, 0 };
	if (da->has_ext_versions) {
		s_vext_c = nsec; secs[nsec++] = (struct out_sec){ "__version_ext_crcs", U_SHT_PROGBITS, U_SHF_ALLOC, 4, 0, 0, 0, b_vext_crc.data, b_vext_crc.len, 0, 0 };
		s_vext_n = nsec; secs[nsec++] = (struct out_sec){ "__version_ext_names", U_SHT_PROGBITS, U_SHF_ALLOC, 1, 0, 0, 0, b_vext_nam.data, b_vext_nam.len, 0, 0 };
	}
	if (tpl_note_gnu_property_len > 0) {
		s_prop = nsec;
		secs[nsec++] = (struct out_sec){ ".note.gnu.property", U_SHT_NOTE, U_SHF_ALLOC, 8, 0, 0, 0, (uint8_t *)tpl_note_gnu_property, tpl_note_gnu_property_len, 0, 0 };
	}
	s_bid = nsec; secs[nsec++] = (struct out_sec){ ".note.gnu.build-id", U_SHT_NOTE, U_SHF_ALLOC, 4, 0, 0, 0, b_buildid, sizeof(b_buildid), 0, 0 };
	(void)s_plt; (void)s_iplt; (void)s_ftrace; (void)s_modinfo; (void)s_vers; (void)s_vext_c; (void)s_vext_n; (void)s_prop; (void)s_bid;

	/* 8. Build symbol table (locals first, then globals) */
	for (int i = 0; i < 20; i++) sym_map[i] = -1;
	syms[nsym++] = (struct out_sym){ "", U_STB_LOCAL, U_STT_NOTYPE, 0, 0, 0 };
	sym_map[TPL_SYM_SEC_TEXT]      = nsym; syms[nsym++] = (struct out_sym){ "", U_STB_LOCAL, U_STT_SECTION, (uint16_t)s_text, 0, 0 };
	sym_map[TPL_SYM_SEC_INIT_TEXT] = nsym; syms[nsym++] = (struct out_sym){ "", U_STB_LOCAL, U_STT_SECTION, (uint16_t)s_init, 0, 0 };
	sym_map[TPL_SYM_SEC_EXIT_TEXT] = nsym; syms[nsym++] = (struct out_sym){ "", U_STB_LOCAL, U_STT_SECTION, (uint16_t)s_exit, 0, 0 };
	sym_map[TPL_SYM_SEC_RODATA]    = nsym; syms[nsym++] = (struct out_sym){ "", U_STB_LOCAL, U_STT_SECTION, (uint16_t)s_ro,   0, 0 };
	sym_map[TPL_SYM_SEC_BSS]       = nsym; syms[nsym++] = (struct out_sym){ "", U_STB_LOCAL, U_STT_SECTION, (uint16_t)s_bss,  0, 0 };
	if (s_eh >= 0) {
		sym_map[TPL_SYM_SEC_EH_FRAME] = nsym;
		syms[nsym++] = (struct out_sym){ "", U_STB_LOCAL, U_STT_SECTION, (uint16_t)s_eh, 0, 0 };
	}
	sym_map[TPL_SYM_FUNC_PRE0] = nsym; syms[nsym++] = (struct out_sym){ "otg_host_pre_handler",    U_STB_LOCAL, U_STT_FUNC, (uint16_t)s_text, TPL_FN_PRE0_OFF, TPL_FN_PRE0_SIZE };
	sym_map[TPL_SYM_FUNC_PRE1] = nsym; syms[nsym++] = (struct out_sym){ "resume_work_pre_handler", U_STB_LOCAL, U_STT_FUNC, (uint16_t)s_text, TPL_FN_PRE1_OFF, TPL_FN_PRE1_SIZE };
	sym_map[TPL_SYM_FUNC_PRE2] = nsym; syms[nsym++] = (struct out_sym){ "set_speed_pre_handler",   U_STB_LOCAL, U_STT_FUNC, (uint16_t)s_text, TPL_FN_PRE2_OFF, TPL_FN_PRE2_SIZE };
	sym_map[TPL_SYM_FUNC_PRE3] = nsym; syms[nsym++] = (struct out_sym){ "run_stop_pre_handler",    U_STB_LOCAL, U_STT_FUNC, (uint16_t)s_text, TPL_FN_PRE3_OFF, TPL_FN_PRE3_SIZE };

	/* AArch64 mapping symbols ($d / $x) marking kCFI preamble words as data */
	syms[nsym++] = (struct out_sym){ "$d", U_STB_LOCAL, U_STT_NOTYPE, (uint16_t)s_init, TPL_FN_INIT_OFF - 4, 0 };
	syms[nsym++] = (struct out_sym){ "$x", U_STB_LOCAL, U_STT_NOTYPE, (uint16_t)s_init, TPL_FN_INIT_OFF,     0 };
	syms[nsym++] = (struct out_sym){ "$d", U_STB_LOCAL, U_STT_NOTYPE, (uint16_t)s_exit, TPL_FN_EXIT_OFF - 4, 0 };
	syms[nsym++] = (struct out_sym){ "$x", U_STB_LOCAL, U_STT_NOTYPE, (uint16_t)s_exit, TPL_FN_EXIT_OFF,     0 };
	syms[nsym++] = (struct out_sym){ "$d", U_STB_LOCAL, U_STT_NOTYPE, (uint16_t)s_text, TPL_FN_PRE0_OFF - 4, 0 };
	syms[nsym++] = (struct out_sym){ "$x", U_STB_LOCAL, U_STT_NOTYPE, (uint16_t)s_text, TPL_FN_PRE0_OFF,     0 };
	syms[nsym++] = (struct out_sym){ "$d", U_STB_LOCAL, U_STT_NOTYPE, (uint16_t)s_text, TPL_FN_PRE1_OFF - 4, 0 };
	syms[nsym++] = (struct out_sym){ "$x", U_STB_LOCAL, U_STT_NOTYPE, (uint16_t)s_text, TPL_FN_PRE1_OFF,     0 };
	syms[nsym++] = (struct out_sym){ "$d", U_STB_LOCAL, U_STT_NOTYPE, (uint16_t)s_text, TPL_FN_PRE2_OFF - 4, 0 };
	syms[nsym++] = (struct out_sym){ "$x", U_STB_LOCAL, U_STT_NOTYPE, (uint16_t)s_text, TPL_FN_PRE2_OFF,     0 };
	syms[nsym++] = (struct out_sym){ "$d", U_STB_LOCAL, U_STT_NOTYPE, (uint16_t)s_text, TPL_FN_PRE3_OFF - 4, 0 };
	syms[nsym++] = (struct out_sym){ "$x", U_STB_LOCAL, U_STT_NOTYPE, (uint16_t)s_text, TPL_FN_PRE3_OFF,     0 };

	first_global = nsym;
	syms[nsym++] = (struct out_sym){ "__this_module", U_STB_GLOBAL, U_STT_OBJECT, (uint16_t)s_this, 0, da->this_module_size };
	sym_map[TPL_SYM_FUNC_INIT]    = nsym; syms[nsym++] = (struct out_sym){ "init_module",       U_STB_GLOBAL, U_STT_FUNC,   (uint16_t)s_init, TPL_FN_INIT_OFF, TPL_FN_INIT_SIZE };
	sym_map[TPL_SYM_FUNC_EXIT]    = nsym; syms[nsym++] = (struct out_sym){ "cleanup_module",    U_STB_GLOBAL, U_STT_FUNC,   (uint16_t)s_exit, TPL_FN_EXIT_OFF, TPL_FN_EXIT_SIZE };
	sym_map[TPL_SYM_UND_PRINTK]   = nsym; syms[nsym++] = (struct out_sym){ "_printk",           U_STB_GLOBAL, U_STT_NOTYPE, 0, 0, 0 };
	sym_map[TPL_SYM_UND_REG_KP]   = nsym; syms[nsym++] = (struct out_sym){ "register_kprobe",   U_STB_GLOBAL, U_STT_NOTYPE, 0, 0, 0 };
	sym_map[TPL_SYM_UND_UNREG_KP] = nsym; syms[nsym++] = (struct out_sym){ "unregister_kprobe", U_STB_GLOBAL, U_STT_NOTYPE, 0, 0, 0 };

	/* 9. Build .rela.* buffers */
	for (uint32_t i = 0; i < tpl_relocs_len; i++) {
		const struct tpl_reloc *tr = &tpl_relocs[i];
		int sidx = (tr->sym_kind < 20) ? sym_map[tr->sym_kind] : -1;
		if (sidx < 0) { fprintf(stderr, "error: unmapped tpl sym_kind %u\n", tr->sym_kind); goto cleanup; }
		if (tr->sec_id == TPL_SEC_TEXT)           push_rela(&r_text, tr->r_offset, (uint32_t)sidx, tr->r_type, tr->r_addend);
		else if (tr->sec_id == TPL_SEC_INIT_TEXT) push_rela(&r_init, tr->r_offset, (uint32_t)sidx, tr->r_type, tr->r_addend);
		else if (tr->sec_id == TPL_SEC_EXIT_TEXT) push_rela(&r_exit, tr->r_offset, (uint32_t)sidx, tr->r_type, tr->r_addend);
		else if (tr->sec_id == TPL_SEC_RODATA)    push_rela(&r_ro,   tr->r_offset, (uint32_t)sidx, tr->r_type, tr->r_addend);
		else if (tr->sec_id == TPL_SEC_EH_FRAME && s_eh >= 0)
			push_rela(&r_eh, tr->r_offset, (uint32_t)sidx, tr->r_type, tr->r_addend);
	}
	push_rela(&r_this, da->init_reloc_off, (uint32_t)sym_map[TPL_SYM_FUNC_INIT], U_R_AARCH64_ABS64, 0);
	push_rela(&r_this, da->exit_reloc_off, (uint32_t)sym_map[TPL_SYM_FUNC_EXIT], U_R_AARCH64_ABS64, 0);

	/* Reserve indices for .symtab, .strtab, .shstrtab after rela sections */
	{
		int rela_start = nsec;
		if (r_eh.len > 0)   secs[nsec++] = (struct out_sec){ ".rela.init.eh_frame", U_SHT_RELA, U_SHF_INFO_LINK, 8, 24, 0, (uint32_t)s_eh,   r_eh.data,   r_eh.len,   0, 0 };
		if (r_text.len > 0) secs[nsec++] = (struct out_sec){ ".rela.text",          U_SHT_RELA, U_SHF_INFO_LINK, 8, 24, 0, (uint32_t)s_text, r_text.data, r_text.len, 0, 0 };
		if (r_init.len > 0) secs[nsec++] = (struct out_sec){ ".rela.init.text",     U_SHT_RELA, U_SHF_INFO_LINK, 8, 24, 0, (uint32_t)s_init, r_init.data, r_init.len, 0, 0 };
		if (r_exit.len > 0) secs[nsec++] = (struct out_sec){ ".rela.exit.text",     U_SHT_RELA, U_SHF_INFO_LINK, 8, 24, 0, (uint32_t)s_exit, r_exit.data, r_exit.len, 0, 0 };
		if (r_ro.len > 0)   secs[nsec++] = (struct out_sec){ ".rela.rodata",        U_SHT_RELA, U_SHF_INFO_LINK, 8, 24, 0, (uint32_t)s_ro,   r_ro.data,   r_ro.len,   0, 0 };
		secs[nsec++] = (struct out_sec){ ".rela.gnu.linkonce.this_module", U_SHT_RELA, U_SHF_INFO_LINK, 8, 24, 0, (uint32_t)s_this, r_this.data, r_this.len, 0, 0 };
		s_symtab   = nsec++;
		s_strtab   = nsec++;
		s_shstrtab = nsec++;
		for (int i = rela_start; i < s_symtab; i++)
			secs[i].link = (uint32_t)s_symtab;
	}

	/* Serialize .strtab & .symtab */
	(void)ob_push_byte(&strtab_b, 0);
	for (int i = 0; i < nsym; i++) {
		uint8_t se[24];
		uint32_t noff = (syms[i].name[0] != '\0') ? strtab_add(&strtab_b, syms[i].name) : 0U;
		wr_le32(se + 0, noff);
		se[4] = (uint8_t)((syms[i].bind << 4) | (syms[i].type & 0xfU));
		se[5] = 0;
		wr_le16(se + 6, syms[i].shndx);
		wr_le64(se + 8, syms[i].value);
		wr_le64(se + 16, syms[i].size);
		(void)ob_push_mem(&symtab_b, se, 24);
	}
	secs[s_symtab]   = (struct out_sec){ ".symtab",   U_SHT_SYMTAB, 0, 8, 24, (uint32_t)s_strtab, (uint32_t)first_global, symtab_b.data, symtab_b.len, 0, 0 };
	secs[s_strtab]   = (struct out_sec){ ".strtab",   U_SHT_STRTAB, 0, 1, 0,  0, 0, strtab_b.data, strtab_b.len, 0, 0 };

	/* Serialize .shstrtab */
	(void)ob_push_byte(&shstrtab_b, 0);
	secs[s_shstrtab] = (struct out_sec){ ".shstrtab", U_SHT_STRTAB, 0, 1, 0, 0, 0, NULL, 0, 0, 0 };
	for (int i = 1; i < nsec; i++)
		secs[i].sh_name = strtab_add(&shstrtab_b, secs[i].name);
	secs[s_shstrtab].data = shstrtab_b.data;
	secs[s_shstrtab].size = shstrtab_b.len;

	/* Lay out ELF file: 64B header -> section payloads -> section headers */
	if (b_modinfo.oom || b_vers.oom || b_vext_crc.oom || b_vext_nam.oom ||
	    r_text.oom || r_init.oom || r_exit.oom || r_ro.oom || r_eh.oom || r_this.oom ||
	    symtab_b.oom || strtab_b.oom || shstrtab_b.oom) {
		fprintf(stderr, "error: out of memory while building ELF sections\n");
		goto cleanup;
	}
	{
		uint8_t ehdr[64];
		size_t cur = 64;
		memset(ehdr, 0, sizeof(ehdr));
		if (ob_reserve(&elf_out, 64) != 0) {
			fprintf(stderr, "error: out of memory allocating ELF header\n");
			goto cleanup;
		}
		elf_out.len = 64;
		memset(elf_out.data, 0, 64);

		for (int i = 1; i < nsec; i++) {
			size_t al = (size_t)(secs[i].align ? secs[i].align : 1);
			if (secs[i].type == U_SHT_NOBITS) {
				secs[i].sh_offset = cur;
				continue;
			}
			cur = align_up(cur, al);
			if (ob_pad_to(&elf_out, cur) != 0) goto oom_fail;
			secs[i].sh_offset = cur;
			if (secs[i].size > 0) {
				if (ob_push_mem(&elf_out, secs[i].data, secs[i].size) != 0)
					goto oom_fail;
			}
			cur += secs[i].size;
		}
		cur = align_up(cur, 8);
		if (ob_pad_to(&elf_out, cur) != 0) goto oom_fail;
		uint64_t shoff = (uint64_t)cur;

		for (int i = 0; i < nsec; i++) {
			uint8_t sh[64];
			wr_le32(sh + 0,  secs[i].sh_name);
			wr_le32(sh + 4,  secs[i].type);
			wr_le64(sh + 8,  secs[i].flags);
			wr_le64(sh + 16, 0ULL);
			wr_le64(sh + 24, secs[i].sh_offset);
			wr_le64(sh + 32, secs[i].size);
			wr_le32(sh + 40, secs[i].link);
			wr_le32(sh + 44, secs[i].info);
			wr_le64(sh + 48, secs[i].align);
			wr_le64(sh + 56, secs[i].entsize);
			if (ob_push_mem(&elf_out, sh, 64) != 0) goto oom_fail;
		}

		/* Fill ELF64 header */
		ehdr[0] = 0x7f; ehdr[1] = 'E'; ehdr[2] = 'L'; ehdr[3] = 'F';
		ehdr[4] = 2; ehdr[5] = 1; ehdr[6] = 1;
		wr_le16(ehdr + 16, U_ET_REL);
		wr_le16(ehdr + 18, U_EM_AARCH64);
		wr_le32(ehdr + 20, 1U);
		wr_le64(ehdr + 40, shoff);
		wr_le16(ehdr + 52, 64U);
		wr_le16(ehdr + 58, 64U);
		wr_le16(ehdr + 60, (uint16_t)nsec);
		wr_le16(ehdr + 62, (uint16_t)s_shstrtab);
		memcpy(elf_out.data, ehdr, 64);
	}

	if (elf_out.oom) goto oom_fail;

	if (write_file_atomic(out_path, elf_out.data, elf_out.len, 0644) != 0) {
		fprintf(stderr, "error: atomic write to '%s' failed: %s\n", out_path, strerror(errno));
		goto cleanup;
	}
	rc = 0;
	goto cleanup;

oom_fail:
	fprintf(stderr, "error: out of memory while emitting ELF '%s'\n", out_path);

cleanup:
	free(b_text); free(b_init); free(b_exit); free(b_ro); free(b_this);
	free(b_modinfo.data); free(b_vers.data); free(b_vext_crc.data); free(b_vext_nam.data);
	free(r_text.data); free(r_init.data); free(r_exit.data); free(r_ro.data);
	free(r_eh.data); free(r_this.data);
	free(symtab_b.data); free(strtab_b.data); free(shstrtab_b.data); free(elf_out.data);
	return rc;
}

#endif /* USB_10G_ELF_H */
