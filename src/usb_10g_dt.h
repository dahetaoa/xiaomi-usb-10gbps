/*
 * usb_10g_dt.h — Device-tree loader (live /sys/firmware/devicetree/base dir +
 * raw FDT .dtb + standard DTBO overlay merger) and 6-rule Xiaomi USB 3.2 Gen 2
 * hardware eligibility classifier.
 */
#ifndef USB_10G_DT_H
#define USB_10G_DT_H

#include <ctype.h>
#include <dirent.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include "usb_10g_decomp.h"

struct dt_prop {
	char          *name;
	uint8_t       *val;
	size_t         len;
	struct dt_prop *next;
};

struct dt_node {
	char           *name;
	struct dt_prop *props;
	struct dt_node *children;
	struct dt_node *parent;
	struct dt_node *next;
};

static struct dt_node *dt_new_node(const char *name)
{
	struct dt_node *n = (struct dt_node *)calloc(1, sizeof(*n));
	if (!n) return NULL;
	n->name = strdup(name ? name : "");
	if (!n->name) { free(n); return NULL; }
	return n;
}

static void dt_free(struct dt_node *n)
{
	while (n) {
		struct dt_node *nx = n->next;
		struct dt_prop *p = n->props;
		while (p) {
			struct dt_prop *pn = p->next;
			free(p->name);
			free(p->val);
			free(p);
			p = pn;
		}
		dt_free(n->children);
		free(n->name);
		free(n);
		n = nx;
	}
}

static struct dt_prop *dt_get_prop(const struct dt_node *n, const char *name)
{
	struct dt_prop *p;
	if (!n) return NULL;
	for (p = n->props; p; p = p->next) {
		if (strcmp(p->name, name) == 0)
			return p;
	}
	return NULL;
}

static int dt_set_prop(struct dt_node *n, const char *name, const uint8_t *val, size_t len)
{
	struct dt_prop *p = dt_get_prop(n, name);
	uint8_t *copy = (uint8_t *)malloc(len + 1);
	if (!copy) return -1;
	if (len > 0 && val) memcpy(copy, val, len);
	copy[len] = 0;
	if (p) {
		free(p->val);
		p->val = copy;
		p->len = len;
		return 0;
	}
	p = (struct dt_prop *)calloc(1, sizeof(*p));
	if (!p) { free(copy); return -1; }
	p->name = strdup(name);
	if (!p->name) { free(p); free(copy); return -1; }
	p->val = copy;
	p->len = len;
	p->next = n->props;
	n->props = p;
	return 0;
}

static struct dt_node *dt_find_child(const struct dt_node *parent, const char *name)
{
	struct dt_node *c;
	if (!parent) return NULL;
	for (c = parent->children; c; c = c->next) {
		if (strcmp(c->name, name) == 0)
			return c;
	}
	return NULL;
}

static struct dt_node *dt_get_or_add_child(struct dt_node *parent, const char *name)
{
	struct dt_node *c = dt_find_child(parent, name);
	if (c) return c;
	c = dt_new_node(name);
	if (!c) return NULL;
	c->parent = parent;
	c->next = parent->children;
	parent->children = c;
	return c;
}

static struct dt_node *dt_find_by_path(struct dt_node *root, const char *path)
{
	struct dt_node *cur = root;
	const char *p = path;
	if (!root || !path) return NULL;
	while (*p == '/') p++;
	while (*p && cur) {
		const char *sl = strchr(p, '/');
		size_t n = sl ? (size_t)(sl - p) : strlen(p);
		char seg[256];
		if (n >= sizeof(seg)) return NULL;
		memcpy(seg, p, n);
		seg[n] = '\0';
		cur = dt_find_child(cur, seg);
		p = sl ? sl + 1 : p + n;
		while (*p == '/') p++;
	}
	return cur;
}

static uint32_t dt_node_phandle(const struct dt_node *n)
{
	struct dt_prop *p = dt_get_prop(n, "phandle");
	if (!p || p->len < 4) p = dt_get_prop(n, "linux,phandle");
	if (!p || p->len < 4) return 0;
	return rd_be32(p->val);
}

static uint32_t dt_max_phandle(const struct dt_node *n)
{
	uint32_t m = dt_node_phandle(n);
	const struct dt_node *c;
	for (c = n->children; c; c = c->next) {
		uint32_t cm = dt_max_phandle(c);
		if (cm > m) m = cm;
	}
	return m;
}

static struct dt_node *dt_find_by_phandle(struct dt_node *n, uint32_t ph)
{
	struct dt_node *c, *r;
	if (!n || ph == 0) return NULL;
	if (dt_node_phandle(n) == ph) return n;
	for (c = n->children; c; c = c->next) {
		r = dt_find_by_phandle(c, ph);
		if (r) return r;
	}
	return NULL;
}

static int dt_node_is_disabled(const struct dt_node *n)
{
	struct dt_prop *p = dt_get_prop(n, "status");
	const char *s;
	if (!p || p->len == 0) return 0;
	s = (const char *)p->val;
	if (strcmp(s, "okay") == 0 || strcmp(s, "ok") == 0) return 0;
	if (strcmp(s, "disabled") == 0 || strcmp(s, "fail") == 0 ||
	    strncmp(s, "fail-", 5) == 0)
		return 1;
	return 0;
}

static int dt_node_or_ancestor_disabled(const struct dt_node *n)
{
	for (const struct dt_node *cur = n; cur; cur = cur->parent) {
		if (dt_node_is_disabled(cur))
			return 1;
	}
	return 0;
}

static int dt_strlist_has_exact(const struct dt_prop *p, const char *needle)
{
	size_t pos = 0;
	if (!p || !needle) return 0;
	while (pos < p->len) {
		const char *s = (const char *)(p->val + pos);
		size_t slen = strnlen(s, p->len - pos);
		if (slen > 0 && strcmp(s, needle) == 0) return 1;
		pos += slen + 1;
	}
	return 0;
}

static int dt_strlist_contains_ci(const struct dt_prop *p, const char *needle)
{
	size_t pos = 0, nlen;
	if (!p || !needle) return 0;
	nlen = strlen(needle);
	while (pos < p->len) {
		const char *s = (const char *)(p->val + pos);
		size_t slen = strnlen(s, p->len - pos);
		for (size_t i = 0; i + nlen <= slen; i++) {
			size_t j = 0;
			while (j < nlen &&
			       tolower((unsigned char)s[i + j]) == tolower((unsigned char)needle[j]))
				j++;
			if (j == nlen) return 1;
		}
		pos += slen + 1;
	}
	return 0;
}

/* -------------------- Load from /sys/firmware/devicetree/base -------------------- */
static int dt_load_dir_rec(const char *dirpath, struct dt_node *node, int depth)
{
	DIR *d;
	struct dirent *ent;
	if (depth > 24) return -1;
	d = opendir(dirpath);
	if (!d) return -1;
	for (;;) {
		char child_path[1024];
		struct stat st;
		int n;
		errno = 0;
		ent = readdir(d);
		if (!ent) {
			int err = errno;
			closedir(d);
			return err ? -1 : 0;
		}
		if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0)
			continue;
		n = snprintf(child_path, sizeof(child_path), "%s/%s", dirpath, ent->d_name);
		if (n < 0 || (size_t)n >= sizeof(child_path)) {
			closedir(d);
			return -1;
		}
		if (lstat(child_path, &st) != 0) {
			closedir(d);
			return -1;
		}
		if (S_ISDIR(st.st_mode)) {
			struct dt_node *cn = dt_get_or_add_child(node, ent->d_name);
			if (!cn || dt_load_dir_rec(child_path, cn, depth + 1) != 0) {
				closedir(d);
				return -1;
			}
		} else if (S_ISREG(st.st_mode)) {
			size_t len = 0;
			uint8_t *buf;
			if (st.st_size < 0 || st.st_size > 2 * 1024 * 1024) {
				closedir(d);
				return -1;
			}
			buf = read_whole_file(child_path, &len);
			if (!buf) {
				closedir(d);
				return -1;
			}
			if (dt_set_prop(node, ent->d_name, buf, len) != 0) {
				free(buf);
				closedir(d);
				return -1;
			}
			free(buf);
		}
	}
}

/* -------------------- Load from raw FDT (.dtb) -------------------- */
static struct dt_node *dt_load_fdt(const uint8_t *buf, size_t len)
{
	uint32_t magic, totalsize, off_struct, off_strings, size_strings, size_struct;
	size_t pos, end;
	struct dt_node *stack[64];
	int sp = 0, saw_end = 0, root_seen = 0;
	struct dt_node *root = NULL;

	if (len < 40) return NULL;
	magic = rd_be32(buf + 0);
	totalsize = rd_be32(buf + 4);
	off_struct = rd_be32(buf + 8);
	off_strings = rd_be32(buf + 12);
	size_strings = rd_be32(buf + 32);
	size_struct = rd_be32(buf + 36);
	if (magic != 0xd00dfeedU || totalsize < 40 || totalsize > len ||
	    off_struct > totalsize || size_struct > totalsize - off_struct ||
	    off_strings > totalsize || size_strings > totalsize - off_strings)
		return NULL;

	pos = off_struct;
	end = (size_t)off_struct + size_struct;
	while (pos <= end && end - pos >= 4) {
		uint32_t tok = rd_be32(buf + pos);
		pos += 4;
		if (tok == 1U) { /* FDT_BEGIN_NODE */
			const char *nm = (const char *)(buf + pos);
			const void *z = memchr(nm, '\0', end - pos);
			size_t slen, adv;
			struct dt_node *nn;
			if (!z) goto fail;
			slen = (size_t)((const uint8_t *)z - (const uint8_t *)nm);
			adv = (slen + 1 + 3) & ~(size_t)3;
			if (adv > end - pos) goto fail;
			pos += adv;
			if (sp == 0 && root_seen) goto fail;
			if (sp >= 64) goto fail;
			nn = dt_new_node(nm);
			if (!nn) goto fail;
			if (sp == 0) {
				root = nn;
				root_seen = 1;
			} else {
				nn->parent = stack[sp - 1];
				nn->next = stack[sp - 1]->children;
				stack[sp - 1]->children = nn;
			}
			stack[sp++] = nn;
		} else if (tok == 2U) { /* FDT_END_NODE */
			if (sp <= 0) goto fail;
			sp--;
		} else if (tok == 3U) { /* FDT_PROP */
			uint32_t plen, nameoff;
			size_t adv;
			const char *pname;
			if (end - pos < 8 || sp <= 0) goto fail;
			plen = rd_be32(buf + pos);
			nameoff = rd_be32(buf + pos + 4);
			pos += 8;
			if (plen > end - pos || nameoff >= size_strings) goto fail;
			pname = (const char *)(buf + off_strings + nameoff);
			if (!memchr(pname, '\0', size_strings - nameoff)) goto fail;
			if (dt_set_prop(stack[sp - 1], pname, buf + pos, plen) != 0) goto fail;
			adv = ((size_t)plen + 3) & ~(size_t)3;
			if (adv > end - pos) goto fail;
			pos += adv;
		} else if (tok == 4U) { /* FDT_NOP */
			continue;
		} else if (tok == 9U) { /* FDT_END */
			saw_end = 1;
			break;
		} else {
			goto fail;
		}
	}
	if (!saw_end || sp != 0 || !root) goto fail;
	return root;
fail:
	dt_free(root);
	return NULL;
}

/* -------------------- Apply DTBO Overlay onto Base DT -------------------- */
static void dt_shift_phandles(struct dt_node *n, uint32_t delta)
{
	struct dt_prop *p;
	struct dt_node *c;
	for (p = n->props; p; p = p->next) {
		if ((strcmp(p->name, "phandle") == 0 || strcmp(p->name, "linux,phandle") == 0) &&
		    p->len == 4) {
			uint32_t v = rd_be32(p->val);
			if (v != 0 && v != 0xffffffffU) wr_be32(p->val, v + delta);
		}
	}
	for (c = n->children; c; c = c->next)
		dt_shift_phandles(c, delta);
}

static void dt_apply_local_fixups(struct dt_node *ovl_node, const struct dt_node *lf_node,
				  uint32_t delta)
{
	struct dt_prop *p;
	const struct dt_node *lc;
	if (!ovl_node || !lf_node) return;
	for (p = lf_node->props; p; p = p->next) {
		struct dt_prop *tp = dt_get_prop(ovl_node, p->name);
		if (!tp) continue;
		for (size_t i = 0; i + 4 <= p->len; i += 4) {
			uint32_t off = rd_be32(p->val + i);
			if ((size_t)off + 4 <= tp->len) {
				uint32_t v = rd_be32(tp->val + off);
				wr_be32(tp->val + off, v + delta);
			}
		}
	}
	for (lc = lf_node->children; lc; lc = lc->next) {
		struct dt_node *oc = dt_find_child(ovl_node, lc->name);
		if (oc) dt_apply_local_fixups(oc, lc, delta);
	}
}

static void dt_merge_nodes(struct dt_node *dst, const struct dt_node *src)
{
	const struct dt_prop *p;
	const struct dt_node *c;
	for (p = src->props; p; p = p->next) {
		if (strcmp(p->name, "name") == 0) continue;
		dt_set_prop(dst, p->name, p->val, p->len);
	}
	for (c = src->children; c; c = c->next) {
		struct dt_node *dc = dt_get_or_add_child(dst, c->name);
		if (dc) dt_merge_nodes(dc, c);
	}
}

static int dt_str_has_ci(const char *hay, const char *needle)
{
	size_t hlen, nlen;
	if (!hay || !needle) return 0;
	hlen = strlen(hay);
	nlen = strlen(needle);
	for (size_t i = 0; i + nlen <= hlen; i++) {
		size_t j = 0;
		while (j < nlen &&
		       tolower((unsigned char)hay[i + j]) == tolower((unsigned char)needle[j]))
			j++;
		if (j == nlen) return 1;
	}
	return 0;
}

static int dt_name_is_usb_related(const char *s)
{
	static const char *const kws[] = {
		"usb", "dwc", "phy", "qmp", "redriv", "ps5169", "tusb522",
		"ptn36241", "maximum-speed", "maximum_speed", "force-gen1", NULL
	};
	if (!s) return 0;
	for (int i = 0; kws[i]; i++) {
		if (dt_str_has_ci(s, kws[i])) return 1;
	}
	return 0;
}

static int dt_subtree_is_usb_related(const struct dt_node *n)
{
	const struct dt_prop *p;
	const struct dt_node *c;
	if (!n) return 0;
	if (dt_name_is_usb_related(n->name)) return 1;
	for (p = n->props; p; p = p->next) {
		if (dt_name_is_usb_related(p->name)) return 1;
		if (strcmp(p->name, "compatible") == 0 && p->len > 0) {
			if (dt_strlist_contains_ci(p, "usb") ||
			    dt_strlist_contains_ci(p, "dwc") ||
			    dt_strlist_contains_ci(p, "qmp") ||
			    dt_strlist_contains_ci(p, "ps5169") ||
			    dt_strlist_contains_ci(p, "tusb522") ||
			    dt_strlist_contains_ci(p, "ptn36241"))
				return 1;
		}
	}
	for (c = n->children; c; c = c->next) {
		if (dt_subtree_is_usb_related(c)) return 1;
	}
	return 0;
}

static int dt_apply_overlay(struct dt_node *base, struct dt_node *ovl)
{
	uint32_t delta = dt_max_phandle(base) + 1U;
	struct dt_node *syms = dt_find_child(base, "__symbols__");
	struct dt_node *fixups = dt_find_child(ovl, "__fixups__");
	struct dt_node *lfix = dt_find_child(ovl, "__local_fixups__");
	struct dt_node *frag;
	struct dt_prop *p;

	/* 1. Shift overlay local phandles so they never collide with base */
	dt_shift_phandles(ovl, delta);
	if (lfix) dt_apply_local_fixups(ovl, lfix, delta);

	/* 2. Resolve external __fixups__ against base /__symbols__ */
	if (fixups) {
		uint32_t next_ph = dt_max_phandle(ovl) + 1U;
		if (next_ph <= delta) next_ph = delta + 1U;
		for (p = fixups->props; p; p = p->next) {
			int usb_rel = dt_name_is_usb_related(p->name);
			struct dt_prop *sp = syms ? dt_get_prop(syms, p->name) : NULL;
			struct dt_node *bnode = NULL;
			uint32_t ph = 0;
			size_t pos = 0;

			/* Check if any target fragment referenced by this fixup is USB/PHY/redriver related */
			if (!usb_rel) {
				size_t tpos = 0;
				while (tpos < p->len) {
					const char *spec = (const char *)(p->val + tpos);
					size_t slen = strnlen(spec, p->len - tpos);
					const char *c1 = strchr(spec, ':');
					if (dt_name_is_usb_related(spec)) {
						usb_rel = 1;
						break;
					}
					if (c1) {
						char npath[512];
						size_t l1 = (size_t)(c1 - spec);
						if (l1 < sizeof(npath)) {
							struct dt_node *fn;
							memcpy(npath, spec, l1);
							npath[l1] = '\0';
							fn = dt_find_by_path(ovl, npath);
							if (fn && dt_subtree_is_usb_related(fn)) {
								usb_rel = 1;
								break;
							}
						}
					}
					tpos += slen + 1;
				}
			}

			if (!sp || sp->len == 0) {
				if (usb_rel) return -1;
				continue;
			}
			bnode = dt_find_by_path(base, (const char *)sp->val);
			if (!bnode) {
				if (usb_rel) return -1;
				continue;
			}
			ph = dt_node_phandle(bnode);
			if (ph == 0) {
				uint8_t raw[4];
				ph = next_ph++;
				wr_be32(raw, ph);
				if (dt_set_prop(bnode, "phandle", raw, 4) != 0) return -1;
			}
			while (pos < p->len) {
				const char *spec = (const char *)(p->val + pos);
				size_t slen = strnlen(spec, p->len - pos);
				const char *c1 = strchr(spec, ':');
				const char *c2 = c1 ? strchr(c1 + 1, ':') : NULL;
				if (c1 && c2) {
					char npath[512], pname[128];
					size_t l1 = (size_t)(c1 - spec);
					size_t l2 = (size_t)(c2 - (c1 + 1));
					unsigned long off = strtoul(c2 + 1, NULL, 10);
					if (l1 < sizeof(npath) && l2 < sizeof(pname)) {
						struct dt_node *on;
						struct dt_prop *op;
						memcpy(npath, spec, l1); npath[l1] = '\0';
						memcpy(pname, c1 + 1, l2); pname[l2] = '\0';
						on = dt_find_by_path(ovl, npath);
						op = dt_get_prop(on, pname);
						if (op && off <= op->len && op->len - off >= 4) {
							wr_be32(op->val + off, ph);
						} else if (usb_rel) {
							return -1;
						}
					} else if (usb_rel) {
						return -1;
					}
				} else if (usb_rel && slen > 0) {
					return -1;
				}
				pos += slen + 1;
			}
		}
	}

	/* 3. Copy top-level model / compatible from overlay root if present */
	for (p = ovl->props; p; p = p->next) {
		if (strcmp(p->name, "model") == 0 || strcmp(p->name, "compatible") == 0) {
			if (dt_set_prop(base, p->name, p->val, p->len) != 0) return -1;
		}
	}

	/* 4. Apply all fragments (fail if a USB/PHY/redriver fragment cannot be resolved) */
	for (frag = ovl->children; frag; frag = frag->next) {
		struct dt_node *ov = dt_find_child(frag, "__overlay__");
		struct dt_node *tgt = NULL;
		struct dt_prop *tp;
		int usb_frag;
		if (!ov) continue;
		usb_frag = dt_subtree_is_usb_related(ov);
		tp = dt_get_prop(frag, "target-path");
		if (tp && tp->len > 0) {
			if (dt_name_is_usb_related((const char *)tp->val)) usb_frag = 1;
			tgt = dt_find_by_path(base, (const char *)tp->val);
		} else {
			tp = dt_get_prop(frag, "target");
			if (tp && tp->len >= 4)
				tgt = dt_find_by_phandle(base, rd_be32(tp->val));
		}
		if (!tgt) {
			if (usb_frag) return -1;
			continue;
		}
		dt_merge_nodes(tgt, ov);
	}
	return 0;
}

/* -------------------- Hardware Eligibility Classifier -------------------- */
enum dt_audit_status {
	DT_UNLOCK_HOST_FORCE_GEN1 = 0,
	DT_UNLOCK_DUAL_ROLE       = 1,
	DT_ALREADY_NATIVE_10G     = 2,
	DT_REJECT_NON_QCOM        = 3,
	DT_REJECT_USB2_ONLY       = 4,
	DT_REJECT_5G_REDRIVER     = 5,
	DT_REJECT_UNCALIBRATED_PHY = 6,
	DT_REJECT_UNKNOWN_CAP_STATE = 7,
};

struct dt_audit_result {
	enum dt_audit_status status;
	char soc[64];
	char model[160];
	char reason[256];
};

static const char *dt_status_name(enum dt_audit_status s)
{
	switch (s) {
	case DT_UNLOCK_HOST_FORCE_GEN1:   return "UNLOCK_HOST_FORCE_GEN1";
	case DT_UNLOCK_DUAL_ROLE:         return "UNLOCK_DUAL_ROLE";
	case DT_ALREADY_NATIVE_10G:       return "ALREADY_NATIVE_10G";
	case DT_REJECT_NON_QCOM:          return "REJECT_NON_QCOM";
	case DT_REJECT_USB2_ONLY:         return "REJECT_USB2_ONLY";
	case DT_REJECT_5G_REDRIVER:       return "REJECT_5G_REDRIVER";
	case DT_REJECT_UNCALIBRATED_PHY:  return "REJECT_UNCALIBRATED_PHY";
	case DT_REJECT_UNKNOWN_CAP_STATE: return "REJECT_UNKNOWN_CAP_STATE";
	}
	return "REJECT_NON_QCOM";
}

static const char *dt_mode_name(enum dt_audit_status s)
{
	if (s == DT_UNLOCK_HOST_FORCE_GEN1) return "host_only";
	if (s == DT_UNLOCK_DUAL_ROLE)       return "dual_role";
	return "none";
}

static void dt_collect_active_compat(struct dt_node *n, const char *compat,
				     struct dt_node **out, int max_out, int *cnt)
{
	struct dt_node *c;
	if (!n || dt_node_is_disabled(n)) return;
	{
		struct dt_prop *p = dt_get_prop(n, "compatible");
		if (dt_strlist_has_exact(p, compat)) {
			if (*cnt < max_out) out[*cnt] = n;
			(*cnt)++;
		}
	}
	for (c = n->children; c; c = c->next)
		dt_collect_active_compat(c, compat, out, max_out, cnt);
}

static struct dt_node *dt_find_5g_redriver(struct dt_node *n)
{
	struct dt_node *c, *r;
	if (!n || dt_node_is_disabled(n)) return NULL;
	{
		struct dt_prop *p = dt_get_prop(n, "compatible");
		if (dt_strlist_contains_ci(p, "ps5160") ||
		    dt_strlist_contains_ci(p, "tusb522") ||
		    dt_strlist_contains_ci(p, "ptn36241"))
			return n;
	}
	for (c = n->children; c; c = c->next) {
		r = dt_find_5g_redriver(c);
		if (r) return r;
	}
	return NULL;
}

static int word_match_ci(const char *hay, const char *word)
{
	size_t hlen, wlen;
	if (!hay || !word) return 0;
	hlen = strlen(hay);
	wlen = strlen(word);
	for (size_t i = 0; i + wlen <= hlen; i++) {
		size_t j = 0;
		int left_ok = (i == 0) || !isalnum((unsigned char)hay[i - 1]);
		int right_ok = (i + wlen == hlen) || !isalnum((unsigned char)hay[i + wlen]);
		if (!left_ok || !right_ok) continue;
		while (j < wlen &&
		       tolower((unsigned char)hay[i + j]) == tolower((unsigned char)word[j]))
			j++;
		if (j == wlen) return 1;
	}
	return 0;
}

static int qmp_init_seq_get(const struct dt_prop *p, uint32_t reg_off, uint32_t *out_val)
{
	if (!p || p->len < 8) return 0;
	for (size_t i = 0; i + 8 <= p->len; i += 8) {
		if (rd_be32(p->val + i) == reg_off) {
			*out_val = rd_be32(p->val + i + 4);
			return 1;
		}
	}
	return 0;
}

static void audit_dt_classify(struct dt_node *root, const char *device_opt,
			      struct dt_audit_result *res)
{
	static const char *const lazy_usb2_boards[] = {
		"miro", "manet", "zorn", "fuxi", "nuwa", "vermeer", "socrates", NULL
	};
	struct dt_prop *p_model, *p_rcompat, *p_maxspd, *p_usbphy;
	struct dt_node *ssusb = NULL, *dwc3 = NULL, *ssphy = NULL, *redrv = NULL;
	int is_canoe, is_sun, is_pineapple, is_kalama;
	int has_eyegram, has_eyeseq, has_host_force_gen1;

	memset(res, 0, sizeof(*res));
	snprintf(res->soc, sizeof(res->soc), "unknown");
	snprintf(res->model, sizeof(res->model), "unknown");

	p_model = dt_get_prop(root, "model");
	if (p_model && p_model->len > 0)
		snprintf(res->model, sizeof(res->model), "%.*s", (int)p_model->len, (const char *)p_model->val);

	p_rcompat = dt_get_prop(root, "compatible");
	is_canoe     = dt_strlist_has_exact(p_rcompat, "qcom,canoe") ||
		       dt_strlist_has_exact(p_rcompat, "qcom,canoep");
	is_sun       = dt_strlist_has_exact(p_rcompat, "qcom,sun") ||
		       dt_strlist_has_exact(p_rcompat, "qcom,sunp");
	is_pineapple = dt_strlist_has_exact(p_rcompat, "qcom,pineapple") ||
		       dt_strlist_has_exact(p_rcompat, "qcom,pineapplep");
	is_kalama    = dt_strlist_has_exact(p_rcompat, "qcom,kalama");

	if (is_canoe)          snprintf(res->soc, sizeof(res->soc), "qcom,canoe");
	else if (is_sun)       snprintf(res->soc, sizeof(res->soc), "qcom,sun");
	else if (is_pineapple) snprintf(res->soc, sizeof(res->soc), "qcom,pineapple");
	else if (is_kalama)    snprintf(res->soc, sizeof(res->soc), "qcom,kalama");
	else if (p_rcompat && p_rcompat->len > 0)
		snprintf(res->soc, sizeof(res->soc), "%.*s",
			 (int)strnlen((const char *)p_rcompat->val, p_rcompat->len),
			 (const char *)p_rcompat->val);

	/* Rule 0: Require unambiguous single active primary qcom,dwc-usb3-msm + snps,dwc3 */
	{
		struct dt_node *cands[8];
		int n_ss = 0, n_dwc = 0;
		dt_collect_active_compat(root, "qcom,dwc-usb3-msm", cands, 8, &n_ss);
		if (n_ss == 1) {
			ssusb = cands[0];
		} else if (n_ss > 1) {
			int lim = (n_ss < 8) ? n_ss : 8;
			int pri_cnt = 0;
			for (int i = 0; i < lim; i++) {
				if (dt_str_has_ci(cands[i]->name, "a600000")) {
					ssusb = cands[i];
					pri_cnt++;
				}
			}
			if (pri_cnt != 1) ssusb = NULL;
		}
		if (ssusb) {
			struct dt_node *dcands[4];
			dt_collect_active_compat(ssusb, "snps,dwc3", dcands, 4, &n_dwc);
			if (n_dwc == 1) dwc3 = dcands[0];
		}
		if (!ssusb || !dwc3) {
			res->status = DT_REJECT_NON_QCOM;
			snprintf(res->reason, sizeof(res->reason),
				 "Unambiguous active primary qcom,dwc-usb3-msm + snps,dwc3 not found (ss=%d dwc=%d)",
				 n_ss, n_dwc);
			return;
		}
	}

	/* Rule 1: Explicit USB 2.0 wiring (MUST run before PHY tuning checks!) */
	p_maxspd = dt_get_prop(dwc3, "maximum-speed");
	if (p_maxspd && strcmp((const char *)p_maxspd->val, "high-speed") == 0) {
		res->status = DT_REJECT_USB2_ONLY;
		snprintf(res->reason, sizeof(res->reason),
			 "dwc3 maximum-speed is high-speed (USB 2.0 only wiring)");
		return;
	}
	p_usbphy = dt_get_prop(dwc3, "usb-phy");
	if (p_usbphy && p_usbphy->len >= 8) {
		uint32_t ss_ph = rd_be32(p_usbphy->val + 4);
		ssphy = dt_find_by_phandle(root, ss_ph);
	}
	if (ssphy) {
		struct dt_prop *sp_compat = dt_get_prop(ssphy, "compatible");
		if (dt_strlist_contains_ci(sp_compat, "usb-nop-xceiv")) {
			res->status = DT_REJECT_USB2_ONLY;
			snprintf(res->reason, sizeof(res->reason),
				 "ssphy is usb-nop-xceiv (no SuperSpeed PHY wired)");
			return;
		}
		if (dt_node_or_ancestor_disabled(ssphy)) {
			res->status = DT_REJECT_USB2_ONLY;
			snprintf(res->reason, sizeof(res->reason),
				 "ssphy node '%s' (or ancestor) is disabled (USB 2.0 only)", ssphy->name);
			return;
		}
	}

	/* Rule 2: Lazy-DT USB 2.0 board denylist */
	for (int i = 0; lazy_usb2_boards[i]; i++) {
		if (word_match_ci(res->model, lazy_usb2_boards[i]) ||
		    (device_opt && strcasecmp(device_opt, lazy_usb2_boards[i]) == 0)) {
			res->status = DT_REJECT_USB2_ONLY;
			snprintf(res->reason, sizeof(res->reason),
				 "Known USB 2.0-only hardware board '%s' (lazy DT)",
				 lazy_usb2_boards[i]);
			return;
		}
	}

	/* Rule 3: Physical 5Gbps external redriver */
	{
		struct dt_prop *p_rd = dt_get_prop(ssusb, "ssusb_redriver");
		if (p_rd && p_rd->len >= 4) {
			struct dt_node *rn = dt_find_by_phandle(root, rd_be32(p_rd->val));
			if (rn && !dt_node_or_ancestor_disabled(rn)) {
				struct dt_prop *rc = dt_get_prop(rn, "compatible");
				if (dt_strlist_contains_ci(rc, "ps5160") ||
				    dt_strlist_contains_ci(rc, "tusb522") ||
				    dt_strlist_contains_ci(rc, "ptn36241"))
					redrv = rn;
			}
		}
		if (!redrv) redrv = dt_find_5g_redriver(root);
		if (redrv) {
			res->status = DT_REJECT_5G_REDRIVER;
			snprintf(res->reason, sizeof(res->reason),
				 "Active 5Gbps physical redriver detected (%s)", redrv->name);
			return;
		}
	}

	/* Rule 4: SoC + PHY Calibration Gate */
	if (!ssphy) {
		res->status = DT_REJECT_UNCALIBRATED_PHY;
		snprintf(res->reason, sizeof(res->reason),
			 "SuperSpeed PHY phandle missing or unresolved");
		return;
	}
	has_eyegram = dt_get_prop(ssphy, "usb3,eyegram-tuning") != NULL;
	has_eyeseq  = dt_get_prop(ssphy, "qcom,usb3-phy-eye-seq") != NULL;

	if (is_kalama) {
		res->status = DT_REJECT_UNCALIBRATED_PHY;
		snprintf(res->reason, sizeof(res->reason),
			 "SM8550 (qcom,kalama) lacks board-calibrated 10Gbps PHY");
		return;
	}
	if (is_sun || is_canoe) {
		if (!has_eyegram || !has_eyeseq) {
			res->status = DT_REJECT_UNCALIBRATED_PHY;
			snprintf(res->reason, sizeof(res->reason),
				 "%s ssphy missing usb3,eyegram-tuning / qcom,usb3-phy-eye-seq",
				 res->soc);
			return;
		}
	} else if (is_pineapple) {
		struct dt_prop *p_init = dt_get_prop(ssphy, "qcom,qmp-phy-init-seq");
		uint32_t v1d6c = 0x18U, v1578 = 0x9fU;
		int has_1d6c = qmp_init_seq_get(p_init, 0x1d6cU, &v1d6c);
		int has_1578 = qmp_init_seq_get(p_init, 0x1578U, &v1578);
		int tuned = (has_1d6c && v1d6c != 0x18U) || (has_1578 && v1578 != 0x9fU) ||
			    (has_eyegram && has_eyeseq);
		if (!tuned) {
			res->status = DT_REJECT_UNCALIBRATED_PHY;
			snprintf(res->reason, sizeof(res->reason),
				 "SM8650 (qcom,pineapple) ssphy uses untuned stock qmp-phy-init-seq");
			return;
		}
	} else {
		res->status = DT_REJECT_NON_QCOM;
		snprintf(res->reason, sizeof(res->reason),
			 "Unsupported Qualcomm/SoC platform: %s", res->soc);
		return;
	}

	/* Rule 5: Select unlock mode by ACTUAL DT cap properties (not SoC name) */
	has_host_force_gen1 = (dt_get_prop(ssusb, "host-force-gen1") != NULL) ||
			      (dt_get_prop(ssusb, "qcom,force-gen1") != NULL);

	if (p_maxspd && strcmp((const char *)p_maxspd->val, "super-speed") == 0) {
		res->status = DT_UNLOCK_DUAL_ROLE;
		snprintf(res->reason, sizeof(res->reason),
			 "10Gbps calibrated %s hardware with dwc3 maximum-speed=super-speed cap",
			 res->soc);
	} else if (has_host_force_gen1) {
		res->status = DT_UNLOCK_HOST_FORCE_GEN1;
		snprintf(res->reason, sizeof(res->reason),
			 "10Gbps calibrated %s hardware with ssusb host-force-gen1 cap",
			 res->soc);
	} else if (p_maxspd && strcmp((const char *)p_maxspd->val, "super-speed-plus") == 0) {
		res->status = DT_ALREADY_NATIVE_10G;
		snprintf(res->reason, sizeof(res->reason),
			 "Native 10Gbps %s hardware (dwc3 maximum-speed=super-speed-plus, no Gen1 cap)",
			 res->soc);
	} else {
		res->status = DT_REJECT_UNKNOWN_CAP_STATE;
		snprintf(res->reason, sizeof(res->reason),
			 "Calibrated %s hardware has unrecognized USB speed cap state (dwc3 maximum-speed=%s)",
			 res->soc, p_maxspd ? (const char *)p_maxspd->val : "absent");
	}
}

#endif /* USB_10G_DT_H */
