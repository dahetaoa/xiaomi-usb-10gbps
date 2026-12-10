/*
 * usb_10g_template.c — Parameterized, zero-call leaf ARM64 kprobe LKM template
 * for Xiaomi Universal USB 3.2 Gen 2 (10Gbps) Unlocker (Linux 6.1 / 6.6 / 6.12 GKI).
 *
 * Compiled once at build time into relocatable sections (.text, .init.text,
 * .exit.text, .rodata, .bss, .init.eh_frame, .note.gnu.property). At install/OTA
 * time on-device, usb_10g_ko_synth fills g_cfg in .rodata, patches the 6 kCFI
 * callee preamble words, and synthesizes target-exact .gnu.linkonce.this_module,
 * .modinfo, and __versions / __version_ext_*.
 */

#include <stddef.h>
#include <stdint.h>
#include "usb_10g_cfg.h"

typedef uint8_t  u8;
typedef uint32_t u32;
typedef uint64_t u64;

#define KERN_ERR         "\0013"
#define KERN_INFO        "\0016"
#define EINVAL           22
#define KERNEL_VA_MIN    0xffffff8000000000ULL
#define USB_SPEED_SUPER  5U
#define USB_SPEED_SSP    6U

struct pt_regs {
	u64 regs[31];
	u64 sp;
	u64 pc;
	u64 pstate;
};

struct kprobe;
typedef int (*kprobe_pre_handler_t)(struct kprobe *p, struct pt_regs *regs);

extern int  _printk(const char *fmt, ...);
extern int  register_kprobe(struct kprobe *p);
extern void unregister_kprobe(struct kprobe *p);

/*
 * Configuration block placed in .rodata and overwritten by usb_10g_ko_synth.
 * Initialized with non-zero sentinel values so Clang places it in .rodata.
 */
__attribute__((section(".rodata"), aligned(8), used))
const struct usb10g_synth_cfg g_cfg = {
	.magic              = USB10G_CFG_MAGIC,
	.version            = USB10G_CFG_VERSION,
	.dual_role_enable   = 1U,
	.kp_struct_size     = 128U,
	.kp_off_addr        = 0x28U,
	.kp_off_sym         = 0x30U,
	.kp_off_offset      = 0x38U,
	.kp_off_pre         = 0x40U,
	.kp_reserved0       = 0U,
	.otg_clear_gpr      = 8U,
	.otg_mdwc_gpr       = 19U,
	.otg_dwc_gpr        = 20U,
	.mdwc_base_off      = 0x8U,
	.mdwc_ssphy_off     = 0x1c8U,
	.ssphy_flags_off    = 0x10U,
	.lluctl_off         = 0xd024U,
	.lluctl_gen1_bit    = 0x400U,
	.mdwc_hwspeed_off   = 0x4c4U,
	.resume_work_gpr    = 19U,
	.resume_hwspeed_off = 0x2a4U,
	.resume_dwc3_sub    = 0x1f8U,
	.pdev_drvdata_off   = 0xa8U,
	.gadget_drvdata_off = 0x108U,
	.gadget_max_speed_off = 0x5cU,
	.dwc_gadget_off     = 0x370U,
	.dwc_regs_off       = 0x3d8U,
	.dwc_max_speed_off  = 0x45cU,
	.dwc_gmax_speed_off = 0x460U,
	.dwc_lluctl_off     = 0xf24U,
	.run_stop_dwc_gpr   = 19U,
};

/* Runtime-indexed kprobe storage supporting any sizeof(struct kprobe) <= 256 */
static u8  kp_buf[USB10G_MAX_PROBES][USB10G_KPROBE_BUF_SIZE] __attribute__((aligned(16)));
static u8  g_registered[USB10G_MAX_PROBES];
static volatile u32 g_armed;
static u32 g_hits[USB10G_MAX_PROBES];
static u32 g_gen1_cleared;
static u32 g_speed_upgraded;

/*
 * Opaque pointer barrier prevents Clang from constant-folding fields of g_cfg
 * while keeping g_cfg in read-only .rodata and emitting zero extra instructions.
 */
static inline __attribute__((always_inline)) const struct usb10g_synth_cfg *get_cfg(void)
{
	const struct usb10g_synth_cfg *p = &g_cfg;

	__asm__("" : "+r"(p));
	return p;
}

static inline __attribute__((always_inline)) int is_kptr_aligned8(u64 va)
{
	return va >= KERNEL_VA_MIN && (va & 7ULL) == 0ULL;
}

static inline __attribute__((always_inline)) int is_kptr_aligned4(u64 va)
{
	return va >= KERNEL_VA_MIN && (va & 3ULL) == 0ULL;
}

static inline __attribute__((always_inline)) void upgrade_u32_5_to_6(u64 addr)
{
	volatile u32 *p = (volatile u32 *)(uintptr_t)addr;

	if (*p == USB_SPEED_SUPER) {
		*p = USB_SPEED_SSP;
		__atomic_fetch_add(&g_speed_upgraded, 1U, __ATOMIC_RELAXED);
	}
}

static inline __attribute__((always_inline)) void clear_lluctl_gen1(u64 reg_va, u32 mask)
{
	volatile u32 *reg = (volatile u32 *)(uintptr_t)reg_va;
	u32 val;

	val = *reg;
	__asm__ volatile("dmb oshld" ::: "memory");
	if ((val & mask) != 0U) {
		__asm__ volatile("dmb oshst" ::: "memory");
		*reg = val & ~mask;
		(void)*reg;
		__asm__ volatile("dmb oshld" ::: "memory");
		__atomic_fetch_add(&g_gen1_cleared, 1U, __ATOMIC_RELAXED);
	}
}

static inline __attribute__((always_inline)) void upgrade_dwc_and_gadget(
	const struct usb10g_synth_cfg *cfg, u64 dwc_va)
{
	u64 gadget_va;

	if (!is_kptr_aligned8(dwc_va))
		return;
	upgrade_u32_5_to_6(dwc_va + cfg->dwc_max_speed_off);
	upgrade_u32_5_to_6(dwc_va + cfg->dwc_gmax_speed_off);
	gadget_va = *(const volatile u64 *)(uintptr_t)(dwc_va + cfg->dwc_gadget_off);
	if (is_kptr_aligned8(gadget_va))
		upgrade_u32_5_to_6(gadget_va + cfg->gadget_max_speed_off);
}

/*
 * Probe 0: dwc3_otg_start_host + otg_hook_off (zero-call leaf).
 * Works across 6.1 (tst+b.eq), 6.6 (cbnz), and 6.12 (cmp+b.eq).
 */
static int __attribute__((noinline, used))
otg_host_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	const struct usb10g_synth_cfg *cfg = get_cfg();
	u64 mdwc_va, base_va, ss_phy_va, dwc_va;
	u32 gpr;
	int do_clear = 1;

	(void)p;
	if (__atomic_load_n(&g_armed, __ATOMIC_ACQUIRE) == 0U)
		return 0;
	if (!regs)
		return 0;

	__atomic_fetch_add(&g_hits[0], 1U, __ATOMIC_RELAXED);

	gpr = cfg->otg_mdwc_gpr;
	if (gpr >= 31U)
		return 0;

	mdwc_va = regs->regs[gpr];
	if (!is_kptr_aligned8(mdwc_va))
		return 0;

	gpr = cfg->otg_clear_gpr;
	if (gpr < 31U)
		regs->regs[gpr] = 0ULL;

	base_va = *(const volatile u64 *)(uintptr_t)(mdwc_va + cfg->mdwc_base_off);
	if (is_kptr_aligned4(base_va)) {
		if (cfg->mdwc_ssphy_off != USB10G_NO_OFFSET) {
			do_clear = 0;
			ss_phy_va = *(const volatile u64 *)(uintptr_t)(mdwc_va + cfg->mdwc_ssphy_off);
			if (is_kptr_aligned8(ss_phy_va)) {
				u8 flags = *(const volatile u8 *)(uintptr_t)(ss_phy_va + cfg->ssphy_flags_off);
				if ((flags & 1U) != 0U)
					do_clear = 1;
			}
		}
		if (do_clear)
			clear_lluctl_gen1(base_va + cfg->lluctl_off, cfg->lluctl_gen1_bit);
	}

	if (cfg->dual_role_enable != 0U) {
		upgrade_u32_5_to_6(mdwc_va + cfg->mdwc_hwspeed_off);
		gpr = cfg->otg_dwc_gpr;
		if (gpr < 31U) {
			dwc_va = regs->regs[gpr];
			upgrade_dwc_and_gadget(cfg, dwc_va);
		}
	}

	return 0;
}

/*
 * Probe 1 (dual_role): dwc3_resume_work + off (zero-call leaf).
 * Upgrades mdwc->hw_supp_speed (5 -> 6) right before dwc->maximum_speed clobber
 * and dwc3_core_init.
 */
static int __attribute__((noinline, used))
resume_work_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	const struct usb10g_synth_cfg *cfg = get_cfg();
	u64 work_va, pdev_va, dwc_va;
	u32 gpr;

	(void)p;
	if (__atomic_load_n(&g_armed, __ATOMIC_ACQUIRE) == 0U)
		return 0;
	if (!regs)
		return 0;

	__atomic_fetch_add(&g_hits[1], 1U, __ATOMIC_RELAXED);

	gpr = cfg->resume_work_gpr;
	if (gpr >= 31U)
		return 0;

	work_va = regs->regs[gpr];
	if (!is_kptr_aligned8(work_va))
		return 0;

	upgrade_u32_5_to_6(work_va + cfg->resume_hwspeed_off);

	if (cfg->resume_dwc3_sub != 0U && work_va > (u64)cfg->resume_dwc3_sub) {
		pdev_va = *(const volatile u64 *)(uintptr_t)(work_va - cfg->resume_dwc3_sub);
		if (is_kptr_aligned8(pdev_va)) {
			dwc_va = *(const volatile u64 *)(uintptr_t)(pdev_va + cfg->pdev_drvdata_off);
			upgrade_dwc_and_gadget(cfg, dwc_va);
		}
	}

	return 0;
}

/*
 * Probe 2 (dual_role): dwc3_gadget_set_speed + off (zero-call leaf).
 * Upgrades speed arg (w1: 5 -> 6) ONLY while gadget->max_speed is still 5
 * (board DT cap), so intentional Gen1 function drivers / sysfs max_speed=super-speed
 * are respected once gadget->max_speed is 6.
 */
static int __attribute__((noinline, used))
set_speed_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	const struct usb10g_synth_cfg *cfg = get_cfg();
	u64 gadget_va, dwc_va;

	(void)p;
	if (__atomic_load_n(&g_armed, __ATOMIC_ACQUIRE) == 0U)
		return 0;
	if (!regs)
		return 0;

	__atomic_fetch_add(&g_hits[2], 1U, __ATOMIC_RELAXED);

	gadget_va = regs->regs[0];
	if (is_kptr_aligned8(gadget_va)) {
		volatile u32 *gmax = (volatile u32 *)(uintptr_t)(gadget_va + cfg->gadget_max_speed_off);
		int was_capped = (*gmax == USB_SPEED_SUPER);

		if (was_capped) {
			*gmax = USB_SPEED_SSP;
			__atomic_fetch_add(&g_speed_upgraded, 1U, __ATOMIC_RELAXED);
			if ((u32)regs->regs[1] == USB_SPEED_SUPER) {
				regs->regs[1] = (u64)USB_SPEED_SSP;
				__atomic_fetch_add(&g_speed_upgraded, 1U, __ATOMIC_RELAXED);
			}
		}
		dwc_va = *(const volatile u64 *)(uintptr_t)(gadget_va + cfg->gadget_drvdata_off);
		if (is_kptr_aligned8(dwc_va)) {
			upgrade_u32_5_to_6(dwc_va + cfg->dwc_max_speed_off);
			if (was_capped)
				upgrade_u32_5_to_6(dwc_va + cfg->dwc_gmax_speed_off);
		}
	}

	return 0;
}

/*
 * Probe 3 (dual_role): dwc3_gadget_run_stop + off (zero-call leaf).
 * Upgrades dwc/gadget speeds (5 -> 6) and clears DWC3_LLUCTL BIT(10) right before
 * DWC3_DCFG speed selection.
 */
static int __attribute__((noinline, used))
run_stop_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	const struct usb10g_synth_cfg *cfg = get_cfg();
	u64 dwc_va, regs_va;
	u32 gpr;

	(void)p;
	if (__atomic_load_n(&g_armed, __ATOMIC_ACQUIRE) == 0U)
		return 0;
	if (!regs)
		return 0;

	__atomic_fetch_add(&g_hits[3], 1U, __ATOMIC_RELAXED);

	gpr = cfg->run_stop_dwc_gpr;
	if (gpr >= 31U)
		return 0;

	dwc_va = regs->regs[gpr];
	if (!is_kptr_aligned8(dwc_va))
		return 0;

	upgrade_dwc_and_gadget(cfg, dwc_va);

	regs_va = *(const volatile u64 *)(uintptr_t)(dwc_va + cfg->dwc_regs_off);
	if (is_kptr_aligned4(regs_va))
		clear_lluctl_gen1(regs_va + cfg->dwc_lluctl_off, cfg->lluctl_gen1_bit);

	return 0;
}

static inline __attribute__((always_inline)) void zero_kp_bytes(u8 *buf)
{
	volatile u64 *q = (volatile u64 *)buf;
	u32 i;

	for (i = 0U; i < USB10G_KPROBE_BUF_SIZE / 8U; i++)
		q[i] = 0ULL;
}

static inline __attribute__((always_inline)) void kp_set_u64(u8 *buf, u32 off, u64 v)
{
	*(volatile u64 *)(buf + off) = v;
}

static inline __attribute__((always_inline)) void kp_set_u32(u8 *buf, u32 off, u32 v)
{
	*(volatile u32 *)(buf + off) = v;
}

static inline __attribute__((always_inline)) u64 kp_get_u64(const u8 *buf, u32 off)
{
	return *(const volatile u64 *)(buf + off);
}

static inline __attribute__((always_inline)) kprobe_pre_handler_t get_handler(u32 idx)
{
	if (idx == 0U)
		return otg_host_pre_handler;
	if (idx == 1U)
		return resume_work_pre_handler;
	if (idx == 2U)
		return set_speed_pre_handler;
	return run_stop_pre_handler;
}

__attribute__((section(".init.text"), cold))
int init_module(void)
{
	const struct usb10g_synth_cfg *cfg = get_cfg();
	u8 kp_lookup[USB10G_KPROBE_BUF_SIZE] __attribute__((aligned(16)));
	u64 resolved_fn[USB10G_MAX_PROBES];
	u32 i, j, k, max_probes, active_cnt = 0U;
	int reg_ret;

	if (cfg->magic != USB10G_CFG_MAGIC || cfg->version != USB10G_CFG_VERSION) {
		_printk(KERN_ERR "usb_10g_otg: invalid synth cfg magic/version\n");
		return -EINVAL;
	}
	if (cfg->kp_struct_size < 0x60U || cfg->kp_struct_size > USB10G_KPROBE_BUF_SIZE ||
	    cfg->kp_off_addr + 8U > cfg->kp_struct_size ||
	    cfg->kp_off_sym + 8U > cfg->kp_struct_size ||
	    cfg->kp_off_offset + 4U > cfg->kp_struct_size ||
	    cfg->kp_off_pre + 8U > cfg->kp_struct_size) {
		_printk(KERN_ERR "usb_10g_otg: invalid kprobe layout in cfg\n");
		return -EINVAL;
	}

	__atomic_store_n(&g_armed, 0U, __ATOMIC_RELEASE);
	__atomic_store_n(&g_gen1_cleared, 0U, __ATOMIC_RELAXED);
	__atomic_store_n(&g_speed_upgraded, 0U, __ATOMIC_RELAXED);
	for (i = 0U; i < USB10G_MAX_PROBES; i++) {
		g_registered[i] = 0U;
		__atomic_store_n(&g_hits[i], 0U, __ATOMIC_RELAXED);
		resolved_fn[i] = 0ULL;
	}

	max_probes = cfg->dual_role_enable ? USB10G_MAX_PROBES : 1U;

	/* Stage 1 & 2: Resolve & pre-verify ALL active probes before arming any */
	for (i = 0U; i < max_probes; i++) {
		const struct usb10g_probe_cfg *pc = &cfg->probes[i];
		u64 fn_va;

		if (pc->enabled == 0U)
			continue;
		if (pc->num_words == 0U || pc->num_words > USB10G_MAX_FINGERPRINT) {
			_printk(KERN_ERR "usb_10g_otg: probe[%u] invalid fingerprint count %u\n",
				i, pc->num_words);
			return -EINVAL;
		}

		zero_kp_bytes(kp_lookup);
		kp_set_u64(kp_lookup, cfg->kp_off_sym, (u64)(uintptr_t)pc->symbol_name);
		kp_set_u32(kp_lookup, cfg->kp_off_offset, 0U);
		kp_set_u64(kp_lookup, cfg->kp_off_pre, 0ULL);

		reg_ret = register_kprobe((struct kprobe *)kp_lookup);
		if (reg_ret != 0) {
			_printk(KERN_ERR "usb_10g_otg: lookup register_kprobe(%s) failed: %d\n",
				pc->symbol_name, reg_ret);
			return reg_ret < 0 ? reg_ret : -EINVAL;
		}

		fn_va = kp_get_u64(kp_lookup, cfg->kp_off_addr);
		unregister_kprobe((struct kprobe *)kp_lookup);

		if (!is_kptr_aligned4(fn_va)) {
			_printk(KERN_ERR "usb_10g_otg: invalid resolved base %px for %s\n",
				(const void *)(uintptr_t)fn_va, pc->symbol_name);
			return -EINVAL;
		}

		for (k = 0U; k < pc->num_words; k++) {
			u32 off = pc->fp[k].byte_off;
			u32 exp = pc->fp[k].expected;
			u32 got = *(const volatile u32 *)(uintptr_t)(fn_va + off);
			if (got != exp) {
				_printk(KERN_ERR "usb_10g_otg: pre-verify mismatch %s+0x%x "
					"(got=0x%08x exp=0x%08x)\n",
					pc->symbol_name, off, got, exp);
				return -EINVAL;
			}
		}

		resolved_fn[i] = fn_va;
		active_cnt++;
	}

	if (active_cnt == 0U) {
		_printk(KERN_ERR "usb_10g_otg: no active probes configured\n");
		return -EINVAL;
	}

	/* Stage 3: Register all verified probes while g_armed == 0, then arm atomically */
	for (i = 0U; i < max_probes; i++) {
		const struct usb10g_probe_cfg *pc = &cfg->probes[i];

		if (pc->enabled == 0U)
			continue;

		zero_kp_bytes(kp_buf[i]);
		kp_set_u64(kp_buf[i], cfg->kp_off_addr, resolved_fn[i] + pc->hook_off);
		kp_set_u64(kp_buf[i], cfg->kp_off_sym, 0ULL);
		kp_set_u32(kp_buf[i], cfg->kp_off_offset, 0U);
		kp_set_u64(kp_buf[i], cfg->kp_off_pre, (u64)(uintptr_t)get_handler(i));

		reg_ret = register_kprobe((struct kprobe *)kp_buf[i]);
		if (reg_ret != 0) {
			_printk(KERN_ERR "usb_10g_otg: register_kprobe(%s+0x%x) failed: %d\n",
				pc->symbol_name, pc->hook_off, reg_ret);
			if (reg_ret > 0)
				reg_ret = -EINVAL;
			goto unwind;
		}

		g_registered[i] = 1U;
	}

	__atomic_store_n(&g_armed, 1U, __ATOMIC_RELEASE);

	_printk(KERN_INFO "usb_10g_otg: armed %u probe(s) (mode=%s)\n",
		active_cnt, cfg->dual_role_enable ? "dual_role" : "host_only");
	return 0;

unwind:
	__atomic_store_n(&g_armed, 0U, __ATOMIC_RELEASE);
	for (j = i; j > 0U; j--) {
		if (g_registered[j - 1U]) {
			unregister_kprobe((struct kprobe *)kp_buf[j - 1U]);
			g_registered[j - 1U] = 0U;
		}
	}
	return reg_ret;
}

__attribute__((section(".exit.text"), cold))
void cleanup_module(void)
{
	u32 i;

	__atomic_store_n(&g_armed, 0U, __ATOMIC_RELEASE);

	for (i = USB10G_MAX_PROBES; i > 0U; i--) {
		if (g_registered[i - 1U]) {
			unregister_kprobe((struct kprobe *)kp_buf[i - 1U]);
			g_registered[i - 1U] = 0U;
		}
	}

	_printk(KERN_INFO "usb_10g_otg: unregistered (hits=%u/%u/%u/%u gen1_clr=%u spd_upg=%u)\n",
		__atomic_load_n(&g_hits[0], __ATOMIC_RELAXED),
		__atomic_load_n(&g_hits[1], __ATOMIC_RELAXED),
		__atomic_load_n(&g_hits[2], __ATOMIC_RELAXED),
		__atomic_load_n(&g_hits[3], __ATOMIC_RELAXED),
		__atomic_load_n(&g_gen1_cleared, __ATOMIC_RELAXED),
		__atomic_load_n(&g_speed_upgraded, __ATOMIC_RELAXED));
}
