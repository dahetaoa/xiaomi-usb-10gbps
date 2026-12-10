/*
 * usb_10g_cfg.h — Shared configuration ABI between usb_10g_template.c (ARM64 LKM)
 * and usb_10g_ko_synth.c (on-device ELF64 ET_REL synthesizer).
 *
 * Strictly fixed-width, explicit-padding, little-endian layout.
 */
#ifndef USB_10G_CFG_H
#define USB_10G_CFG_H

#include <stdint.h>

#define USB10G_CFG_MAGIC        0x5531304753594e54ULL /* "U10GSYNT" */
#define USB10G_CFG_VERSION      2U
#define USB10G_MAX_PROBES       4U
#define USB10G_MAX_FINGERPRINT  12U
#define USB10G_SYM_NAME_MAX     48U
#define USB10G_KPROBE_BUF_SIZE  256U
#define USB10G_NO_OFFSET        0xffffffffU

struct usb10g_fp_word {
	uint32_t byte_off;
	uint32_t expected;
};

struct usb10g_probe_cfg {
	char                  symbol_name[USB10G_SYM_NAME_MAX];
	uint32_t              enabled;
	uint32_t              hook_off;
	uint32_t              expected_opcode;
	uint32_t              num_words;
	struct usb10g_fp_word fp[USB10G_MAX_FINGERPRINT];
};

struct usb10g_synth_cfg {
	uint64_t magic;
	uint32_t version;
	uint32_t dual_role_enable;

	/* Runtime struct kprobe layout offsets (verified from target Image) */
	uint32_t kp_struct_size;
	uint32_t kp_off_addr;
	uint32_t kp_off_sym;
	uint32_t kp_off_offset;
	uint32_t kp_off_pre;
	uint32_t kp_reserved0;

	/* Probe 0: dwc3_otg_start_host */
	uint32_t otg_clear_gpr;
	uint32_t otg_mdwc_gpr;
	uint32_t otg_dwc_gpr;
	uint32_t mdwc_base_off;
	uint32_t mdwc_ssphy_off;     /* USB10G_NO_OFFSET = unconditional clear */
	uint32_t ssphy_flags_off;
	uint32_t lluctl_off;         /* 0xd024 */
	uint32_t lluctl_gen1_bit;    /* 0x400 */

	/* Dual-role fields (Probes 0..3 when dual_role_enable != 0) */
	uint32_t mdwc_hwspeed_off;
	uint32_t resume_work_gpr;
	uint32_t resume_hwspeed_off;
	uint32_t resume_dwc3_sub;
	uint32_t pdev_drvdata_off;
	uint32_t gadget_drvdata_off;
	uint32_t gadget_max_speed_off;
	uint32_t dwc_gadget_off;
	uint32_t dwc_regs_off;
	uint32_t dwc_max_speed_off;
	uint32_t dwc_gmax_speed_off;
	uint32_t dwc_lluctl_off;
	uint32_t run_stop_dwc_gpr;
	uint32_t reserved0;

	struct usb10g_probe_cfg probes[USB10G_MAX_PROBES];
};

_Static_assert(sizeof(struct usb10g_fp_word) == 8, "fp_word size");
_Static_assert(sizeof(struct usb10g_probe_cfg) == 160, "probe_cfg size");
_Static_assert(sizeof(struct usb10g_synth_cfg) == 128 + 4 * 160, "synth_cfg size");

#endif /* USB_10G_CFG_H */
