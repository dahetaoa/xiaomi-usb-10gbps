/*
 * usb_10g_ko_synth.c — Standalone on-device ARM64 & host tool for the Xiaomi
 * Universal USB 3.2 Gen 2 (10Gbps) Hardware & OTG Unlocker (id=xiaomi_usb_10g, v1.0.0).
 *
 * Subcommands:
 *   audit-dt <fs_dir_or_dtb> [--overlay <dtbo.dtb>] [--device <codename>]
 *   synth    --boot <boot_or_Image> --donor <ko_or_dir> --dwc3 <dwc3-msm.ko>
 *            --out <out.ko> [--mode <host_only|dual_role|auto>]
 *            [--dt <fs_dir_or_dtb>] [--overlay <dtbo.dtb>] [--device <codename>]
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include "usb_10g_cfg.h"
#include "usb_10g_decomp.h"
#include "usb_10g_dt.h"
#include "usb_10g_image.h"
#include "usb_10g_elf.h"

static struct dt_node *load_dt_path(const char *path, const char *overlay_path)
{
	struct stat st;
	struct dt_node *root = NULL;

	if (stat(path, &st) != 0) {
		fprintf(stderr, "error: cannot stat DT path '%s'\n", path);
		return NULL;
	}
	if (S_ISDIR(st.st_mode)) {
		root = dt_new_node("");
		if (!root || dt_load_dir_rec(path, root, 0) != 0) {
			dt_free(root);
			fprintf(stderr, "error: failed to load DT directory '%s'\n", path);
			return NULL;
		}
	} else {
		size_t flen = 0;
		uint8_t *fbuf = read_whole_file(path, &flen);
		if (!fbuf) {
			fprintf(stderr, "error: failed to read DTB '%s'\n", path);
			return NULL;
		}
		root = dt_load_fdt(fbuf, flen);
		free(fbuf);
		if (!root) {
			fprintf(stderr, "error: invalid FDT binary '%s'\n", path);
			return NULL;
		}
	}

	if (overlay_path) {
		size_t olen = 0;
		uint8_t *obuf = read_whole_file(overlay_path, &olen);
		struct dt_node *ovl;
		if (!obuf) {
			fprintf(stderr, "error: failed to read overlay DTB '%s'\n", overlay_path);
			dt_free(root);
			return NULL;
		}
		ovl = dt_load_fdt(obuf, olen);
		free(obuf);
		if (!ovl) {
			fprintf(stderr, "error: invalid overlay FDT '%s'\n", overlay_path);
			dt_free(root);
			return NULL;
		}
		if (dt_apply_overlay(root, ovl) != 0) {
			fprintf(stderr, "error: failed to resolve/apply overlay DTB '%s'\n", overlay_path);
			dt_free(ovl);
			dt_free(root);
			return NULL;
		}
		dt_free(ovl);
	}
	return root;
}

static int cmd_audit_dt(int argc, char **argv)
{
	const char *dt_path = NULL;
	const char *ovl_path = NULL;
	const char *dev_name = NULL;
	struct dt_node *root;
	struct dt_audit_result res;

	for (int i = 0; i < argc; i++) {
		if (strcmp(argv[i], "--overlay") == 0 && i + 1 < argc) {
			ovl_path = argv[++i];
		} else if (strcmp(argv[i], "--device") == 0 && i + 1 < argc) {
			dev_name = argv[++i];
		} else if (argv[i][0] != '-' && !dt_path) {
			dt_path = argv[i];
		} else {
			fprintf(stderr, "error: unknown option '%s'\n", argv[i]);
			return 1;
		}
	}
	if (!dt_path) {
		fprintf(stderr, "usage: usb_10g_ko_synth audit-dt <fs_dir_or_dtb> [--overlay <dtbo.dtb>] [--device <codename>]\n");
		return 1;
	}

	root = load_dt_path(dt_path, ovl_path);
	if (!root) return 1;
	audit_dt_classify(root, dev_name, &res);
	dt_free(root);

	printf("STATUS=%s\n", dt_status_name(res.status));
	printf("MODE=%s\n", dt_mode_name(res.status));
	printf("SOC=%s\n", res.soc);
	printf("MODEL=%s\n", res.model);
	printf("REASON=%s\n", res.reason);

	if (res.status == DT_UNLOCK_HOST_FORCE_GEN1 || res.status == DT_UNLOCK_DUAL_ROLE)
		return 0;
	if (res.status == DT_ALREADY_NATIVE_10G)
		return 10;
	return 11;
}

static int cmd_synth(int argc, char **argv)
{
	const char *boot_path = NULL;
	const char *donor_path = NULL;
	const char *dwc3_path = NULL;
	const char *out_path = NULL;
	const char *mode_str = "host_only";
	const char *dt_path = NULL;
	const char *ovl_path = NULL;
	const char *dev_name = NULL;
	int dual_role = 0;
	int mode_explicit = 0;

	struct donor_abi dabi;
	struct image_abi iabi;
	struct usb10g_synth_cfg cfg;
	uint8_t *img_buf = NULL;
	size_t img_len = 0;

	for (int i = 0; i < argc; i++) {
		if (strcmp(argv[i], "--boot") == 0 && i + 1 < argc) {
			boot_path = argv[++i];
		} else if (strcmp(argv[i], "--donor") == 0 && i + 1 < argc) {
			donor_path = argv[++i];
		} else if (strcmp(argv[i], "--dwc3") == 0 && i + 1 < argc) {
			dwc3_path = argv[++i];
		} else if (strcmp(argv[i], "--out") == 0 && i + 1 < argc) {
			out_path = argv[++i];
		} else if (strcmp(argv[i], "--mode") == 0 && i + 1 < argc) {
			mode_str = argv[++i];
			mode_explicit = 1;
		} else if (strcmp(argv[i], "--dt") == 0 && i + 1 < argc) {
			dt_path = argv[++i];
		} else if (strcmp(argv[i], "--overlay") == 0 && i + 1 < argc) {
			ovl_path = argv[++i];
		} else if (strcmp(argv[i], "--device") == 0 && i + 1 < argc) {
			dev_name = argv[++i];
		} else {
			fprintf(stderr, "error: unknown argument '%s'\n", argv[i]);
			return 1;
		}
	}

	if (!boot_path || !donor_path || !dwc3_path || !out_path) {
		fprintf(stderr, "usage: usb_10g_ko_synth synth --boot <boot_or_Image> --donor <ko_or_dir> "
			"--dwc3 <dwc3-msm.ko> --out <out.ko> [--mode host_only|dual_role|auto] "
			"[--dt <dt_path>] [--overlay <dtbo.dtb>] [--device <name>]\n");
		return 1;
	}

	if (strcmp(mode_str, "auto") == 0 || (!mode_explicit && dt_path)) {
		struct dt_node *root;
		struct dt_audit_result res;
		if (!dt_path) {
			fprintf(stderr, "error: --mode auto requires --dt <fs_dir_or_dtb>\n");
			return 1;
		}
		root = load_dt_path(dt_path, ovl_path);
		if (!root) return 1;
		audit_dt_classify(root, dev_name, &res);
		dt_free(root);
		if (res.status == DT_UNLOCK_HOST_FORCE_GEN1) {
			dual_role = 0;
		} else if (res.status == DT_UNLOCK_DUAL_ROLE) {
			dual_role = 1;
		} else {
			fprintf(stderr, "error: DT audit rejected synthesis: %s (%s)\n",
				dt_status_name(res.status), res.reason);
			return 1;
		}
	} else if (strcmp(mode_str, "dual_role") == 0) {
		dual_role = 1;
	} else if (strcmp(mode_str, "host_only") == 0) {
		dual_role = 0;
	} else {
		fprintf(stderr, "error: invalid --mode '%s' (expected host_only, dual_role, or auto)\n", mode_str);
		return 1;
	}

	/* 1. Donor GKI .ko ABI */
	if (load_donor_abi(donor_path, &dabi) != 0)
		return 1;

	/* 2. Boot/Image extraction + PREL32 ksymtab/kcrctab + kprobe/kCFI ABI */
	if (load_kernel_image(boot_path, &img_buf, &img_len) != 0)
		return 1;

	memset(&iabi, 0, sizeof(iabi));
	if (image_stage1_ksymtab(img_buf, img_len, &iabi) != 0 ||
	    image_stage2_3_kprobe_abi(img_buf, img_len, &iabi) != 0) {
		free(img_buf);
		return 1;
	}

	/* Mandatory cross-check: donor .ko CRCs & kCFI MUST match target Image */
	if (dabi.crc_module_layout != iabi.crc_module_layout) {
		fprintf(stderr, "error: module_layout CRC mismatch (donor=0x%08x image=0x%08x)\n",
			dabi.crc_module_layout, iabi.crc_module_layout);
		free(img_buf);
		return 1;
	}
	if (dabi.has_crc_printk && dabi.crc_printk != iabi.crc_printk) {
		fprintf(stderr, "error: _printk CRC mismatch (donor=0x%08x image=0x%08x)\n",
			dabi.crc_printk, iabi.crc_printk);
		free(img_buf);
		return 1;
	}
	if (dabi.kcfi_init != iabi.kcfi_init || dabi.kcfi_exit != iabi.kcfi_exit) {
		fprintf(stderr, "error: kCFI mismatch (donor=%08x/%08x image=%08x/%08x)\n",
			dabi.kcfi_init, dabi.kcfi_exit, iabi.kcfi_init, iabi.kcfi_exit);
		free(img_buf);
		return 1;
	}

	if (dual_role) {
		if (image_stage4_dual_role(img_buf, img_len, &iabi) != 0) {
			free(img_buf);
			return 1;
		}
	}
	free(img_buf);
	img_buf = NULL;

	/* 3. Build usb10g_synth_cfg & analyze dwc3-msm.ko */
	memset(&cfg, 0, sizeof(cfg));
	cfg.magic            = USB10G_CFG_MAGIC;
	cfg.version          = USB10G_CFG_VERSION;
	cfg.dual_role_enable = (uint32_t)dual_role;
	cfg.kp_struct_size   = iabi.kp_struct_size;
	cfg.kp_off_addr      = iabi.kp_off_addr;
	cfg.kp_off_sym       = iabi.kp_off_sym;
	cfg.kp_off_offset    = iabi.kp_off_offset;
	cfg.kp_off_pre       = iabi.kp_off_pre;
	cfg.kp_reserved0     = 0U;

	if (dual_role) {
		cfg.gadget_drvdata_off   = iabi.gadget_drvdata_off;
		cfg.gadget_max_speed_off = iabi.gadget_max_speed_off;
		cfg.dwc_gadget_off       = iabi.dwc_gadget_off;
		cfg.dwc_regs_off         = iabi.dwc_regs_off;
		cfg.dwc_max_speed_off    = iabi.dwc_max_speed_off;
		cfg.dwc_gmax_speed_off   = iabi.dwc_gmax_speed_off;
		cfg.dwc_lluctl_off       = iabi.dwc_lluctl_off;
		cfg.run_stop_dwc_gpr     = iabi.run_stop_dwc_gpr;
		cfg.probes[2]            = iabi.probe_set_speed;
		cfg.probes[3]            = iabi.probe_run_stop;
	}

	if (analyze_dwc3_msm_ko(dwc3_path, dual_role, &iabi, &cfg) != 0)
		return 1;

	/* 4. Emit canonical ELF64 ET_REL usb_10g_otg.ko atomically */
	if (emit_ko_elf(out_path, &dabi, &iabi, &cfg) != 0)
		return 1;

	printf("SYNTH=OK\n");
	printf("OUT=%s\n", out_path);
	printf("DONOR=%s\n", dabi.path);
	printf("MODE=%s\n", dual_role ? "dual_role" : "host_only");
	printf("VERMAGIC=%s\n", dabi.vermagic);
	printf("THIS_MODULE=0x%x (init=+0x%x exit=+0x%x ext_ver=%d eh_frame=%d)\n",
	       dabi.this_module_size, dabi.init_reloc_off, dabi.exit_reloc_off,
	       dabi.has_ext_versions, dabi.has_init_eh_frame);
	printf("CRCS=ml:0x%08x printk:0x%08x reg_kp:0x%08x unreg_kp:0x%08x\n",
	       iabi.crc_module_layout, iabi.crc_printk,
	       iabi.crc_register_kprobe, iabi.crc_unregister_kprobe);
	printf("KCFI=init:0x%08x exit:0x%08x pre:0x%08x\n",
	       iabi.kcfi_init, iabi.kcfi_exit, iabi.kcfi_pre);
	printf("KPROBE=sz:%u addr:+0x%x sym:+0x%x off:+0x%x pre:+0x%x flags:+0x%x\n",
	       cfg.kp_struct_size, cfg.kp_off_addr, cfg.kp_off_sym, cfg.kp_off_offset,
	       cfg.kp_off_pre, iabi.kp_off_flags);
	for (uint32_t i = 0; i < (dual_role ? 4U : 1U); i++) {
		if (!cfg.probes[i].enabled) continue;
		printf("PROBE%u=%s+0x%x op=0x%08x fp=%u\n",
		       i, cfg.probes[i].symbol_name, cfg.probes[i].hook_off,
		       cfg.probes[i].expected_opcode, cfg.probes[i].num_words);
	}
	return 0;
}

int main(int argc, char **argv)
{
	if (argc < 2) {
		fprintf(stderr, "usage: usb_10g_ko_synth <audit-dt|synth> [options]\n");
		return 1;
	}
	if (strcmp(argv[1], "audit-dt") == 0)
		return cmd_audit_dt(argc - 2, argv + 2);
	if (strcmp(argv[1], "synth") == 0)
		return cmd_synth(argc - 2, argv + 2);
	fprintf(stderr, "error: unknown subcommand '%s' (expected audit-dt or synth)\n", argv[1]);
	return 1;
}
