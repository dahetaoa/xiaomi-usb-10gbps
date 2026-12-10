#!/system/bin/sh
# customize.sh (v1.0.0) - Xiaomi/Redmi USB 10Gbps Unlocker.

fail_install() {
    msg="$1"
    ui_print "! $msg"
    if command -v abort >/dev/null 2>&1; then
        abort "$msg"
    else
        exit 1
    fi
}

ui_print "==================================================="
ui_print " Xiaomi/Redmi USB 10Gbps Unlocker                  "
ui_print " v1.0.0 (id=xiaomi_usb_10g)                        "
ui_print "==================================================="

case "$MODPATH" in
    ""|*..*|/xiaomi_usb_10g)
        fail_install "Invalid MODPATH '$MODPATH' (expected /*/xiaomi_usb_10g)."
        ;;
    /*/xiaomi_usb_10g) ;;
    *)
        fail_install "Invalid MODPATH '$MODPATH' (expected /*/xiaomi_usb_10g)."
        ;;
esac

SYNTH_BIN="$MODPATH/bin/usb_10g_ko_synth"
for req in "$SYNTH_BIN" "$MODPATH/common.sh" "$MODPATH/post-fs-data.sh" \
           "$MODPATH/service.sh" "$MODPATH/action.sh" "$MODPATH/uninstall.sh"; do
    [ -f "$req" ] || fail_install "Missing mandatory module file: $req"
done

chmod 0755 "$SYNTH_BIN" "$MODPATH/common.sh" "$MODPATH/post-fs-data.sh" \
           "$MODPATH/service.sh" "$MODPATH/action.sh" "$MODPATH/uninstall.sh" || \
    fail_install "chmod 0755 failed on module files"
touch "$MODPATH/skip_mount" || fail_install "Failed to create skip_mount"

. "$MODPATH/common.sh"

DEV_NAME="$(usb10g_device_name)"
KVER="$(uname -r 2>/dev/null || echo unknown)"
ui_print "- Device : $DEV_NAME"
ui_print "- Kernel : $KVER"

# 1. Hardware Device-Tree Eligibility Audit
DT_BASE="/sys/firmware/devicetree/base"
[ -d "$DT_BASE" ] || fail_install "无法读取设备树 /sys/firmware/devicetree/base (DT unavailable)."

AUDIT_OUT="$("$SYNTH_BIN" audit-dt "$DT_BASE" --device "$DEV_NAME" 2>&1)"
AUDIT_RC=$?
DT_STATUS="$(printf '%s\n' "$AUDIT_OUT" | sed -n 's/^STATUS=//p' | head -n 1)"
DT_MODE="$(printf '%s\n' "$AUDIT_OUT" | sed -n 's/^MODE=//p' | head -n 1)"
DT_SOC="$(printf '%s\n' "$AUDIT_OUT" | sed -n 's/^SOC=//p' | head -n 1)"
DT_REASON="$(printf '%s\n' "$AUDIT_OUT" | sed -n 's/^REASON=//p' | head -n 1)"

ui_print "- DT Audit: ${DT_STATUS:-UNKNOWN} (soc=${DT_SOC:-unknown}, mode=${DT_MODE:-none})"

case "$DT_STATUS" in
    UNLOCK_HOST_FORCE_GEN1)
        ui_print "- 硬件审计通过：支持 10Gbps，检测到 host-force-gen1 限速，将启用 host_only 解锁。"
        ;;
    UNLOCK_DUAL_ROLE)
        ui_print "- 硬件审计通过：检测到双角色 5Gbps 限速 (maximum-speed=super-speed)，将启用 dual_role 解锁。"
        ;;
    ALREADY_NATIVE_10G)
        fail_install "本机原生已开启 10Gbps，无需安装内核解锁模块 / Already native 10Gbps ($DT_REASON)."
        ;;
    REJECT_USB2_ONLY)
        fail_install "不支持：本机硬件仅配备 USB 2.0 线路 / Unsupported USB 2.0-only hardware ($DT_REASON)."
        ;;
    REJECT_5G_REDRIVER)
        fail_install "不支持：检测到物理 5Gbps 外部中继芯片 (redriver)，硬件不支持 10Gbps / 5Gbps redriver present ($DT_REASON)."
        ;;
    REJECT_UNCALIBRATED_PHY)
        fail_install "不支持：本机 USB3 PHY 未经 10Gbps 眼图校准，禁止强开以防断链 / Uncalibrated 10Gbps PHY ($DT_REASON)."
        ;;
    REJECT_UNKNOWN_CAP_STATE)
        fail_install "不支持：设备树 USB 速率配置状态不明确，拒绝安装 / Unrecognized DT cap state ($DT_REASON)."
        ;;
    REJECT_NON_QCOM)
        fail_install "不支持：非受支持的高通 dwc3 平台 / Unsupported non-Qualcomm platform ($DT_REASON)."
        ;;
    *)
        fail_install "设备树硬件审计失败 (rc=$AUDIT_RC): $AUDIT_OUT"
        ;;
esac

# 2. Synthesize target-exact usb_10g_otg.ko & write unified manifest (with ori.img -> boot/kernel slot fallback)
mkdir -p "$MODPATH/generated" "$MODPATH/state" || fail_install "Failed to create module dirs"
chmod 0755 "$MODPATH/generated"
chmod 0700 "$MODPATH/state"

if ! usb10g_run_audit_and_synth "$MODPATH"; then
    fail_install "内核模块端侧合成失败 / Synthesis failed: $SYNTH_ERR"
fi

if ! usb10g_verify_manifest "$MODPATH"; then
    fail_install "合成产物清单校验失败 / Manifest verification failed: $MANIFEST_ERR"
fi

ui_print "- Boot   : $SYNTH_BOOT"
ui_print "- Donor  : $SYNTH_DONOR"
ui_print "- Driver : $SYNTH_DWC3"
ui_print "- Synthesized $MODPATH/generated/usb_10g_otg.ko (mode=$SYNTH_MODE) + synth.sig OK."

# 3. Preserve durable fuses/flags (legacy removal deferred until everything else succeeds)
LIVE_NEW="/data/adb/modules/xiaomi_usb_10g"
LIVE_OLD="/data/adb/modules/myron_usb_10g"

rm -f "$MODPATH/state/ko_boot_guard" "$MODPATH/state/booting"

for f in ko_crash_fuse disable_ko; do
    if [ -f "$LIVE_NEW/state/$f" ]; then
        cp -f "$LIVE_NEW/state/$f" "$MODPATH/state/$f" || fail_install "Failed to preserve $f"
    elif [ -f "$LIVE_OLD/state/$f" ]; then
        cp -f "$LIVE_OLD/state/$f" "$MODPATH/state/$f" || fail_install "Failed to migrate $f from legacy myron_usb_10g"
    fi
done

# 4. Only mark legacy myron_usb_10g for removal AFTER synthesis, manifest verification, and migration succeed
if [ -d "$LIVE_OLD" ]; then
    touch "$LIVE_OLD/remove" 2>/dev/null || true
    ui_print "- 检测到旧版模块 myron_usb_10g，已标记重启后自动移除并迁移状态。"
fi

if [ -f "$MODPATH/state/ko_crash_fuse" ]; then
    ui_print "! Notice: ko_crash_fuse preserved (insmod paused; tap Action to clear)."
fi
if [ -f "$MODPATH/state/disable_ko" ]; then
    ui_print "! Notice: disable_ko preserved (insmod disabled; tap Action to re-enable)."
fi

ui_print "- 安装完成，重启即可自动加载；支持 OTA 后自动重合成。"
