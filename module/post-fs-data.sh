#!/system/bin/sh
# post-fs-data.sh (v1.0.0) - Guarded early-boot loader with full manifest verification.

MODDIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
KO_PATH="$MODDIR/generated/usb_10g_otg.ko"
STATE="$MODDIR/state"
LOG="$STATE/boot.log"

mkdir -p "$STATE"
chmod 0700 "$STATE"

if [ -f "$LOG" ]; then
    cp -f "$LOG" "$STATE/boot.prev.log" 2>/dev/null || true
fi
exec > "$LOG" 2>&1
BOOT_ID="$(cat /proc/sys/kernel/random/boot_id 2>/dev/null || echo unknown)"
echo "=== xiaomi_usb_10g post-fs-data v1.0.0 $(date) boot_id=$BOOT_ID ==="

if [ -e "$MODDIR/disable" ] || [ -e "$MODDIR/remove" ]; then
    echo "Module disabled or pending removal; skipping."
    echo "DISABLED" > "$STATE/ko_status"
    exit 0
fi

if [ ! -f "$MODDIR/common.sh" ]; then
    echo "[ERROR] Missing $MODDIR/common.sh; skipping load."
    echo "MISSING_COMMON" > "$STATE/ko_status"
    exit 0
fi
. "$MODDIR/common.sh"

# Boot-window crash-fuse check (only remove guard AFTER fuse write + sync succeeds)
KO_TRIPPED_THIS_BOOT=0
if [ -f "$STATE/ko_boot_guard" ]; then
    prev_guard="$(cat "$STATE/ko_boot_guard" 2>/dev/null || echo unknown)"
    if printf 'interrupted boot_id=%s prev=%s\n' "$BOOT_ID" "$prev_guard" > "$STATE/ko_crash_fuse" && sync; then
        rm -f "$STATE/ko_boot_guard" "$STATE/booting"
        sync
        KO_TRIPPED_THIS_BOOT=1
        echo "[SAFEGUARD] Previous boot interrupted with ko_boot_guard armed ($prev_guard); tripped ko_crash_fuse."
    else
        KO_TRIPPED_THIS_BOOT=1
        echo "[SAFEGUARD] ERROR: failed to persist ko_crash_fuse; keeping ko_boot_guard armed."
    fi
fi

if [ "$KO_TRIPPED_THIS_BOOT" -eq 1 ] || [ -f "$STATE/ko_boot_guard" ]; then
    echo "[SAFEGUARD] ko_crash_fuse tripped; skipping usb_10g_otg.ko on this boot."
    echo "FUSE_TRIPPED" > "$STATE/ko_status"
elif [ -f "$STATE/ko_crash_fuse" ]; then
    echo "[SAFEGUARD] ko_crash_fuse active; skipping usb_10g_otg.ko."
    echo "SKIPPED_FUSE" > "$STATE/ko_status"
elif [ -f "$STATE/disable_ko" ]; then
    echo "[USB_10G] Disabled by user ($STATE/disable_ko); skipping usb_10g_otg.ko."
    echo "DISABLED_BY_USER" > "$STATE/ko_status"
elif ! usb10g_verify_manifest "$MODDIR"; then
    echo "[USB_10G] Manifest check failed ($MANIFEST_ERR); deferring DT audit + resynthesis to service.sh."
    echo "NEED_RESYNTH" > "$STATE/ko_status"
elif [ -d /sys/module/usb_10g_otg ]; then
    echo "[USB_10G] usb_10g_otg already loaded."
    echo "ACTIVE" > "$STATE/ko_status"
elif [ ! -d /sys/module/dwc3_msm ]; then
    echo "[USB_10G] dwc3_msm not loaded yet at post-fs-data; deferring to service.sh."
    echo "DEFERRED_TO_SERVICE" > "$STATE/ko_status"
elif ! { printf 'boot_id=%s component=usb_10g_otg.ko\n' "$BOOT_ID" > "$STATE/ko_boot_guard" && sync; }; then
    rm -f "$STATE/ko_boot_guard"
    echo "[WARN] Failed to arm ko_boot_guard; skipping usb_10g_otg.ko."
    echo "GUARD_WRITE_FAILED" > "$STATE/ko_status"
else
    KVER="$(uname -r 2>/dev/null || echo unknown)"
    INSMOD_BIN="/system/bin/insmod"
    [ -x "$INSMOD_BIN" ] || INSMOD_BIN="insmod"
    rc=0
    "$INSMOD_BIN" "$KO_PATH" || rc=$?
    if [ "$rc" -eq 0 ]; then
        echo "LOADED_GUARDED" > "$STATE/ko_status"
        sync
        echo "[USB_10G] Loaded usb_10g_otg.ko OK (vermagic=$KVER); ko_boot_guard kept through boot settle."
    else
        rm -f "$STATE/ko_boot_guard"
        sync
        echo "[WARN] insmod usb_10g_otg.ko rejected (rc=$rc); deferring resynthesis check to service.sh."
        echo "NEED_RESYNTH" > "$STATE/ko_status"
    fi
fi

sync
exit 0
