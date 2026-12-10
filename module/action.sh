#!/system/bin/sh
# action.sh (v1.0.0) - One-tap live insmod/rmmod toggle + manifest-verified on-demand resynthesis.

MODDIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
KO_PATH="$MODDIR/generated/usb_10g_otg.ko"
SIG_PATH="$MODDIR/generated/synth.sig"
STATE="$MODDIR/state"

mkdir -p "$STATE" "$MODDIR/generated"
chmod 0700 "$STATE"

[ -f "$MODDIR/common.sh" ] || { echo "ERROR: missing $MODDIR/common.sh"; exit 1; }
. "$MODDIR/common.sh"

trap 'usb10g_release_lock "$STATE"' EXIT

echo "=== Xiaomi/Redmi USB 10Gbps Unlocker (v1.0.0) ==="

if ! usb10g_acquire_lock "$STATE"; then
    echo "ERROR: another module operation holds the module lock."
    exit 1
fi

if [ -e "$MODDIR/disable" ] || [ -e "$MODDIR/remove" ]; then
    echo "ERROR: module is disabled or pending removal."
    exit 1
fi

ko_active=0
if [ -d /sys/module/usb_10g_otg ] || lsmod 2>/dev/null | grep -qw usb_10g_otg; then
    ko_active=1
fi

if [ "$ko_active" -eq 1 ]; then
    echo "Action : Disabling 10Gbps unlocker..."
    printf '1\n' > "$STATE/disable_ko"
    if rmmod usb_10g_otg 2>&1; then
        echo "DISABLED_BY_USER" > "$STATE/ko_status"
        sync
        echo "KO     : Unloaded usb_10g_otg.ko."
        echo "Note   : Stock 5Gbps behavior takes effect on next USB attach (unplug/replug USB device)."
    else
        echo "DISABLED_PENDING_REBOOT" > "$STATE/ko_status"
        sync
        echo "KO     : WARN: rmmod usb_10g_otg failed (device may be busy); disabled on next reboot."
        exit 1
    fi
else
    echo "Action : Clearing fuses/disable flag & activating usb_10g_otg.ko..."
    rm -f "$STATE/disable_ko" "$STATE/ko_crash_fuse" "$STATE/ko_boot_guard"
    sync

    KVER="$(uname -r 2>/dev/null || echo unknown)"
    if ! usb10g_verify_manifest "$MODDIR"; then
        echo "Synth  : Manifest invalid ($MANIFEST_ERR); running DT audit + resynthesis..."
        if ! usb10g_run_audit_and_synth "$MODDIR"; then
            echo "RESYNTH_FAILED" > "$STATE/ko_status"
            echo "ERROR  : synthesis failed: $SYNTH_ERR"
            exit 1
        fi
        if ! usb10g_verify_manifest "$MODDIR"; then
            echo "MANIFEST_FAILED" > "$STATE/ko_status"
            echo "ERROR  : manifest check failed after synthesis: $MANIFEST_ERR"
            exit 1
        fi
        echo "Synth  : Synthesized OK (mode=$SYNTH_MODE, boot=$SYNTH_BOOT)."
    fi

    if [ ! -d /sys/module/dwc3_msm ]; then
        echo "DWC3_MSM_ABSENT" > "$STATE/ko_status"
        echo "ERROR  : /sys/module/dwc3_msm not present."
        exit 1
    fi

    BOOT_ID="$(cat /proc/sys/kernel/random/boot_id 2>/dev/null || echo unknown)"
    if ! { printf 'boot_id=%s component=usb_10g_otg.ko live=1\n' "$BOOT_ID" > "$STATE/ko_boot_guard" && sync; }; then
        rm -f "$STATE/ko_boot_guard"
        echo "GUARD_WRITE_FAILED" > "$STATE/ko_status"
        echo "ERROR  : failed to arm ko_boot_guard."
        exit 1
    fi

    INSMOD_BIN="/system/bin/insmod"
    [ -x "$INSMOD_BIN" ] || INSMOD_BIN="insmod"
    rc=0
    "$INSMOD_BIN" "$KO_PATH" 2>&1 || rc=$?
    rm -f "$STATE/ko_boot_guard"
    sync
    if [ "$rc" -eq 0 ]; then
        MODE="$(usb10g_sig_get "$SIG_PATH" mode)"
        echo "ACTIVE" > "$STATE/ko_status"
        sync
        echo "KO     : Loaded usb_10g_otg.ko OK (vermagic=$KVER, mode=${MODE:-host_only})."
        echo "Note   : 10Gbps takes effect on next USB attach (unplug and replug USB device if connected)."
    else
        echo "REJECTED_RC_${rc}" > "$STATE/ko_status"
        sync
        echo "ERROR  : insmod usb_10g_otg.ko rejected (rc=$rc)."
        exit 1
    fi
fi
