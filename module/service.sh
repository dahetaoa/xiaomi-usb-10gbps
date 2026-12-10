#!/system/bin/sh
# service.sh (v1.0.0) - Manifest-verified OTA auto-resynthesizer, deferred loader, and 20s boot-window fuse disarmer.

MODDIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
KO_PATH="$MODDIR/generated/usb_10g_otg.ko"
STATE="$MODDIR/state"
LOG="$STATE/boot.log"

mkdir -p "$STATE" "$MODDIR/generated"
chmod 0700 "$STATE"

[ -f "$MODDIR/common.sh" ] || exit 1
. "$MODDIR/common.sh"

trap 'usb10g_release_lock "$STATE"' EXIT

BOOT_ID="$(cat /proc/sys/kernel/random/boot_id 2>/dev/null || echo unknown)"

# Wait up to 180s (90 * 2s) for sys.boot_completed=1
WAIT=0
while [ "$(getprop sys.boot_completed 2>/dev/null)" != "1" ]; do
    [ ! -e "$MODDIR/disable" ] && [ ! -e "$MODDIR/remove" ] || exit 0
    WAIT=$((WAIT + 1))
    if [ "$WAIT" -gt 90 ]; then
        if usb10g_acquire_lock "$STATE"; then
            if [ ! -e "$MODDIR/disable" ] && [ ! -e "$MODDIR/remove" ]; then
                if [ -f "$STATE/ko_boot_guard" ]; then
                    prev_guard="$(cat "$STATE/ko_boot_guard" 2>/dev/null || echo unknown)"
                    if printf '1\nboot_timeout boot_id=%s prev=%s\n' "$BOOT_ID" "$prev_guard" > "$STATE/ko_crash_fuse" && sync; then
                        rm -f "$STATE/ko_boot_guard" "$STATE/booting"
                        echo "BOOT_TIMEOUT_FUSE_TRIPPED" > "$STATE/ko_status"
                        echo "[SAFEGUARD] sys.boot_completed timed out (>180s) with ko_boot_guard armed; tripped ko_crash_fuse (boot_id=$BOOT_ID)." >> "$LOG"
                        sync
                    else
                        echo "BOOT_TIMEOUT" > "$STATE/ko_status"
                        echo "[SAFEGUARD] ERROR: boot timeout (>180s) and failed to persist ko_crash_fuse; keeping ko_boot_guard armed." >> "$LOG"
                        sync
                    fi
                else
                    rm -f "$STATE/booting"
                    echo "[WARN] sys.boot_completed timed out (>180s); ko_boot_guard not armed (boot_id=$BOOT_ID)." >> "$LOG"
                    sync
                fi
            fi
            usb10g_release_lock "$STATE"
        fi
        exit 1
    fi
    sleep 2
done

if ! usb10g_acquire_lock "$STATE"; then
    echo "[WARN] service.sh could not acquire lock; exiting." >> "$LOG"
    exit 1
fi

if [ -e "$MODDIR/disable" ] || [ -e "$MODDIR/remove" ]; then
    echo "[USB_10G] Module disabled or pending removal after boot wait; skipping." >> "$LOG"
    exit 0
fi

KO_ST="$(cat "$STATE/ko_status" 2>/dev/null || true)"
if [ ! -f "$STATE/ko_crash_fuse" ] && [ ! -f "$STATE/disable_ko" ]; then
    NEED_BUILD=0
    if [ "$KO_ST" = "NEED_RESYNTH" ] || ! usb10g_verify_manifest "$MODDIR"; then
        echo "[USB_10G] Manifest check requires rebuild (${MANIFEST_ERR:-status=NEED_RESYNTH}); running DT audit + resynth." >> "$LOG"
        NEED_BUILD=1
    fi

    if [ "$NEED_BUILD" -eq 1 ]; then
        if [ -d /sys/module/usb_10g_otg ]; then
            rmmod usb_10g_otg 2>/dev/null || true
        fi
        if usb10g_run_audit_and_synth "$MODDIR"; then
            echo "[USB_10G] Auto-resynthesized $KO_PATH OK (mode=$SYNTH_MODE boot=$SYNTH_BOOT donor=$SYNTH_DONOR)." >> "$LOG"
            KO_ST="DEFERRED_TO_SERVICE"
        else
            echo "[USB_10G] Auto-resynth failed: $SYNTH_ERR" >> "$LOG"
            echo "RESYNTH_FAILED" > "$STATE/ko_status"
            KO_ST="RESYNTH_FAILED"
        fi
    fi

    if [ "$KO_ST" = "DEFERRED_TO_SERVICE" ]; then
        DWC_WAIT=0
        while [ ! -d /sys/module/dwc3_msm ] && [ "$DWC_WAIT" -lt 15 ]; do
            [ ! -e "$MODDIR/disable" ] && [ ! -e "$MODDIR/remove" ] || exit 0
            sleep 1
            DWC_WAIT=$((DWC_WAIT + 1))
        done

        if [ ! -d /sys/module/dwc3_msm ]; then
            echo "[USB_10G] dwc3_msm absent after 15s wait; skipping." >> "$LOG"
            echo "DWC3_MSM_ABSENT" > "$STATE/ko_status"
        elif [ -d /sys/module/usb_10g_otg ]; then
            echo "[USB_10G] usb_10g_otg already loaded." >> "$LOG"
            echo "ACTIVE" > "$STATE/ko_status"
        elif ! usb10g_verify_manifest "$MODDIR"; then
            echo "[WARN] Deferred insmod aborted: manifest check failed ($MANIFEST_ERR)." >> "$LOG"
            echo "MANIFEST_FAILED" > "$STATE/ko_status"
        elif ! { printf 'boot_id=%s component=usb_10g_otg.ko\n' "$BOOT_ID" > "$STATE/ko_boot_guard" && sync; }; then
            rm -f "$STATE/ko_boot_guard"
            echo "[WARN] Failed to arm ko_boot_guard in service.sh." >> "$LOG"
            echo "GUARD_WRITE_FAILED" > "$STATE/ko_status"
        else
            INSMOD_BIN="/system/bin/insmod"
            [ -x "$INSMOD_BIN" ] || INSMOD_BIN="insmod"
            rc=0
            "$INSMOD_BIN" "$KO_PATH" >> "$LOG" 2>&1 || rc=$?
            if [ "$rc" -eq 0 ]; then
                echo "LOADED_GUARDED" > "$STATE/ko_status"
                sync
                echo "[USB_10G] Deferred insmod usb_10g_otg.ko OK." >> "$LOG"
            else
                rm -f "$STATE/ko_boot_guard"
                sync
                echo "[WARN] Deferred insmod rejected (rc=$rc); cleared ko_boot_guard." >> "$LOG"
                echo "REJECTED_RC_${rc}" > "$STATE/ko_status"
            fi
        fi
    fi
fi

# Hold ko_boot_guard through a 20s post-boot settle window (release lock during sleep)
NEED_SETTLE=0
if [ -f "$STATE/ko_boot_guard" ] || [ -d /sys/module/usb_10g_otg ]; then
    NEED_SETTLE=1
fi
usb10g_release_lock "$STATE"

if [ "$NEED_SETTLE" -eq 1 ]; then
    sleep 20
fi

if usb10g_acquire_lock "$STATE"; then
    if [ ! -e "$MODDIR/disable" ] && [ ! -e "$MODDIR/remove" ]; then
        rm -f "$STATE/ko_boot_guard" "$STATE/booting"
        if [ ! -f "$STATE/disable_ko" ] && [ -d /sys/module/usb_10g_otg ]; then
            echo "ACTIVE" > "$STATE/ko_status"
        fi
        echo "=== xiaomi_usb_10g service verify DONE (boot_id=$BOOT_ID, ko=$(cat "$STATE/ko_status" 2>/dev/null || echo UNKNOWN)) ===" >> "$LOG"
        sync
    else
        echo "[USB_10G] Module disabled/removed during settle window; skipping guard clear." >> "$LOG"
    fi
    usb10g_release_lock "$STATE"
fi
exit 0
