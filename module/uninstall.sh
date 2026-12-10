#!/system/bin/sh
# uninstall.sh (v1.0.0) - Mark removal, acquire exclusive lock, unload KO, and clean state.

trap '' HUP
MODDIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
STATE="$MODDIR/state"

# Mark removal immediately before acquiring lock so concurrent scripts abort cleanly
touch "$MODDIR/remove" 2>/dev/null || true
mkdir -p "$STATE"

if [ -f "$MODDIR/common.sh" ]; then
    . "$MODDIR/common.sh"
fi

cleanup_lock() {
    if command -v usb10g_release_lock >/dev/null 2>&1; then
        usb10g_release_lock "$STATE"
    fi
}
trap 'cleanup_lock' EXIT

if command -v usb10g_acquire_lock >/dev/null 2>&1; then
    if ! usb10g_acquire_lock "$STATE"; then
        echo "[uninstall] ERROR: could not acquire exclusive module lock; aborting cleanup (remove marker set)." >&2
        exit 1
    fi
fi

if [ -d /sys/module/usb_10g_otg ] || lsmod 2>/dev/null | grep -qw usb_10g_otg; then
    if ! rmmod usb_10g_otg 2>/dev/null; then
        echo "[uninstall] WARN: rmmod usb_10g_otg failed (module stays in memory pending reboot)." >&2
    fi
fi

# Clean artifacts and state files while holding lock; release lock only at final step
rm -rf "$MODDIR/generated"
rm -f "$STATE/boot.log" "$STATE/boot.prev.log" "$STATE/ko_status" \
      "$STATE/ko_boot_guard" "$STATE/ko_crash_fuse" "$STATE/disable_ko" "$STATE/booting"
sync

cleanup_lock
rm -rf "$MODDIR/state"
exit 0
