#!/system/bin/sh
# common.sh (v1.0.0) - Shared locking, unified manifest verification, and OTA-resilient synthesis.

SYNTH_MANIFEST_VER="201"
OP_LOCK_HELD=0
OP_LOCK_MODE=""

usb10g_sha256() {
    f="$1"
    [ -r "$f" ] || return 1
    h=""
    if command -v sha256sum >/dev/null 2>&1; then
        h="$(sha256sum "$f" 2>/dev/null | awk '{print $1}')"
    elif command -v toybox >/dev/null 2>&1; then
        h="$(toybox sha256sum "$f" 2>/dev/null | awk '{print $1}')"
    elif command -v busybox >/dev/null 2>&1; then
        h="$(busybox sha256sum "$f" 2>/dev/null | awk '{print $1}')"
    elif command -v shasum >/dev/null 2>&1; then
        h="$(shasum -a 256 "$f" 2>/dev/null | awk '{print $1}')"
    fi
    case "$h" in
        *[!0-9a-fA-F]*|"") return 1 ;;
    esac
    [ "${#h}" -eq 64 ] || return 1
    printf '%s\n' "$h"
    return 0
}

usb10g_slot() {
    s="$(getprop ro.boot.slot_suffix 2>/dev/null || true)"
    if [ -n "$s" ]; then
        printf '%s\n' "$s"
    else
        printf 'none\n'
    fi
}

usb10g_device_name() {
    d="$(getprop ro.product.device 2>/dev/null || true)"
    [ -n "$d" ] || d="$(getprop ro.build.product 2>/dev/null || true)"
    [ -n "$d" ] || d="unknown"
    printf '%s\n' "$d"
}

usb10g_dir_mtime() {
    p="$1"
    m="$(stat -c %Y "$p" 2>/dev/null || true)"
    case "$m" in
        ""|*[!0-9]*)
            m="$(stat -f %m "$p" 2>/dev/null || true)"
            ;;
    esac
    case "$m" in
        ""|*[!0-9]*) return 1 ;;
    esac
    printf '%s\n' "$m"
    return 0
}

usb10g_acquire_lock() {
    state_dir="$1"
    mkdir -p "$state_dir" 2>/dev/null || return 1

    # Prefer kernel-released advisory flock when available
    if command -v flock >/dev/null 2>&1; then
        lockfile="$state_dir/op.flock"
        if exec 9>"$lockfile" 2>/dev/null; then
            tries=0
            while [ "$tries" -lt 30 ]; do
                if flock -n 9 2>/dev/null; then
                    OP_LOCK_HELD=1
                    OP_LOCK_MODE="flock"
                    return 0
                fi
                tries=$((tries + 1))
                sleep 0.5 2>/dev/null || sleep 1
            done
            exec 9>&- 2>/dev/null || true
            return 1
        fi
    fi

    # Fallback: atomic mkdir lockdir with stale dead-PID and empty-PID mtime/age recovery
    lockdir="$state_dir/op.lock"
    tries=0
    empty_tries=0
    while ! mkdir "$lockdir" 2>/dev/null; do
        old_pid="$(cat "$lockdir/pid" 2>/dev/null || true)"
        if [ -z "$old_pid" ]; then
            sleep 0.2 2>/dev/null || sleep 1
            old_pid="$(cat "$lockdir/pid" 2>/dev/null || true)"
        fi
        if [ -n "$old_pid" ]; then
            empty_tries=0
            case "$old_pid" in
                *[!0-9]*)
                    rm -f "$lockdir/pid" 2>/dev/null || true
                    rmdir "$lockdir" 2>/dev/null || true
                    continue
                    ;;
            esac
            if ! kill -0 "$old_pid" 2>/dev/null; then
                rm -f "$lockdir/pid" 2>/dev/null || true
                rmdir "$lockdir" 2>/dev/null || true
                continue
            fi
        else
            empty_tries=$((empty_tries + 1))
            stale_empty=0
            now="$(date +%s 2>/dev/null || true)"
            mt="$(usb10g_dir_mtime "$lockdir" || true)"
            if [ -n "$now" ] && [ -n "$mt" ]; then
                age=$((now - mt))
                [ "$age" -ge 15 ] && stale_empty=1
            fi
            [ "$empty_tries" -ge 6 ] && stale_empty=1
            if [ "$stale_empty" -eq 1 ]; then
                rm -f "$lockdir/pid" 2>/dev/null || true
                rmdir "$lockdir" 2>/dev/null || true
                empty_tries=0
                continue
            fi
        fi
        tries=$((tries + 1))
        if [ "$tries" -ge 30 ]; then
            return 1
        fi
        sleep 0.5 2>/dev/null || sleep 1
    done
    OP_LOCK_HELD=1
    OP_LOCK_MODE="mkdir"
    printf '%s\n' "$$" > "$lockdir/pid" 2>/dev/null || true
    return 0
}

usb10g_release_lock() {
    state_dir="$1"
    if [ "${OP_LOCK_HELD:-0}" = "1" ]; then
        if [ "$OP_LOCK_MODE" = "flock" ]; then
            exec 9>&- 2>/dev/null || true
        else
            rm -f "$state_dir/op.lock/pid" 2>/dev/null || true
            rmdir "$state_dir/op.lock" 2>/dev/null || true
        fi
        OP_LOCK_HELD=0
        OP_LOCK_MODE=""
    fi
}

usb10g_find_donor_dir() {
    for d in /system_dlkm/lib/modules /lib/modules /system/lib/modules; do
        if [ -d "$d" ]; then
            printf '%s\n' "$d"
            return 0
        fi
    done
    return 1
}

usb10g_find_dwc3_ko() {
    for p in /vendor_dlkm/lib/modules/dwc3-msm.ko /vendor/lib/modules/dwc3-msm.ko; do
        if [ -f "$p" ]; then
            printf '%s\n' "$p"
            return 0
        fi
    done
    found="$(find /vendor_dlkm/lib/modules /vendor/lib/modules -maxdepth 4 -name 'dwc3-msm.ko' 2>/dev/null | head -n 1 || true)"
    if [ -n "$found" ] && [ -f "$found" ]; then
        printf '%s\n' "$found"
        return 0
    fi
    return 1
}

usb10g_list_boot_candidates() {
    slot="$(getprop ro.boot.slot_suffix 2>/dev/null || true)"
    seen=" "
    for cand in \
        "/data/adb/ap/ori.img" \
        "/dev/block/by-name/boot${slot}" \
        "/dev/block/bootdevice/by-name/boot${slot}" \
        "/dev/block/by-name/kernel${slot}" \
        "/dev/block/bootdevice/by-name/kernel${slot}" \
        "/dev/block/by-name/boot" \
        "/dev/block/bootdevice/by-name/boot" \
        "/dev/block/by-name/kernel" \
        "/dev/block/bootdevice/by-name/kernel"; do
        case "$seen" in
            *" $cand "*) continue ;;
        esac
        seen="${seen}${cand} "
        if [ "$cand" = "/data/adb/ap/ori.img" ]; then
            [ -f "$cand" ] && printf '%s\n' "$cand"
        elif [ -e "$cand" ]; then
            printf '%s\n' "$cand"
        fi
    done
}

usb10g_sig_get() {
    sig_file="$1"
    key="$2"
    sed -n "s/^${key}=//p" "$sig_file" 2>/dev/null | head -n 1 || true
}

usb10g_write_manifest() {
    moddir="$1"
    mode="$2"
    boot_src="$3"
    dwc3_ko="$4"
    donor_path="$5"

    synth_bin="$moddir/bin/usb_10g_ko_synth"
    ko_path="$moddir/generated/usb_10g_otg.ko"
    sig_path="$moddir/generated/synth.sig"
    tmp_sig="$sig_path.tmp.$$"

    kver="$(uname -r 2>/dev/null || echo unknown)"
    slot="$(usb10g_slot)"

    fdt_sha="$(usb10g_sha256 /sys/firmware/fdt || true)"
    dwc3_sha="$(usb10g_sha256 "$dwc3_ko" || true)"
    donor_sha="$(usb10g_sha256 "$donor_path" || true)"
    synth_sha="$(usb10g_sha256 "$synth_bin" || true)"
    ko_sha="$(usb10g_sha256 "$ko_path" || true)"

    if [ -z "$fdt_sha" ] || [ -z "$dwc3_sha" ] || [ -z "$donor_sha" ] || \
       [ -z "$synth_sha" ] || [ -z "$ko_sha" ]; then
        MANIFEST_ERR="failed to hash manifest inputs (fdt=${fdt_sha:+ok} dwc3=${dwc3_sha:+ok} donor=${donor_sha:+ok} synth=${synth_sha:+ok} ko=${ko_sha:+ok})"
        return 1
    fi

    {
        printf 'synth_ver=%s\n' "$SYNTH_MANIFEST_VER"
        printf 'kver=%s\n' "$kver"
        printf 'slot=%s\n' "$slot"
        printf 'mode=%s\n' "$mode"
        printf 'fdt_sha=%s\n' "$fdt_sha"
        printf 'dwc3_path=%s\n' "$dwc3_ko"
        printf 'dwc3_sha=%s\n' "$dwc3_sha"
        printf 'donor_path=%s\n' "$donor_path"
        printf 'donor_sha=%s\n' "$donor_sha"
        printf 'synth_sha=%s\n' "$synth_sha"
        printf 'ko_sha=%s\n' "$ko_sha"
        printf 'boot_src=%s\n' "$boot_src"
    } > "$tmp_sig" || { rm -f "$tmp_sig"; return 1; }
    chmod 0644 "$tmp_sig" 2>/dev/null || true
    sync
    mv -f "$tmp_sig" "$sig_path" || { rm -f "$tmp_sig"; return 1; }
    sync
    return 0
}

usb10g_verify_manifest() {
    moddir="$1"
    synth_bin="$moddir/bin/usb_10g_ko_synth"
    ko_path="$moddir/generated/usb_10g_otg.ko"
    sig_path="$moddir/generated/synth.sig"
    MANIFEST_ERR=""

    if [ ! -f "$ko_path" ] || [ ! -f "$sig_path" ] || [ ! -x "$synth_bin" ]; then
        MANIFEST_ERR="missing ko, synth.sig, or synthesizer binary"
        return 1
    fi

    s_ver="$(usb10g_sig_get "$sig_path" synth_ver)"
    if [ "$s_ver" != "$SYNTH_MANIFEST_VER" ]; then
        MANIFEST_ERR="manifest version mismatch (${s_ver:-empty} != $SYNTH_MANIFEST_VER)"
        return 1
    fi

    kver="$(uname -r 2>/dev/null || echo unknown)"
    s_kver="$(usb10g_sig_get "$sig_path" kver)"
    ko_ver="$(LC_ALL=C tr '\0' '\n' < "$ko_path" 2>/dev/null | LC_ALL=C sed -n 's/^vermagic=\([^ ]*\).*/\1/p' | head -n 1 || true)"
    if [ -z "$ko_ver" ] || [ "$kver" != "$ko_ver" ] || [ "$kver" != "$s_kver" ]; then
        MANIFEST_ERR="kernel release mismatch (run=$kver ko=${ko_ver:-empty} sig=${s_kver:-empty})"
        return 1
    fi

    slot="$(usb10g_slot)"
    s_slot="$(usb10g_sig_get "$sig_path" slot)"
    if [ "$slot" != "$s_slot" ]; then
        MANIFEST_ERR="slot changed (run=$slot sig=${s_slot:-empty})"
        return 1
    fi

    s_fdt="$(usb10g_sig_get "$sig_path" fdt_sha)"
    cur_fdt="$(usb10g_sha256 /sys/firmware/fdt || true)"
    if [ -z "$cur_fdt" ] || [ "$cur_fdt" != "$s_fdt" ]; then
        MANIFEST_ERR="live /sys/firmware/fdt hash mismatch or unreadable"
        return 1
    fi

    s_dwc3_p="$(usb10g_sig_get "$sig_path" dwc3_path)"
    s_dwc3_h="$(usb10g_sig_get "$sig_path" dwc3_sha)"
    cur_dwc3_p="$(usb10g_find_dwc3_ko || true)"
    cur_dwc3_h=""
    [ -n "$cur_dwc3_p" ] && cur_dwc3_h="$(usb10g_sha256 "$cur_dwc3_p" || true)"
    if [ -z "$cur_dwc3_p" ] || [ "$cur_dwc3_p" != "$s_dwc3_p" ] || \
       [ -z "$cur_dwc3_h" ] || [ "$cur_dwc3_h" != "$s_dwc3_h" ]; then
        MANIFEST_ERR="dwc3-msm.ko path or hash mismatch"
        return 1
    fi

    s_donor_p="$(usb10g_sig_get "$sig_path" donor_path)"
    s_donor_h="$(usb10g_sig_get "$sig_path" donor_sha)"
    cur_donor_h=""
    [ -n "$s_donor_p" ] && cur_donor_h="$(usb10g_sha256 "$s_donor_p" || true)"
    if [ -z "$s_donor_p" ] || [ -z "$cur_donor_h" ] || [ "$cur_donor_h" != "$s_donor_h" ]; then
        MANIFEST_ERR="donor .ko path or hash mismatch"
        return 1
    fi

    s_synth_h="$(usb10g_sig_get "$sig_path" synth_sha)"
    cur_synth_h="$(usb10g_sha256 "$synth_bin" || true)"
    if [ -z "$cur_synth_h" ] || [ "$cur_synth_h" != "$s_synth_h" ]; then
        MANIFEST_ERR="usb_10g_ko_synth binary hash mismatch"
        return 1
    fi

    s_ko_h="$(usb10g_sig_get "$sig_path" ko_sha)"
    cur_ko_h="$(usb10g_sha256 "$ko_path" || true)"
    if [ -z "$cur_ko_h" ] || [ "$cur_ko_h" != "$s_ko_h" ]; then
        MANIFEST_ERR="generated usb_10g_otg.ko hash mismatch"
        return 1
    fi

    return 0
}

usb10g_run_audit_and_synth() {
    moddir="$1"
    synth_bin="$moddir/bin/usb_10g_ko_synth"
    ko_path="$moddir/generated/usb_10g_otg.ko"
    sig_path="$moddir/generated/synth.sig"
    dt_base="/sys/firmware/devicetree/base"

    SYNTH_ERR=""
    SYNTH_MODE=""
    SYNTH_BOOT=""
    SYNTH_DONOR=""
    SYNTH_DWC3=""
    AUDIT_STATUS=""
    AUDIT_SOC=""
    AUDIT_REASON=""

    if [ ! -x "$synth_bin" ]; then
        SYNTH_ERR="synthesizer binary missing: $synth_bin"
        return 1
    fi
    if [ ! -d "$dt_base" ]; then
        SYNTH_ERR="device-tree directory unavailable: $dt_base"
        return 1
    fi

    dev="$(usb10g_device_name)"
    audit_out="$("$synth_bin" audit-dt "$dt_base" --device "$dev" 2>&1)"
    audit_rc=$?
    AUDIT_STATUS="$(printf '%s\n' "$audit_out" | sed -n 's/^STATUS=//p' | head -n 1)"
    SYNTH_MODE="$(printf '%s\n' "$audit_out" | sed -n 's/^MODE=//p' | head -n 1)"
    AUDIT_SOC="$(printf '%s\n' "$audit_out" | sed -n 's/^SOC=//p' | head -n 1)"
    AUDIT_REASON="$(printf '%s\n' "$audit_out" | sed -n 's/^REASON=//p' | head -n 1)"

    case "$AUDIT_STATUS" in
        UNLOCK_HOST_FORCE_GEN1|UNLOCK_DUAL_ROLE) ;;
        *)
            # Ineligible or failed DT audit: remove stale artifacts so they cannot be loaded
            rm -f "$ko_path" "$sig_path"
            SYNTH_ERR="DT audit rejected (rc=$audit_rc status=${AUDIT_STATUS:-UNKNOWN}): ${AUDIT_REASON:-$audit_out}"
            return 2
            ;;
    esac

    donor_dir="$(usb10g_find_donor_dir || true)"
    dwc3_ko="$(usb10g_find_dwc3_ko || true)"
    if [ -z "$donor_dir" ] || [ -z "$dwc3_ko" ]; then
        SYNTH_ERR="missing donor dir ($donor_dir) or dwc3-msm.ko ($dwc3_ko)"
        return 1
    fi
    SYNTH_DWC3="$dwc3_ko"

    mkdir -p "$moddir/generated" 2>/dev/null || true
    cands="$(usb10g_list_boot_candidates)"
    if [ -z "$cands" ]; then
        SYNTH_ERR="no boot/kernel image candidate found"
        return 1
    fi

    last_err=""
    for cand in $cands; do
        out="$("$synth_bin" synth \
            --boot "$cand" \
            --donor "$donor_dir" \
            --dwc3 "$dwc3_ko" \
            --dt "$dt_base" \
            --device "$dev" \
            --mode auto \
            --out "$ko_path" 2>&1)"
        if [ $? -eq 0 ]; then
            chmod 0644 "$ko_path" 2>/dev/null || true
            SYNTH_MODE="$(printf '%s\n' "$out" | sed -n 's/^MODE=//p' | head -n 1)"
            SYNTH_DONOR="$(printf '%s\n' "$out" | sed -n 's/^DONOR=//p' | head -n 1)"
            SYNTH_BOOT="$cand"
            if [ -z "$SYNTH_DONOR" ] || [ ! -f "$SYNTH_DONOR" ]; then
                rm -f "$ko_path" "$sig_path"
                SYNTH_ERR="synthesizer did not report valid DONOR path"
                return 1
            fi
            if ! usb10g_write_manifest "$moddir" "${SYNTH_MODE:-host_only}" "$cand" "$dwc3_ko" "$SYNTH_DONOR"; then
                rm -f "$ko_path" "$sig_path"
                SYNTH_ERR="failed to write synth.sig: $MANIFEST_ERR"
                return 1
            fi
            return 0
        fi
        last_err="boot=$cand: $out"
    done

    rm -f "$sig_path"
    SYNTH_ERR="synthesis failed across all boot candidates ($last_err)"
    return 1
}
