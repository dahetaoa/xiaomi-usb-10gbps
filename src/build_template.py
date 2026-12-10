#!/usr/bin/env python3
"""
build_template.py — Compile usb_10g_template.c into a verified ARM64 relocatable
template and emit usb_10g_template_blob.h for usb_10g_ko_synth.c.
"""

from __future__ import annotations

from pathlib import Path
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent
SRC_C = ROOT / "usb_10g_template.c"
OUT_H = ROOT / "usb_10g_template_blob.h"

CFG_MAGIC = 0x5531304753594E54
EXPECTED_UND = {"_printk", "register_kprobe", "unregister_kprobe"}
PRE_HANDLERS = [
    "otg_host_pre_handler",
    "resume_work_pre_handler",
    "set_speed_pre_handler",
    "run_stop_pre_handler",
]
ALL_KCFI_FUNCS = ["init_module", "cleanup_module"] + PRE_HANDLERS

TEMPLATE_LDS = """\
SECTIONS {
    .init.eh_frame 0 : ALIGN(8) { *(.eh_frame) }
    .text 0 : ALIGN(4) { *(.text .text.*) }
    .init.text 0 : ALIGN(4) { *(.init.text) }
    .exit.text 0 : ALIGN(4) { *(.exit.text) }
    .rodata 0 : ALIGN(8) { *(.rodata .rodata.*) }
    .data 0 : ALIGN(8) { *(.data .data.*) }
    .bss 0 : ALIGN(8) { *(.bss .bss.*) *(COMMON) }
    /DISCARD/ : { *(.comment) *(.eh_frame_hdr) }
}
"""

SEC_IDS = {
    ".text": 0,
    ".init.text": 1,
    ".exit.text": 2,
    ".rodata": 3,
    ".data": 4,
    ".bss": 5,
    ".init.eh_frame": 6,
}

SYM_KINDS = {
    "SEC:.text": 0,
    "SEC:.init.text": 1,
    "SEC:.exit.text": 2,
    "SEC:.rodata": 3,
    "SEC:.data": 4,
    "SEC:.bss": 5,
    "SEC:.init.eh_frame": 6,
    "UND:_printk": 10,
    "UND:register_kprobe": 11,
    "UND:unregister_kprobe": 12,
    "FUNC:init_module": 13,
    "FUNC:cleanup_module": 14,
    "FUNC:otg_host_pre_handler": 15,
    "FUNC:resume_work_pre_handler": 16,
    "FUNC:set_speed_pre_handler": 17,
    "FUNC:run_stop_pre_handler": 18,
}


def find_tool(name: str, env_var: str | None = None) -> str:
    if env_var:
        override = os.environ.get(env_var)
        if override:
            p = Path(override)
            if p.is_file():
                return str(p)
            found = shutil.which(override)
            if found:
                return found
            raise FileNotFoundError(f"Configured {env_var}={override!r} not found")
    extra = [
        "/opt/homebrew/opt/llvm@22/bin",
        "/opt/homebrew/opt/lld@22/bin",
        "/opt/homebrew/opt/llvm/bin",
        "/opt/homebrew/opt/lld/bin",
        "/usr/local/opt/llvm/bin",
        "/usr/local/opt/lld/bin",
    ]
    for d in extra:
        p = Path(d) / name
        if p.is_file():
            return str(p)
    found = shutil.which(name)
    if found:
        return found
    for ver in ("22", "21", "20", "19", "18", "17"):
        found = shutil.which(f"{name}-{ver}")
        if found:
            return found
    raise FileNotFoundError(f"Tool not found: {name}")


def run(cmd: list[str]) -> str:
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        sys.stderr.write(f"Command failed ({r.returncode}): {' '.join(cmd)}\n")
        if r.stdout:
            sys.stderr.write(r.stdout)
        if r.stderr:
            sys.stderr.write(r.stderr)
        sys.exit(r.returncode)
    return r.stdout


def parse_elf64(data: bytes):
    assert data[:4] == b"\x7fELF" and data[4] == 2 and data[5] == 1
    e_shoff, _, _, _, _, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<QIHHHHHH", data, 40)
    secs = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh = struct.unpack_from("<IIQQQQIIQQ", data, off)
        secs.append({
            "idx": i,
            "sh_name": sh[0], "sh_type": sh[1], "sh_flags": sh[2],
            "sh_addr": sh[3], "sh_offset": sh[4], "sh_size": sh[5],
            "sh_link": sh[6], "sh_info": sh[7], "sh_addralign": sh[8],
            "sh_entsize": sh[9],
        })
    shstr = secs[e_shstrndx]
    shstr_bytes = data[shstr["sh_offset"]:shstr["sh_offset"] + shstr["sh_size"]]
    for s in secs:
        z = shstr_bytes.find(b"\x00", s["sh_name"])
        s["name"] = shstr_bytes[s["sh_name"]:z].decode("utf-8")
        if s["sh_type"] == 8:  # SHT_NOBITS
            s["bytes"] = b""
        else:
            s["bytes"] = data[s["sh_offset"]:s["sh_offset"] + s["sh_size"]]

    symtab = next(s for s in secs if s["sh_type"] == 2)
    strtab = secs[symtab["sh_link"]]["bytes"]
    syms = []
    n_syms = symtab["sh_size"] // 24
    for i in range(n_syms):
        st_name, st_info, st_other, st_shndx, st_value, st_size = struct.unpack_from(
            "<IBBHQQ", symtab["bytes"], i * 24
        )
        z = strtab.find(b"\x00", st_name)
        name = strtab[st_name:z].decode("utf-8")
        syms.append({
            "idx": i, "name": name, "bind": st_info >> 4, "type": st_info & 0xf,
            "shndx": st_shndx, "value": st_value, "size": st_size,
        })
    return secs, syms


def verify_disassembly(obj: Path, objdump: str) -> dict[str, int]:
    dis = run([objdump, "-d", str(obj)])
    lines = dis.splitlines()
    cur_fn = None
    fn_insns: dict[str, int] = {}
    found_kcfi: dict[str, int] = {}

    for i, line in enumerate(lines):
        s = line.strip()
        if s.startswith("Disassembly of section "):
            cur_fn = None
            continue
        m = re.match(r"^[0-9a-f]+\s+<([^>]+)>:$", s)
        if m:
            cur_fn = m.group(1)
            fn_insns.setdefault(cur_fn, 0)
            if cur_fn in ALL_KCFI_FUNCS:
                prev = lines[i - 1] if i > 0 else ""
                if not prev.strip() and i > 1:
                    prev = lines[i - 2]
                wm = re.search(r"\.word\s+0x([0-9a-f]+)", prev)
                if not wm:
                    raise RuntimeError(f"Missing kCFI .word before {cur_fn}: {prev!r}")
                found_kcfi[cur_fn] = int(wm.group(1), 16)
            continue

        if re.search(r"\b[xw]18\b", line):
            raise RuntimeError(f"Register x18 touched: {line}")
        if re.search(r"\t[a-z]+\s+.*\b[qv][0-9]+", line) and ".word" not in line:
            raise RuntimeError(f"FP/NEON register touched: {line}")

        if cur_fn in PRE_HANDLERS:
            im = re.match(r"^\s*[0-9a-f]+:\s+[0-9a-f]{8}\s+(\S+)(?:\s+(.*))?$", line)
            if im:
                mnem = im.group(1).lower()
                ops = (im.group(2) or "").strip()
                fn_insns[cur_fn] += 1
                if mnem == "bl" or mnem.startswith("blr"):
                    raise RuntimeError(f"Forbidden call '{mnem}' in leaf {cur_fn}: {line}")
                if mnem == "b":
                    tm = re.search(r"<([^>+]+)", ops)
                    if tm and tm.group(1) != cur_fn:
                        raise RuntimeError(f"Forbidden external tail-call in {cur_fn}: {line}")
                if mnem in ("paciasp", "autiasp", "hint"):
                    # Leaf functions should not emit PAC/SCS prologue/epilogue
                    if "25" in ops or "29" in ops or mnem in ("paciasp", "autiasp"):
                        raise RuntimeError(f"Unexpected PAC instruction in leaf {cur_fn}: {line}")

    for fn in PRE_HANDLERS:
        if fn_insns.get(fn, 0) == 0:
            raise RuntimeError(f"Leaf handler {fn} not found or empty")
    for fn in ALL_KCFI_FUNCS:
        if fn not in found_kcfi:
            raise RuntimeError(f"Missing kCFI tag for {fn}")
    return fn_insns


def fmt_c_array(name: str, data: bytes) -> str:
    if not data:
        return f"static const uint8_t {name}[1] = {{0}};\nstatic const uint32_t {name}_len = 0U;\n"
    out = [f"static const uint8_t {name}[{len(data)}] = {{"]
    for i in range(0, len(data), 16):
        chunk = ", ".join(f"0x{b:02x}" for b in data[i:i + 16])
        out.append(f"    {chunk},")
    out.append("};")
    out.append(f"static const uint32_t {name}_len = {len(data)}U;")
    return "\n".join(out) + "\n"


def main() -> None:
    clang = find_tool("clang", "CLANG")
    lld = find_tool("ld.lld", "LD_LLD")
    objdump = find_tool("llvm-objdump", "LLVM_OBJDUMP")

    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        raw_o = td_p / "tpl_raw.o"
        lnk_o = td_p / "tpl_linked.o"
        lds = td_p / "tpl.lds"
        lds.write_text(TEMPLATE_LDS)

        cflags = [
            clang,
            "-target", "aarch64-linux-gnu",
            "-std=gnu11",
            "-O2",
            "-Wall", "-Wextra", "-Werror",
            "-ffreestanding",
            "-fno-builtin",
            "-fno-pic",
            "-fno-pie",
            "-fno-stack-protector",
            "-fno-common",
            "-mgeneral-regs-only",
            "-ffixed-x18",
            "-mno-outline-atomics",
            "-mbranch-protection=pac-ret",
            "-fpatchable-function-entry=0",
            "-fasynchronous-unwind-tables",
            "-fsanitize=kcfi",
            "-c", str(SRC_C),
            "-o", str(raw_o),
        ]
        run(cflags)
        run([lld, "-r", "-T", str(lds), "-o", str(lnk_o), str(raw_o)])

        fn_insns = verify_disassembly(lnk_o, objdump)
        raw = lnk_o.read_bytes()
        secs, syms = parse_elf64(raw)

    sec_by_name = {s["name"]: s for s in secs}

    # Verify UND symbols
    und = {s["name"] for s in syms if s["shndx"] == 0 and s["name"]}
    if und != EXPECTED_UND:
        raise RuntimeError(f"Unexpected UND symbols: {sorted(und)} != {sorted(EXPECTED_UND)}")

    # Locate function offsets and sizes
    sym_by_name = {s["name"]: s for s in syms if s["name"]}
    fn_info = {}
    for fn in ALL_KCFI_FUNCS:
        if fn not in sym_by_name:
            raise RuntimeError(f"Missing symbol {fn}")
        s = sym_by_name[fn]
        sec_name = secs[s["shndx"]]["name"]
        if s["value"] < 4:
            raise RuntimeError(f"Function {fn} has value {s['value']} < 4 (no kCFI slot)")
        fn_info[fn] = (sec_name, s["value"], s["size"])

    # Locate g_cfg in .rodata and verify magic
    rodata = sec_by_name[".rodata"]["bytes"]
    g_cfg_sym = sym_by_name["g_cfg"]
    assert secs[g_cfg_sym["shndx"]]["name"] == ".rodata"
    g_cfg_off = g_cfg_sym["value"]
    magic_got = struct.unpack_from("<Q", rodata, g_cfg_off)[0]
    if magic_got != CFG_MAGIC:
        raise RuntimeError(f"g_cfg magic mismatch: {hex(magic_got)}")

    # Collect relocations across all relevant sections
    relocs = []
    for s in secs:
        if s["sh_type"] != 4:  # SHT_RELA
            continue
        tgt_sec = secs[s["sh_info"]]["name"]
        if tgt_sec not in SEC_IDS:
            raise RuntimeError(f"Unexpected relocation target section: {tgt_sec}")
        n_rel = s["sh_size"] // 24
        for i in range(n_rel):
            r_offset, r_info, r_addend = struct.unpack_from("<QQq", s["bytes"], i * 24)
            sym_idx = r_info >> 32
            r_type = r_info & 0xffffffff
            sym = syms[sym_idx]
            if sym["shndx"] == 0:
                key = f"UND:{sym['name']}"
                addend = r_addend
            elif sym["type"] == 3:  # STT_SECTION
                key = f"SEC:{secs[sym['shndx']]['name']}"
                addend = r_addend
            elif f"FUNC:{sym['name']}" in SYM_KINDS:
                key = f"FUNC:{sym['name']}"
                addend = r_addend
            else:
                # Rebase any local/static object symbol onto its section symbol!
                ssec = secs[sym["shndx"]]["name"]
                key = f"SEC:{ssec}"
                addend = sym["value"] + r_addend
            if key not in SYM_KINDS:
                raise RuntimeError(f"Unhandled relocation symbol: {key} (sym={sym})")
            relocs.append((SEC_IDS[tgt_sec], r_offset, r_type, SYM_KINDS[key], addend))

    text_b = sec_by_name[".text"]["bytes"]
    init_b = sec_by_name[".init.text"]["bytes"]
    exit_b = sec_by_name[".exit.text"]["bytes"]
    data_b = sec_by_name[".data"]["bytes"] if ".data" in sec_by_name else b""
    bss_sz = sec_by_name[".bss"]["sh_size"] if ".bss" in sec_by_name else 0
    eh_b = sec_by_name[".init.eh_frame"]["bytes"] if ".init.eh_frame" in sec_by_name else b""
    note_b = sec_by_name[".note.gnu.property"]["bytes"] if ".note.gnu.property" in sec_by_name else b""

    lines = [
        "/* AUTO-GENERATED by build_template.py — DO NOT EDIT */",
        "#ifndef USB_10G_TEMPLATE_BLOB_H",
        "#define USB_10G_TEMPLATE_BLOB_H",
        "#include <stdint.h>",
        "",
        "enum tpl_sec_id {",
        "    TPL_SEC_TEXT = 0, TPL_SEC_INIT_TEXT = 1, TPL_SEC_EXIT_TEXT = 2,",
        "    TPL_SEC_RODATA = 3, TPL_SEC_DATA = 4, TPL_SEC_BSS = 5, TPL_SEC_EH_FRAME = 6",
        "};",
        "enum tpl_sym_kind {",
        "    TPL_SYM_SEC_TEXT = 0, TPL_SYM_SEC_INIT_TEXT = 1, TPL_SYM_SEC_EXIT_TEXT = 2,",
        "    TPL_SYM_SEC_RODATA = 3, TPL_SYM_SEC_DATA = 4, TPL_SYM_SEC_BSS = 5, TPL_SYM_SEC_EH_FRAME = 6,",
        "    TPL_SYM_UND_PRINTK = 10, TPL_SYM_UND_REG_KP = 11, TPL_SYM_UND_UNREG_KP = 12,",
        "    TPL_SYM_FUNC_INIT = 13, TPL_SYM_FUNC_EXIT = 14,",
        "    TPL_SYM_FUNC_PRE0 = 15, TPL_SYM_FUNC_PRE1 = 16, TPL_SYM_FUNC_PRE2 = 17, TPL_SYM_FUNC_PRE3 = 18",
        "};",
        "struct tpl_reloc {",
        "    uint8_t  sec_id;",
        "    uint8_t  sym_kind;",
        "    uint32_t r_type;",
        "    uint32_t r_offset;",
        "    int64_t  r_addend;",
        "};",
        "",
        f"#define TPL_G_CFG_OFF        {g_cfg_off}U",
        f"#define TPL_G_CFG_SIZE       {g_cfg_sym['size']}U",
        f"#define TPL_BSS_SIZE         {bss_sz}U",
        f"#define TPL_FN_INIT_OFF      {fn_info['init_module'][1]}U",
        f"#define TPL_FN_INIT_SIZE     {fn_info['init_module'][2]}U",
        f"#define TPL_FN_EXIT_OFF      {fn_info['cleanup_module'][1]}U",
        f"#define TPL_FN_EXIT_SIZE     {fn_info['cleanup_module'][2]}U",
        f"#define TPL_FN_PRE0_OFF      {fn_info['otg_host_pre_handler'][1]}U",
        f"#define TPL_FN_PRE0_SIZE     {fn_info['otg_host_pre_handler'][2]}U",
        f"#define TPL_FN_PRE1_OFF      {fn_info['resume_work_pre_handler'][1]}U",
        f"#define TPL_FN_PRE1_SIZE     {fn_info['resume_work_pre_handler'][2]}U",
        f"#define TPL_FN_PRE2_OFF      {fn_info['set_speed_pre_handler'][1]}U",
        f"#define TPL_FN_PRE2_SIZE     {fn_info['set_speed_pre_handler'][2]}U",
        f"#define TPL_FN_PRE3_OFF      {fn_info['run_stop_pre_handler'][1]}U",
        f"#define TPL_FN_PRE3_SIZE     {fn_info['run_stop_pre_handler'][2]}U",
        "",
        fmt_c_array("tpl_text", text_b),
        fmt_c_array("tpl_init_text", init_b),
        fmt_c_array("tpl_exit_text", exit_b),
        fmt_c_array("tpl_rodata", rodata),
        fmt_c_array("tpl_data", data_b),
        fmt_c_array("tpl_eh_frame", eh_b),
        fmt_c_array("tpl_note_gnu_property", note_b),
        f"static const struct tpl_reloc tpl_relocs[{len(relocs)}] = {{",
    ]
    for sec_id, r_off, r_type, sk, addend in relocs:
        lines.append(f"    {{ {sec_id}U, {sk}U, {r_type}U, {r_off}U, {addend}LL }},")
    lines.append("};")
    lines.append(f"static const uint32_t tpl_relocs_len = {len(relocs)}U;")
    lines.append("#endif /* USB_10G_TEMPLATE_BLOB_H */")

    OUT_H.write_text("\n".join(lines) + "\n")
    print(f"OK: generated {OUT_H} ({len(text_b)}B .text, {len(init_b)}B .init.text, "
          f"{len(exit_b)}B .exit.text, {len(rodata)}B .rodata, {bss_sz}B .bss, "
          f"{len(eh_b)}B .init.eh_frame, {len(relocs)} relocs)")
    for fn in PRE_HANDLERS:
        print(f"  leaf verified: {fn} ({fn_insns[fn]} insns, 0 BL/BLR/x18/FP, off=0x{fn_info[fn][1]:x})")


if __name__ == "__main__":
    main()
