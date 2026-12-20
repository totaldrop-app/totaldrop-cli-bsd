#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 The TotalDrop Contributors
# SPDX-License-Identifier: GPL-3.0-or-later

"""Pure-Python stdlib PE32+ hardening, static-CRT, and RT_MANIFEST verifier for totaldrop.exe.

Verifies Windows 11 x86-64 and ARM64 CLI executables built by `target-windows-*/build.sh`:
  - PE32+ machine type (`0x8664` for x86_64, `0xAA64` for arm64) and executable flag
  - `DllCharacteristics`: `HIGH_ENTROPY_VA`, `DYNAMIC_BASE`, `NX_COMPAT`, `GUARD_CF` (0x4000)
  - Load Config Directory: `DependentLoadFlags` includes `0x0800` (`LOAD_LIBRARY_SEARCH_SYSTEM32`)
  - Debug Directory (x86_64): `IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS` includes `CET_COMPAT` (0x0001)
  - Static CRT: zero dynamic MSVC/UCRT imports (`vcruntime140*`, `msvcp140*`, `api-ms-win-crt-*`, etc.)
  - Resource Directory (`RT_MANIFEST` type 24): valid XML containing `SegmentHeap`, `UTF-8`,
    `longPathAware=true`, `PerMonitorV2`, `asInvoker`, Windows 10/11 `supportedOS` GUID, and
    `<assemblyIdentity version="..."/>` matching `Cargo.toml`.

Run `--self-test` on any OS (Linux/macOS/Windows) to validate both positive parsing and
negative mutation detection against synthetic PE32+ binaries.
"""

from __future__ import annotations

import argparse
import re
import struct
import sys
import tempfile
import tomllib
import unicodedata
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

IMAGE_FILE_MACHINE_AMD64 = 0x8664
IMAGE_FILE_MACHINE_ARM64 = 0xAA64
IMAGE_FILE_EXECUTABLE_IMAGE = 0x0002
IMAGE_FILE_DLL = 0x2000
IMAGE_NT_OPTIONAL_HDR64_MAGIC = 0x020B

IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA = 0x0020
IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE = 0x0040
IMAGE_DLLCHARACTERISTICS_NX_COMPAT = 0x0100
IMAGE_DLLCHARACTERISTICS_GUARD_CF = 0x4000

IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS = 20
IMAGE_DLLCHARACTERISTICS_EX_CET_COMPAT = 0x0001
LOAD_LIBRARY_SEARCH_SYSTEM32 = 0x0800
IMAGE_GUARD_CF_INSTRUMENTED = 0x0000_0100
IMAGE_GUARD_CF_FUNCTION_TABLE_PRESENT = 0x0000_0400

RT_MANIFEST = 24
CREATEPROCESS_MANIFEST_RESOURCE_ID = 1
WIN10_11_SUPPORTED_OS_GUID = "{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}"

NS_ASM_V1 = "urn:schemas-microsoft-com:asm.v1"
NS_ASM_V2 = "urn:schemas-microsoft-com:asm.v2"
NS_ASM_V3 = "urn:schemas-microsoft-com:asm.v3"
NS_COMPAT_V1 = "urn:schemas-microsoft-com:compatibility.v1"
NS_SMI_2016 = "http://schemas.microsoft.com/SMI/2016/WindowsSettings"
NS_SMI_2019 = "http://schemas.microsoft.com/SMI/2019/WindowsSettings"
NS_SMI_2020 = "http://schemas.microsoft.com/SMI/2020/WindowsSettings"

FORBIDDEN_CRT_PREFIXES: tuple[str, ...] = (
    "vcruntime140",
    "msvcp140",
    "concrt140",
    "vcomp140",
    "ucrtbase",
    "api-ms-win-crt-",
)

ARCH_TO_MACHINE: dict[str, int] = {
    "x86_64": IMAGE_FILE_MACHINE_AMD64,
    "arm64": IMAGE_FILE_MACHINE_ARM64,
}


def _sanitize_for_terminal(val: object) -> str:
    """Escape control, format/BiDi, and line/paragraph separator characters for terminal output."""
    out: list[str] = []
    for ch in str(val):
        if unicodedata.category(ch) in {"Cc", "Cf", "Zl", "Zp"}:
            cp = ord(ch)
            if cp <= 0xFF:
                out.append(f"\\x{cp:02x}")
            elif cp <= 0xFFFF:
                out.append(f"\\u{cp:04x}")
            else:
                out.append(f"\\U{cp:08x}")
        else:
            out.append(ch)
    return "".join(out)


def _is_valid_win32_four_part_version(raw: str | None) -> bool:
    if not raw:
        return False
    parts = raw.split(".")
    if len(parts) != 4:
        return False
    for part in parts:
        if not part or not part.isascii() or not part.isdigit():
            return False
        digits = part.lstrip("0") or "0"
        if len(digits) > 5 or not (0 <= int(digits) <= 0xFFFF):
            return False
    return True


def cargo_version_to_win32_four_part(pkg_version: str) -> str:
    """Mirror `crates/totaldrop-cli/build.rs::cargo_version_to_win32_four_part`."""
    without_build = pkg_version.split("+", 1)[0]
    if "-" in without_build:
        core, prerelease = without_build.split("-", 1)
    else:
        core, prerelease = without_build, None

    parts = core.split(".")
    if len(parts) != 3:
        raise ValueError(f"expected MAJOR.MINOR.PATCH in {pkg_version!r}")
    nums: list[int] = []
    for label, raw in zip(("major", "minor", "patch"), parts):
        if not raw or not raw.isascii() or not raw.isdigit():
            raise ValueError(f"invalid {label} component {raw!r} in {pkg_version!r}")
        digits = raw.lstrip("0") or "0"
        if len(digits) > 5:
            raise ValueError(f"{label} component out of u16 range in {pkg_version!r}")
        val = int(digits)
        if not (0 <= val <= 0xFFFF):
            raise ValueError(f"{label} component {val} out of u16 range in {pkg_version!r}")
        nums.append(val)

    revision = 0
    if prerelease:
        for tok in reversed(prerelease.split(".")):
            if tok.isascii() and tok.isdigit():
                digits = tok.lstrip("0") or "0"
                revision = 0xFFFF if len(digits) > 5 else min(int(digits), 0xFFFF)
                break

    return f"{nums[0]}.{nums[1]}.{nums[2]}.{revision}"


def read_workspace_win32_version(cargo_toml: Path) -> str:
    """Read `[workspace.package].version` from `Cargo.toml` and convert to 4-part Win32 version."""
    doc = tomllib.loads(cargo_toml.read_text(encoding="utf-8"))
    pkg_version = doc["workspace"]["package"]["version"]
    return cargo_version_to_win32_four_part(str(pkg_version))


def parse_pe32_plus(path: Path) -> dict[str, Any]:
    """Parse PE32+ headers, hardening flags, imports, and `RT_MANIFEST` resources."""
    safe_name = _sanitize_for_terminal(path.name)
    data = path.read_bytes()
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise ValueError(f"{safe_name}: missing DOS MZ header")

    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew + 24 > len(data) or data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        raise ValueError(f"{safe_name}: missing PE\\0\\0 signature")

    coff_off = e_lfanew + 4
    machine, num_sections, _, _, _, opt_size, characteristics = struct.unpack_from(
        "<HHIIIHH", data, coff_off
    )
    opt_off = coff_off + 20
    if opt_off + 2 > len(data):
        raise ValueError(f"{safe_name}: truncated Optional Header")
    magic = struct.unpack_from("<H", data, opt_off)[0]
    if magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC:
        raise ValueError(f"{safe_name}: expected PE32+ magic 0x020B, got {magic:#x}")
    if opt_size < 112 or opt_off + opt_size > len(data):
        raise ValueError(f"{safe_name}: truncated PE32+ Optional Header")

    image_base = struct.unpack_from("<Q", data, opt_off + 24)[0]
    dll_chars = struct.unpack_from("<H", data, opt_off + 70)[0]
    num_rvas = struct.unpack_from("<I", data, opt_off + 108)[0]
    data_dirs_off = opt_off + 112

    def data_dir(index: int) -> tuple[int, int]:
        off = data_dirs_off + index * 8
        if index >= num_rvas or off + 8 > opt_off + opt_size or off + 8 > len(data):
            return (0, 0)
        return struct.unpack_from("<II", data, off)

    sections: list[tuple[int, int, int, int]] = []
    sec_off = opt_off + opt_size
    if sec_off + num_sections * 40 > len(data):
        raise ValueError(f"{safe_name}: truncated section table")
    for i in range(num_sections):
        eoff = sec_off + i * 40
        _, v_size, v_addr, raw_size, raw_ptr, _, _, _, _, _ = struct.unpack_from(
            "<8sIIIIIIHHI", data, eoff
        )
        sections.append((v_addr, v_size, raw_ptr, raw_size))

    def rva_span_avail(rva: int) -> tuple[int, int] | None:
        if rva == 0:
            return None
        for v_addr, v_size, raw_ptr, raw_size in sections:
            span = max(v_size, raw_size)
            backed = min(v_size, raw_size) if v_size > 0 else raw_size
            if v_addr <= rva < v_addr + span:
                delta = rva - v_addr
                if delta < backed and raw_ptr + delta < len(data):
                    avail = min(backed - delta, len(data) - (raw_ptr + delta))
                    if avail > 0:
                        return (raw_ptr + delta, avail)
        return None

    def rva_to_off(rva: int, size: int = 1) -> int | None:
        if size <= 0:
            return None
        span = rva_span_avail(rva)
        if span is None:
            return None
        off, avail = span
        return off if avail >= size else None

    def read_cstr_rva(rva: int) -> str | None:
        span = rva_span_avail(rva)
        if span is None:
            return None
        off, avail = span
        end = data.find(b"\x00", off, off + avail)
        if end == -1:
            return None
        return data[off:end].decode("utf-8", errors="replace")

    # Debug Directory (DataDirectory[6]) -> IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS (20)
    ex_dll_chars = 0
    dbg_rva, dbg_size = data_dir(6)
    dbg_count = dbg_size // 28
    dbg_off = rva_to_off(dbg_rva, dbg_count * 28) if dbg_rva != 0 and dbg_count > 0 else None
    if dbg_off is not None:
        for i in range(dbg_count):
            eoff = dbg_off + i * 28
            _, _, _, _, dtype, size_of_data, addr_raw, ptr_raw = struct.unpack_from(
                "<IIHHIIII", data, eoff
            )
            if dtype == IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS and size_of_data >= 4:
                val_off = (
                    rva_to_off(addr_raw, 4)
                    if addr_raw != 0
                    else (ptr_raw if 0 < ptr_raw <= len(data) - 4 else None)
                )
                if val_off is not None:
                    ex_dll_chars = struct.unpack_from("<I", data, val_off)[0]

    # Load Config Directory (DataDirectory[10]):
    #   +0x4E: DependentLoadFlags (WORD)
    #   +0x80: GuardCFFunctionTable (ULONGLONG)
    #   +0x88: GuardCFFunctionCount (ULONGLONG)
    #   +0x90: GuardFlags (DWORD)
    dependent_load_flags: int | None = None
    guard_cf_function_table: int | None = None
    guard_cf_function_count: int | None = None
    guard_flags: int | None = None
    guard_cf_entry_size: int | None = None
    guard_cf_table_mapped = False
    lc_rva, lc_size = data_dir(10)
    lc_span = rva_span_avail(lc_rva) if lc_size >= 4 else None
    if lc_span is not None:
        lc_off, lc_avail = lc_span
        if lc_avail >= 4:
            lc_struct_size = struct.unpack_from("<I", data, lc_off)[0]
            lc_bound = min(lc_size, lc_struct_size, lc_avail)
            if lc_bound >= 0x50:
                dependent_load_flags = struct.unpack_from("<H", data, lc_off + 0x4E)[0]
            if lc_bound >= 0x94:
                guard_cf_function_table = struct.unpack_from("<Q", data, lc_off + 0x80)[0]
                guard_cf_function_count = struct.unpack_from("<Q", data, lc_off + 0x88)[0]
                guard_flags = struct.unpack_from("<I", data, lc_off + 0x90)[0]
                guard_cf_entry_size = 4 + ((guard_flags >> 28) & 0xF)
                if guard_cf_function_table >= image_base and guard_cf_function_count > 0:
                    table_rva = guard_cf_function_table - image_base
                    table_bytes = guard_cf_function_count * guard_cf_entry_size
                    if table_rva <= 0xFFFF_FFFF and table_bytes > 0:
                        guard_cf_table_mapped = rva_to_off(table_rva, table_bytes) is not None

    # Import Directory (DataDirectory[1])
    imports: list[str] = []
    import_errors: list[str] = []
    imp_rva, imp_size = data_dir(1)
    if imp_rva != 0:
        if imp_size > 0 and imp_size < 20:
            import_errors.append("Import Directory size is smaller than one IMAGE_IMPORT_DESCRIPTOR (20 bytes)")
        elif rva_to_off(imp_rva, 20) is None:
            import_errors.append(f"Import Directory RVA {imp_rva:#x} is unmapped or truncated")
        else:
            step = 0
            while True:
                if imp_size > 0 and (step + 1) * 20 > imp_size:
                    import_errors.append("Import Directory ended without a terminating zero descriptor")
                    break
                cur_off = rva_to_off(imp_rva + step * 20, 20)
                if cur_off is None:
                    import_errors.append(f"Import Directory descriptor #{step} is unmapped or truncated")
                    break
                oft, ts, fwd, name_rva, ft = struct.unpack_from("<IIIII", data, cur_off)
                if (oft, ts, fwd, name_rva, ft) == (0, 0, 0, 0, 0):
                    break
                dll_name = read_cstr_rva(name_rva)
                if not dll_name:
                    import_errors.append(
                        f"Import Directory descriptor #{step} has an unreadable or empty DLL name (RVA {name_rva:#x})"
                    )
                else:
                    imports.append(dll_name.lower())
                step += 1

    # Delay-Import Directory (DataDirectory[13])
    delay_imports: list[str] = []
    dimp_rva, dimp_size = data_dir(13)
    if dimp_rva != 0:
        if dimp_size > 0 and dimp_size < 32:
            import_errors.append("Delay-Import Directory size is smaller than one ImgDelayDescr (32 bytes)")
        elif rva_to_off(dimp_rva, 32) is None:
            import_errors.append(f"Delay-Import Directory RVA {dimp_rva:#x} is unmapped or truncated")
        else:
            step = 0
            while True:
                if dimp_size > 0 and (step + 1) * 32 > dimp_size:
                    import_errors.append("Delay-Import Directory ended without a terminating zero descriptor")
                    break
                cur_off = rva_to_off(dimp_rva + step * 32, 32)
                if cur_off is None:
                    import_errors.append(f"Delay-Import Directory descriptor #{step} is unmapped or truncated")
                    break
                fields = struct.unpack_from("<IIIIIIII", data, cur_off)
                if fields == (0, 0, 0, 0, 0, 0, 0, 0):
                    break
                dll_name_rva = fields[1]
                dll_name = read_cstr_rva(dll_name_rva)
                if not dll_name:
                    import_errors.append(
                        f"Delay-Import Directory descriptor #{step} has an unreadable or empty DLL name (RVA {dll_name_rva:#x})"
                    )
                else:
                    delay_imports.append(dll_name.lower())
                step += 1

    # Resource Directory (DataDirectory[2]) -> RT_MANIFEST (type 24)
    manifests: list[tuple[int | None, bytes]] = []
    rsrc_rva, rsrc_size = data_dir(2)
    rsrc_base = rva_to_off(rsrc_rva, rsrc_size) if rsrc_rva != 0 and rsrc_size >= 16 else None
    if rsrc_base is not None:
        def _walk_rsrc(dir_rel: int, depth: int, type_id: int | None, res_id: int | None) -> None:
            if dir_rel + 16 > rsrc_size:
                return
            dir_off = rsrc_base + dir_rel
            _, _, _, _, num_named, num_id = struct.unpack_from("<IIHHHH", data, dir_off)
            for idx in range(num_named + num_id):
                entry_rel = dir_rel + 16 + idx * 8
                if entry_rel + 8 > rsrc_size:
                    break
                eoff = rsrc_base + entry_rel
                name_or_id, offset_to_data = struct.unpack_from("<II", data, eoff)
                is_subdir = (offset_to_data & 0x8000_0000) != 0
                rel = offset_to_data & 0x7FFF_FFFF
                cur_type = type_id
                cur_res = res_id
                if depth == 0 and (name_or_id & 0x8000_0000) == 0:
                    cur_type = name_or_id
                elif depth == 1 and (name_or_id & 0x8000_0000) == 0:
                    cur_res = name_or_id
                if is_subdir and depth < 2:
                    _walk_rsrc(rel, depth + 1, cur_type, cur_res)
                elif not is_subdir and depth == 2 and cur_type == RT_MANIFEST:
                    if rel + 16 <= rsrc_size:
                        leaf_off = rsrc_base + rel
                        leaf_rva, leaf_size, _, _ = struct.unpack_from("<IIII", data, leaf_off)
                        raw_off = rva_to_off(leaf_rva, leaf_size) if leaf_size > 0 else None
                        if raw_off is not None:
                            manifests.append((cur_res, data[raw_off : raw_off + leaf_size]))

        _walk_rsrc(0, 0, None, None)

    return {
        "name": path.name,
        "machine": machine,
        "is_executable": (characteristics & IMAGE_FILE_EXECUTABLE_IMAGE) != 0,
        "is_dll": (characteristics & IMAGE_FILE_DLL) != 0,
        "dll_chars": dll_chars,
        "ex_dll_chars": ex_dll_chars,
        "dependent_load_flags": dependent_load_flags,
        "guard_cf_function_table": guard_cf_function_table,
        "guard_cf_function_count": guard_cf_function_count,
        "guard_cf_entry_size": guard_cf_entry_size,
        "guard_cf_table_mapped": guard_cf_table_mapped,
        "guard_flags": guard_flags,
        "imports": imports,
        "delay_imports": delay_imports,
        "import_errors": import_errors,
        "manifests": manifests,
    }


def _qn(namespace: str, local: str) -> str:
    return f"{{{namespace}}}{local}"


_XML_ENCODING_RE = re.compile(rb'^\s*<\?xml\b[^>]*\bencoding\s*=\s*["\']([^"\']+)["\']', re.IGNORECASE)


def verify_manifest_xml(raw_manifest: bytes, expected_version: str | None) -> list[str]:
    """Validate the embedded Win32 application manifest XML with namespace-qualified paths."""
    errors: list[str] = []
    raw_bytes = raw_manifest.rstrip(b"\x00")
    if raw_bytes.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff", b"\xff\xfe", b"\xfe\xff")):
        return ["invalid RT_MANIFEST XML: encoding must be UTF-8, found UTF-16/UTF-32 BOM"]
    if raw_bytes.startswith(b"\xef\xbb\xbf"):
        raw_bytes = raw_bytes[3:]
    decl_match = _XML_ENCODING_RE.match(raw_bytes)
    if decl_match is not None:
        declared = decl_match.group(1).decode("ascii", errors="replace")
        if declared.lower() != "utf-8":
            return [
                f"invalid RT_MANIFEST XML: declared encoding {_sanitize_for_terminal(declared)!r} must be 'utf-8'"
            ]
    try:
        raw_bytes.decode("utf-8")
        root = ET.fromstring(raw_bytes)
    except (UnicodeDecodeError, ET.ParseError) as exc:
        return [f"invalid RT_MANIFEST XML: {_sanitize_for_terminal(exc)}"]

    expected_root = _qn(NS_ASM_V1, "assembly")
    if root.tag != expected_root:
        errors.append(
            f"RT_MANIFEST root element must be {expected_root!r}, got {_sanitize_for_terminal(root.tag)!r}"
        )
    manifest_ver = root.attrib.get("manifestVersion")
    if manifest_ver != "1.0":
        errors.append(
            f"RT_MANIFEST manifestVersion={_sanitize_for_terminal(manifest_ver)!r}, expected '1.0'"
        )

    identity_el = root.find(_qn(NS_ASM_V1, "assemblyIdentity"))
    if identity_el is None:
        errors.append(f"RT_MANIFEST missing <assemblyIdentity> in {NS_ASM_V1}")
    else:
        actual_name = identity_el.attrib.get("name")
        if actual_name != "TotalDrop.CLI":
            errors.append(
                f"assemblyIdentity name={_sanitize_for_terminal(actual_name)!r}, expected 'TotalDrop.CLI'"
            )
        actual_type = identity_el.attrib.get("type")
        if actual_type != "win32":
            errors.append(
                f"assemblyIdentity type={_sanitize_for_terminal(actual_type)!r}, expected 'win32'"
            )
        actual_ver = identity_el.attrib.get("version")
        if not _is_valid_win32_four_part_version(actual_ver):
            errors.append(
                f"assemblyIdentity version={_sanitize_for_terminal(actual_ver)!r} is missing or not a valid 4-part Win32 version"
            )
        elif expected_version is not None and actual_ver != expected_version:
            errors.append(
                f"assemblyIdentity version={_sanitize_for_terminal(actual_ver)!r}, expected {_sanitize_for_terminal(expected_version)!r}"
            )

    supported_ids = {
        el.attrib.get("Id", "").lower()
        for el in root.findall(
            f"{_qn(NS_COMPAT_V1, 'compatibility')}/{_qn(NS_COMPAT_V1, 'application')}/{_qn(NS_COMPAT_V1, 'supportedOS')}"
        )
    }
    if WIN10_11_SUPPORTED_OS_GUID not in supported_ids:
        errors.append(
            f"RT_MANIFEST missing <supportedOS Id='{WIN10_11_SUPPORTED_OS_GUID}'/> under compatibility.v1"
        )

    settings_blocks = root.findall(
        f"{_qn(NS_ASM_V3, 'application')}/{_qn(NS_ASM_V3, 'windowsSettings')}"
    )

    def _find_windows_setting(ns: str, local: str) -> str | None:
        target = _qn(ns, local)
        for block in settings_blocks:
            el = block.find(target)
            if el is not None:
                return (el.text or "").strip()
        return None

    for ns, tag, expected_val in (
        (NS_SMI_2019, "activeCodePage", "UTF-8"),
        (NS_SMI_2020, "heapType", "SegmentHeap"),
        (NS_SMI_2016, "longPathAware", "true"),
        (NS_SMI_2016, "dpiAwareness", "PerMonitorV2"),
    ):
        actual = _find_windows_setting(ns, tag)
        if actual != expected_val:
            errors.append(
                f"RT_MANIFEST <{tag}> (ns={ns} under asm.v3:application/windowsSettings)={_sanitize_for_terminal(actual)!r}, expected {expected_val!r}"
            )

    exec_el = None
    for trust_ns in (NS_ASM_V2, NS_ASM_V3):
        for priv_ns in (NS_ASM_V3, NS_ASM_V2):
            exec_el = root.find(
                f"{_qn(trust_ns, 'trustInfo')}/{_qn(trust_ns, 'security')}/{_qn(priv_ns, 'requestedPrivileges')}/{_qn(priv_ns, 'requestedExecutionLevel')}"
            )
            if exec_el is not None:
                break
        if exec_el is not None:
            break
    if exec_el is None:
        errors.append("RT_MANIFEST missing <requestedExecutionLevel> under trustInfo/security/requestedPrivileges")
    else:
        level = exec_el.attrib.get("level")
        if level != "asInvoker":
            errors.append(
                f"requestedExecutionLevel level={_sanitize_for_terminal(level)!r}, expected 'asInvoker'"
            )
        ui_access = exec_el.attrib.get("uiAccess")
        if ui_access != "false":
            errors.append(
                f"requestedExecutionLevel uiAccess={_sanitize_for_terminal(ui_access)!r}, expected 'false'"
            )

    return errors


def verify_pe_executable(
    path: Path,
    *,
    arch: str,
    expected_version: str | None = None,
) -> tuple[list[str], dict[str, Any]]:
    """Verify all PE32+ hardening, static-CRT, and RT_MANIFEST invariants for `totaldrop.exe`."""
    info = parse_pe32_plus(path)
    errors: list[str] = []

    expected_machine = ARCH_TO_MACHINE[arch]
    if info["machine"] != expected_machine:
        errors.append(
            f"unexpected COFF Machine {info['machine']:#06x} for arch={arch} (expected {expected_machine:#06x})"
        )
    if not info["is_executable"]:
        errors.append("expected executable PE image (missing IMAGE_FILE_EXECUTABLE_IMAGE)")
    if info["is_dll"]:
        errors.append("expected executable PE image, got IMAGE_FILE_DLL")

    dll_chars = info["dll_chars"]
    for flag_name, flag_bit in (
        ("HIGH_ENTROPY_VA", IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA),
        ("DYNAMIC_BASE", IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE),
        ("NX_COMPAT", IMAGE_DLLCHARACTERISTICS_NX_COMPAT),
        ("GUARD_CF", IMAGE_DLLCHARACTERISTICS_GUARD_CF),
    ):
        if (dll_chars & flag_bit) == 0:
            errors.append(f"DllCharacteristics ({dll_chars:#06x}) missing {flag_name} ({flag_bit:#06x})")

    dep_flags = info["dependent_load_flags"]
    if dep_flags is None:
        errors.append("Load Config Directory missing or too small for DependentLoadFlags")
    elif (dep_flags & LOAD_LIBRARY_SEARCH_SYSTEM32) == 0:
        errors.append(
            f"DependentLoadFlags ({dep_flags:#06x}) missing LOAD_LIBRARY_SEARCH_SYSTEM32 (0x0800)"
        )

    guard_flags = info["guard_flags"]
    guard_table = info["guard_cf_function_table"]
    guard_count = info["guard_cf_function_count"]
    if guard_flags is None or guard_table is None or guard_count is None:
        errors.append("Load Config Directory missing or too small for CFG GuardFlags/GuardCFFunctionTable")
    else:
        if (guard_flags & IMAGE_GUARD_CF_INSTRUMENTED) == 0:
            errors.append(
                f"Load Config GuardFlags ({guard_flags:#010x}) missing IMAGE_GUARD_CF_INSTRUMENTED (0x0100)"
            )
        if (guard_flags & IMAGE_GUARD_CF_FUNCTION_TABLE_PRESENT) == 0:
            errors.append(
                f"Load Config GuardFlags ({guard_flags:#010x}) missing IMAGE_GUARD_CF_FUNCTION_TABLE_PRESENT (0x0400)"
            )
        if guard_table == 0 or guard_count == 0:
            errors.append(
                f"Load Config GuardCFFunctionTable ({guard_table:#x}, count={guard_count}) is empty"
            )
        elif not info["guard_cf_table_mapped"]:
            errors.append(
                f"Load Config GuardCFFunctionTable ({guard_table:#x}, count={guard_count}, entry_size={info['guard_cf_entry_size']}) is not backed by mapped section data"
            )

    if arch == "x86_64":
        if (info["ex_dll_chars"] & IMAGE_DLLCHARACTERISTICS_EX_CET_COMPAT) == 0:
            errors.append(
                f"ExDllCharacteristics ({info['ex_dll_chars']:#010x}) missing CET_COMPAT (0x0001)"
            )

    errors.extend(info["import_errors"])
    all_imports = info["imports"] + info["delay_imports"]
    for dll in all_imports:
        for prefix in FORBIDDEN_CRT_PREFIXES:
            if dll.startswith(prefix):
                errors.append(
                    f"forbidden dynamic CRT import detected (must use +crt-static): {_sanitize_for_terminal(dll)}"
                )

    manifests: list[tuple[int | None, bytes]] = info["manifests"]
    selected = next(
        (raw for rid, raw in manifests if rid == CREATEPROCESS_MANIFEST_RESOURCE_ID),
        None,
    )
    if selected is None:
        errors.append(
            f"missing RT_MANIFEST (resource type 24, ID {CREATEPROCESS_MANIFEST_RESOURCE_ID}) in Resource Directory"
        )
    else:
        errors.extend(verify_manifest_xml(selected, expected_version))

    return errors, info


def _build_synthetic_pe(
    *,
    arch: str,
    characteristics: int = 0x0022,
    dll_chars: int = (
        IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA
        | IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE
        | IMAGE_DLLCHARACTERISTICS_NX_COMPAT
        | IMAGE_DLLCHARACTERISTICS_GUARD_CF
    ),
    dependent_load_flags: int = LOAD_LIBRARY_SEARCH_SYSTEM32,
    guard_flags: int = IMAGE_GUARD_CF_INSTRUMENTED | IMAGE_GUARD_CF_FUNCTION_TABLE_PRESENT,
    guard_cf_table: int | None = None,
    guard_cf_count: int = 16,
    load_config_size: int = 0xA0,
    load_config_dir_size: int | None = None,
    cet_compat: bool = True,
    imports: tuple[str, ...] = ("kernel32.dll", "ws2_32.dll"),
    unmapped_import_name: bool = False,
    truncate_section_raw_size: int | None = None,
    manifest_xml: bytes | None = None,
    manifest_resource_id: int = CREATEPROCESS_MANIFEST_RESOURCE_ID,
    manifest_at_id_level: bool = False,
    delay_import_nonzero_terminator: bool = False,
) -> bytes:
    """Construct a minimal valid PE32+ image for `--self-test` positive & negative checks."""
    machine = ARCH_TO_MACHINE[arch]
    image_base = 0x1_4000_0000
    if manifest_xml is None:
        manifest_xml = (
            b'<?xml version="1.0" encoding="utf-8"?>\n'
            b'<assembly manifestVersion="1.0" xmlns="urn:schemas-microsoft-com:asm.v1">\n'
            b'  <assemblyIdentity version="0.2.0.5" name="TotalDrop.CLI" type="win32" />\n'
            b'  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1"><application>\n'
            b'    <supportedOS Id="{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}" />\n'
            b'  </application></compatibility>\n'
            b'  <application xmlns="urn:schemas-microsoft-com:asm.v3"><windowsSettings>\n'
            b'    <activeCodePage xmlns="http://schemas.microsoft.com/SMI/2019/WindowsSettings">UTF-8</activeCodePage>\n'
            b'    <heapType xmlns="http://schemas.microsoft.com/SMI/2020/WindowsSettings">SegmentHeap</heapType>\n'
            b'    <longPathAware xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">true</longPathAware>\n'
            b'    <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2</dpiAwareness>\n'
            b'  </windowsSettings></application>\n'
            b'  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v2"><security><requestedPrivileges xmlns="urn:schemas-microsoft-com:asm.v3">\n'
            b'    <requestedExecutionLevel level="asInvoker" uiAccess="false" />\n'
            b'  </requestedPrivileges></security></trustInfo>\n'
            b'</assembly>\n'
        )

    # Single section `.rdata` mapped at RVA 0x1000, raw file offset 0x0200.
    sec_rva = 0x1000
    sec_raw = 0x0200
    body = bytearray()

    def alloc(blob: bytes, align: int = 8) -> tuple[int, int]:
        while len(body) % align != 0:
            body.append(0)
        rel = len(body)
        body.extend(blob)
        return (sec_rva + rel, sec_raw + rel)

    # 1. Load Config (placed first so section raw_size truncation tests catch +0x80..+0x94)
    lc_rva, _ = alloc(bytes(load_config_size))
    cf_entry_size = 4 + ((guard_flags >> 28) & 0xF)
    if guard_cf_table is None:
        if guard_cf_count > 0:
            cf_rva, _ = alloc(bytes(guard_cf_count * cf_entry_size))
            effective_cf_table = image_base + cf_rva
        else:
            effective_cf_table = 0
    else:
        effective_cf_table = guard_cf_table
    lc = bytearray(load_config_size)
    struct.pack_into("<I", lc, 0, len(lc))
    if load_config_size >= 0x50:
        struct.pack_into("<H", lc, 0x4E, dependent_load_flags)
    if load_config_size >= 0x94:
        struct.pack_into("<Q", lc, 0x80, effective_cf_table)
        struct.pack_into("<Q", lc, 0x88, guard_cf_count)
        struct.pack_into("<I", lc, 0x90, guard_flags)
    lc_body_off = lc_rva - sec_rva
    body[lc_body_off : lc_body_off + len(lc)] = lc

    # 2. Debug Directory (ExDllCharacteristics)
    ex_val = IMAGE_DLLCHARACTERISTICS_EX_CET_COMPAT if cet_compat else 0
    ex_rva, ex_raw = alloc(struct.pack("<I", ex_val))
    dbg_entry = struct.pack(
        "<IIHHIIII",
        0,
        0,
        0,
        0,
        IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS,
        4,
        ex_rva,
        ex_raw,
    )
    dbg_rva, _ = alloc(dbg_entry)

    # 3. Import Directory
    imp_entries = bytearray()
    for dll in imports:
        name_rva, _ = alloc(dll.encode("utf-8") + b"\x00", align=2)
        imp_entries.extend(struct.pack("<IIIII", 0, 0, 0, name_rva, 0))
    if unmapped_import_name:
        imp_entries.extend(struct.pack("<IIIII", 0, 0, 0, 0x0009_0000, 0))
    imp_entries.extend(b"\x00" * 20)
    imp_rva, _ = alloc(bytes(imp_entries))

    # 3b. Optional Delay-Import Directory (DataDirectory[13])
    dimp_rva = 0
    dimp_size = 0
    if delay_import_nonzero_terminator:
        dimp_blob = struct.pack("<IIIIIIII", 0, 0, 0x1000, 0, 0, 0, 0, 0) + b"\x00" * 32
        dimp_rva, _ = alloc(dimp_blob)
        dimp_size = len(dimp_blob)

    # 4. Resource Directory (3 levels: type 24 -> id -> lang 1033 -> leaf)
    rsrc_rva = 0
    rsrc_size = 0
    if manifest_xml:
        man_rva, _ = alloc(manifest_xml, align=4)
        rsrc = bytearray()
        rsrc.extend(struct.pack("<IIHHHH", 0, 0, 0, 0, 0, 1))
        rsrc.extend(struct.pack("<II", RT_MANIFEST, 0x8000_0000 | 0x18))
        rsrc.extend(struct.pack("<IIHHHH", 0, 0, 0, 0, 0, 1))
        if manifest_at_id_level:
            # Malformed 2-level tree: ID entry points directly to data descriptor without language dir.
            rsrc.extend(struct.pack("<II", manifest_resource_id, 0x30))
            rsrc.extend(struct.pack("<IIII", man_rva, len(manifest_xml), 0, 0))
        else:
            rsrc.extend(struct.pack("<II", manifest_resource_id, 0x8000_0000 | 0x30))
            rsrc.extend(struct.pack("<IIHHHH", 0, 0, 0, 0, 0, 1))
            rsrc.extend(struct.pack("<II", 1033, 0x48))
            rsrc.extend(struct.pack("<IIII", man_rva, len(manifest_xml), 0, 0))
        rsrc_rva, _ = alloc(bytes(rsrc), align=8)
        rsrc_size = len(rsrc)

    while len(body) % 0x200 != 0:
        body.append(0)

    # Headers (0x200 bytes)
    hdr = bytearray(sec_raw)
    hdr[0:2] = b"MZ"
    e_lfanew = 0x40
    struct.pack_into("<I", hdr, 0x3C, e_lfanew)
    hdr[e_lfanew : e_lfanew + 4] = b"PE\x00\x00"

    opt_size = 240  # Standard PE32+ Optional Header with 16 data directories
    coff_off = e_lfanew + 4
    struct.pack_into("<HHIIIHH", hdr, coff_off, machine, 1, 0, 0, 0, opt_size, characteristics)

    opt_off = coff_off + 20
    struct.pack_into("<H", hdr, opt_off, IMAGE_NT_OPTIONAL_HDR64_MAGIC)
    struct.pack_into("<Q", hdr, opt_off + 24, image_base)
    struct.pack_into("<I", hdr, opt_off + 32, 0x1000)  # SectionAlignment
    struct.pack_into("<I", hdr, opt_off + 36, 0x0200)  # FileAlignment
    struct.pack_into("<I", hdr, opt_off + 56, sec_rva + len(body))  # SizeOfImage
    struct.pack_into("<H", hdr, opt_off + 70, dll_chars)
    struct.pack_into("<I", hdr, opt_off + 108, 16)  # NumberOfRvaAndSizes

    dd_off = opt_off + 112
    struct.pack_into("<II", hdr, dd_off + 1 * 8, imp_rva, len(imp_entries))
    struct.pack_into("<II", hdr, dd_off + 2 * 8, rsrc_rva, rsrc_size)
    struct.pack_into("<II", hdr, dd_off + 6 * 8, dbg_rva, len(dbg_entry))
    struct.pack_into("<II", hdr, dd_off + 10 * 8, lc_rva, len(lc) if load_config_dir_size is None else load_config_dir_size)
    if dimp_rva:
        struct.pack_into("<II", hdr, dd_off + 13 * 8, dimp_rva, dimp_size)

    sec_raw_size = len(body) if truncate_section_raw_size is None else truncate_section_raw_size
    sec_hdr_off = opt_off + opt_size
    struct.pack_into(
        "<8sIIIIIIHHI",
        hdr,
        sec_hdr_off,
        b".rdata\x00\x00",
        len(body),
        sec_rva,
        sec_raw_size,
        sec_raw,
        0,
        0,
        0,
        0,
        0x4000_0040,
    )

    return bytes(hdr) + bytes(body)


def _check(cond: bool, msg: str) -> None:
    if not cond:
        raise RuntimeError(msg)


def run_self_test() -> int:
    """Run synthetic PE32+ positive & negative mutation tests plus version-conversion tests."""
    version_cases = (
        ("0.2.0-beta.5", "0.2.0.5"),
        ("0.2.0", "0.2.0.0"),
        ("1.2.3-rc.12+abc123", "1.2.3.12"),
        ("1.2.3-alpha", "1.2.3.0"),
        ("1.2.3-beta.70000", "1.2.3.65535"),
        ("1.2.3-beta.18446744073709551615", "1.2.3.65535"),
        ("1.2.3-beta.18446744073709551616", "1.2.3.65535"),
        ("1.2.3-beta." + "9" * 4301, "1.2.3.65535"),
    )
    for src, expected in version_cases:
        actual = cargo_version_to_win32_four_part(src)
        _check(actual == expected, f"version conversion {src!r} -> {actual!r}, expected {expected!r}")
    _check(
        not _is_valid_win32_four_part_version("1.2.3." + "9" * 4301),
        "oversized 4-part version component must return False without raising",
    )

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)

        # Positive cases: x86_64 and arm64
        for arch in ("x86_64", "arm64"):
            pe = tmp_path / f"valid_{arch}.exe"
            pe.write_bytes(_build_synthetic_pe(arch=arch, cet_compat=(arch == "x86_64")))
            errs, _ = verify_pe_executable(pe, arch=arch, expected_version="0.2.0.5")
            _check(not errs, f"valid {arch} synthetic PE failed: {errs}")

        # Negative mutation cases
        mutations: list[tuple[str, bytes, str, str | None, str]] = [
            (
                "missing GUARD_CF",
                _build_synthetic_pe(
                    arch="x86_64",
                    dll_chars=(
                        IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA
                        | IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE
                        | IMAGE_DLLCHARACTERISTICS_NX_COMPAT
                    ),
                ),
                "x86_64",
                "0.2.0.5",
                "GUARD_CF",
            ),
            (
                "missing IMAGE_FILE_EXECUTABLE_IMAGE",
                _build_synthetic_pe(arch="x86_64", characteristics=0x0020),
                "x86_64",
                "0.2.0.5",
                "IMAGE_FILE_EXECUTABLE_IMAGE",
            ),
            (
                "GUARD_CF header bit without Load Config CFG metadata",
                _build_synthetic_pe(
                    arch="x86_64",
                    guard_flags=0,
                    guard_cf_table=0,
                    guard_cf_count=0,
                ),
                "x86_64",
                "0.2.0.5",
                "GuardFlags",
            ),
            (
                "GUARD_CF header bit with truncated Load Config",
                _build_synthetic_pe(arch="x86_64", load_config_size=0x60),
                "x86_64",
                "0.2.0.5",
                "GuardFlags",
            ),
            (
                "GUARD_CF header bit with truncated Load Config directory size",
                _build_synthetic_pe(
                    arch="x86_64",
                    load_config_size=0xA0,
                    load_config_dir_size=0x60,
                ),
                "x86_64",
                "0.2.0.5",
                "GuardFlags",
            ),
            (
                "Load Config truncated by section raw size",
                _build_synthetic_pe(
                    arch="x86_64",
                    truncate_section_raw_size=0x60,
                ),
                "x86_64",
                "0.2.0.5",
                "GuardFlags",
            ),
            (
                "unmapped GuardCFFunctionTable VA",
                _build_synthetic_pe(arch="x86_64", guard_cf_table=0x1_4009_0000),
                "x86_64",
                "0.2.0.5",
                "not backed by mapped section data",
            ),
            (
                "missing DependentLoadFlags 0x0800",
                _build_synthetic_pe(arch="x86_64", dependent_load_flags=0),
                "x86_64",
                "0.2.0.5",
                "DependentLoadFlags",
            ),
            (
                "missing CETCOMPAT on x86_64",
                _build_synthetic_pe(arch="x86_64", cet_compat=False),
                "x86_64",
                "0.2.0.5",
                "CET_COMPAT",
            ),
            (
                "dynamic VCRUNTIME140.dll import",
                _build_synthetic_pe(arch="x86_64", imports=("kernel32.dll", "VCRUNTIME140.dll")),
                "x86_64",
                "0.2.0.5",
                "vcruntime140.dll",
            ),
            (
                "unmapped import DLL name",
                _build_synthetic_pe(arch="x86_64", unmapped_import_name=True),
                "x86_64",
                "0.2.0.5",
                "unreadable or empty DLL name",
            ),
            (
                "delay-import descriptor with nonzero module handle and zero name",
                _build_synthetic_pe(arch="x86_64", delay_import_nonzero_terminator=True),
                "x86_64",
                "0.2.0.5",
                "Delay-Import Directory descriptor #0 has an unreadable or empty DLL name",
            ),
            (
                "dynamic import name with ANSI and BiDi chars escaped",
                _build_synthetic_pe(
                    arch="x86_64",
                    imports=("kernel32.dll", "vcruntime140\x1b[31m\u202e.dll"),
                ),
                "x86_64",
                "0.2.0.5",
                "\\x1b[31m\\u202e.dll",
            ),
            (
                "dynamic api-ms-win-crt import",
                _build_synthetic_pe(
                    arch="arm64",
                    cet_compat=False,
                    imports=("kernel32.dll", "api-ms-win-crt-runtime-l1-1-0.dll"),
                ),
                "arm64",
                "0.2.0.5",
                "api-ms-win-crt-",
            ),
            (
                "missing RT_MANIFEST resource",
                _build_synthetic_pe(arch="x86_64", manifest_xml=b""),
                "x86_64",
                "0.2.0.5",
                "RT_MANIFEST",
            ),
            (
                "RT_MANIFEST present only under resource ID 2",
                _build_synthetic_pe(arch="x86_64", manifest_resource_id=2),
                "x86_64",
                "0.2.0.5",
                "ID 1",
            ),
            (
                "RT_MANIFEST data entry placed directly at ID level",
                _build_synthetic_pe(arch="x86_64", manifest_at_id_level=True),
                "x86_64",
                "0.2.0.5",
                "RT_MANIFEST",
            ),
            (
                "manifest XML declaring utf-16 over UTF-8 bytes",
                _build_synthetic_pe(
                    arch="x86_64",
                    manifest_xml=(
                        b'<?xml version="1.0" encoding="utf-16"?>'
                        b'<assembly manifestVersion="1.0" xmlns="urn:schemas-microsoft-com:asm.v1">'
                        b'<assemblyIdentity version="0.2.0.5" name="TotalDrop.CLI" type="win32" />'
                        b'<compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1"><application>'
                        b'<supportedOS Id="{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}" />'
                        b"</application></compatibility>"
                        b'<application xmlns="urn:schemas-microsoft-com:asm.v3"><windowsSettings>'
                        b'<activeCodePage xmlns="http://schemas.microsoft.com/SMI/2019/WindowsSettings">UTF-8</activeCodePage>'
                        b'<heapType xmlns="http://schemas.microsoft.com/SMI/2020/WindowsSettings">SegmentHeap</heapType>'
                        b'<longPathAware xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">true</longPathAware>'
                        b'<dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2</dpiAwareness>'
                        b"</windowsSettings></application>"
                        b'<trustInfo xmlns="urn:schemas-microsoft-com:asm.v2"><security><requestedPrivileges xmlns="urn:schemas-microsoft-com:asm.v3">'
                        b'<requestedExecutionLevel level="asInvoker" uiAccess="false" />'
                        b"</requestedPrivileges></security></trustInfo></assembly>"
                    ),
                ),
                "x86_64",
                "0.2.0.5",
                "declared encoding 'utf-16' must be 'utf-8'",
            ),
            (
                "manifest version mismatch",
                _build_synthetic_pe(arch="x86_64"),
                "x86_64",
                "9.9.9.0",
                "assemblyIdentity version",
            ),
            (
                "manifest missing manifestVersion attribute",
                _build_synthetic_pe(
                    arch="x86_64",
                    manifest_xml=(
                        b'<?xml version="1.0" encoding="utf-8"?>'
                        b'<assembly xmlns="urn:schemas-microsoft-com:asm.v1">'
                        b'<assemblyIdentity version="0.2.0.5" name="TotalDrop.CLI" type="win32" />'
                        b'<compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1"><application>'
                        b'<supportedOS Id="{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}" />'
                        b"</application></compatibility>"
                        b'<application xmlns="urn:schemas-microsoft-com:asm.v3"><windowsSettings>'
                        b'<activeCodePage xmlns="http://schemas.microsoft.com/SMI/2019/WindowsSettings">UTF-8</activeCodePage>'
                        b'<heapType xmlns="http://schemas.microsoft.com/SMI/2020/WindowsSettings">SegmentHeap</heapType>'
                        b'<longPathAware xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">true</longPathAware>'
                        b'<dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2</dpiAwareness>'
                        b"</windowsSettings></application>"
                        b'<trustInfo xmlns="urn:schemas-microsoft-com:asm.v2"><security><requestedPrivileges xmlns="urn:schemas-microsoft-com:asm.v3">'
                        b'<requestedExecutionLevel level="asInvoker" uiAccess="false" />'
                        b"</requestedPrivileges></security></trustInfo></assembly>"
                    ),
                ),
                "x86_64",
                None,
                "manifestVersion",
            ),
            (
                "manifest missing assemblyIdentity version without expected_version",
                _build_synthetic_pe(
                    arch="x86_64",
                    manifest_xml=(
                        b'<?xml version="1.0" encoding="utf-8"?>'
                        b'<assembly manifestVersion="1.0" xmlns="urn:schemas-microsoft-com:asm.v1">'
                        b'<assemblyIdentity name="TotalDrop.CLI" type="win32" />'
                        b'<compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1"><application>'
                        b'<supportedOS Id="{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}" />'
                        b"</application></compatibility>"
                        b'<application xmlns="urn:schemas-microsoft-com:asm.v3"><windowsSettings>'
                        b'<activeCodePage xmlns="http://schemas.microsoft.com/SMI/2019/WindowsSettings">UTF-8</activeCodePage>'
                        b'<heapType xmlns="http://schemas.microsoft.com/SMI/2020/WindowsSettings">SegmentHeap</heapType>'
                        b'<longPathAware xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">true</longPathAware>'
                        b'<dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2</dpiAwareness>'
                        b"</windowsSettings></application>"
                        b'<trustInfo xmlns="urn:schemas-microsoft-com:asm.v2"><security><requestedPrivileges xmlns="urn:schemas-microsoft-com:asm.v3">'
                        b'<requestedExecutionLevel level="asInvoker" uiAccess="false" />'
                        b"</requestedPrivileges></security></trustInfo></assembly>"
                    ),
                ),
                "x86_64",
                None,
                "valid 4-part Win32 version",
            ),
            (
                "manifest missing SegmentHeap",
                _build_synthetic_pe(
                    arch="x86_64",
                    manifest_xml=(
                        b'<?xml version="1.0" encoding="utf-8"?>'
                        b'<assembly manifestVersion="1.0" xmlns="urn:schemas-microsoft-com:asm.v1">'
                        b'<assemblyIdentity version="0.2.0.5" name="TotalDrop.CLI" type="win32" />'
                        b'<compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1"><application>'
                        b'<supportedOS Id="{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}" />'
                        b"</application></compatibility>"
                        b'<application xmlns="urn:schemas-microsoft-com:asm.v3"><windowsSettings>'
                        b'<activeCodePage xmlns="http://schemas.microsoft.com/SMI/2019/WindowsSettings">UTF-8</activeCodePage>'
                        b'<longPathAware xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">true</longPathAware>'
                        b'<dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2</dpiAwareness>'
                        b"</windowsSettings></application>"
                        b'<trustInfo xmlns="urn:schemas-microsoft-com:asm.v2"><security><requestedPrivileges xmlns="urn:schemas-microsoft-com:asm.v3">'
                        b'<requestedExecutionLevel level="asInvoker" uiAccess="false" />'
                        b"</requestedPrivileges></security></trustInfo></assembly>"
                    ),
                ),
                "x86_64",
                "0.2.0.5",
                "heapType",
            ),
            (
                "manifest heapType in wrong 2019 namespace",
                _build_synthetic_pe(
                    arch="x86_64",
                    manifest_xml=(
                        b'<?xml version="1.0" encoding="utf-8"?>'
                        b'<assembly manifestVersion="1.0" xmlns="urn:schemas-microsoft-com:asm.v1">'
                        b'<assemblyIdentity version="0.2.0.5" name="TotalDrop.CLI" type="win32" />'
                        b'<compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1"><application>'
                        b'<supportedOS Id="{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}" />'
                        b"</application></compatibility>"
                        b'<application xmlns="urn:schemas-microsoft-com:asm.v3"><windowsSettings>'
                        b'<activeCodePage xmlns="http://schemas.microsoft.com/SMI/2019/WindowsSettings">UTF-8</activeCodePage>'
                        b'<heapType xmlns="http://schemas.microsoft.com/SMI/2019/WindowsSettings">SegmentHeap</heapType>'
                        b'<longPathAware xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">true</longPathAware>'
                        b'<dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2</dpiAwareness>'
                        b"</windowsSettings></application>"
                        b'<trustInfo xmlns="urn:schemas-microsoft-com:asm.v2"><security><requestedPrivileges xmlns="urn:schemas-microsoft-com:asm.v3">'
                        b'<requestedExecutionLevel level="asInvoker" uiAccess="false" />'
                        b"</requestedPrivileges></security></trustInfo></assembly>"
                    ),
                ),
                "x86_64",
                "0.2.0.5",
                "heapType",
            ),
            (
                "machine arch mismatch",
                _build_synthetic_pe(arch="arm64", cet_compat=False),
                "x86_64",
                "0.2.0.5",
                "COFF Machine",
            ),
        ]

        for label, blob, arch, exp_ver, expected_substr in mutations:
            pe = tmp_path / f"mut_{label.replace(' ', '_')}.exe"
            pe.write_bytes(blob)
            errs, _ = verify_pe_executable(pe, arch=arch, expected_version=exp_ver)
            _check(bool(errs), f"mutation {label!r} unexpectedly passed")
            _check(
                any(expected_substr in e for e in errs),
                f"mutation {label!r} failed with {errs!r}, expected substring {expected_substr!r}",
            )
            for err in errs:
                _check(
                    all(unicodedata.category(ch) not in {"Cc", "Cf", "Zl", "Zp"} for ch in err),
                    f"unsanitized control/BiDi char in diagnostic {err!r}",
                )

    print(
        f"verify-windows-pe self-test OK: {len(version_cases)} version conversions, "
        f"2 valid PE32+ binaries (x86_64 & arm64), and {len(mutations)} negative mutations verified."
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true", help="Run synthetic PE32+ self-tests")
    parser.add_argument("--arch", choices=("x86_64", "arm64"), help="Expected PE32+ architecture")
    parser.add_argument("--cargo-toml", type=Path, help="Workspace Cargo.toml for version parity")
    parser.add_argument("--expected-version", help="Explicit 4-part Win32 manifest version")
    parser.add_argument("binary", nargs="?", type=Path, help="Path to built totaldrop.exe")
    args = parser.parse_args(argv)

    if args.self_test:
        return run_self_test()

    if args.arch is None or args.binary is None:
        parser.error("--arch and binary path are required unless --self-test is passed")

    if not args.binary.is_file():
        print(f"error: binary not found: {_sanitize_for_terminal(args.binary)}", file=sys.stderr)
        return 1

    expected_ver = args.expected_version
    if expected_ver is None and args.cargo_toml is not None:
        expected_ver = read_workspace_win32_version(args.cargo_toml)

    errors, info = verify_pe_executable(args.binary, arch=args.arch, expected_version=expected_ver)
    if errors:
        print(
            f"error: PE hardening/manifest verification failed for {_sanitize_for_terminal(args.binary)}:",
            file=sys.stderr,
        )
        for err in errors:
            print(f"  - {_sanitize_for_terminal(err)}", file=sys.stderr)
        return 1

    print(
        f"PE verification OK ({_sanitize_for_terminal(args.binary.name)}, arch={args.arch}, machine={info['machine']:#06x}): "
        f"DllCharacteristics={info['dll_chars']:#06x}, "
        f"DependentLoadFlags={info['dependent_load_flags']:#06x}, "
        f"ExDllCharacteristics={info['ex_dll_chars']:#010x}, "
        f"imports={len(info['imports'])} (static CRT clean), "
        f"RT_MANIFEST version={_sanitize_for_terminal(expected_ver or 'checked')} (SegmentHeap, UTF-8, longPathAware, PerMonitorV2, asInvoker)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
