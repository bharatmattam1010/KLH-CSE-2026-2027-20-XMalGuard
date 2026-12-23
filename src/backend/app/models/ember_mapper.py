"""Shared, leak-free mapper from EMBER 2018 JSONL records to XMalGuard's 35-feature schema.

Never reads the ground-truth `label` field. Uses exact Windows PE constants/bitmasks
and exact Shannon entropy computed from EMBER's 256-bin byte histogram.
"""

import math
from typing import Dict, Any

import numpy as np

from ..features.imports import (
    SUSPICIOUS_APIS,
    debug_imports,
    network_imports,
    crypto_imports,
    process_imports,
    registry_imports,
)

# Standard COFF Machine constants (winnt.h)
MACHINE_MAP = {
    "I386": 332,
    "AMD64": 34404,
    "ARM": 448,
    "ARMNT": 452,
    "ARM64": 43620,
    "IA64": 512,
    "SH3": 418,
    "SH4": 422,
    "THUMB": 450,
}

# Standard Optional Header Subsystem constants (winnt.h)
SUBSYSTEM_MAP = {
    "UNKNOWN": 0,
    "NATIVE": 1,
    "WINDOWS_GUI": 2,
    "WINDOWS_CUI": 3,
    "OS2_CUI": 5,
    "POSIX_CUI": 7,
    "WINDOWS_CE_GUI": 9,
    "EFI_APPLICATION": 10,
    "EFI_BOOT_SERVICE_DRIVER": 11,
    "EFI_RUNTIME_DRIVER": 12,
    "EFI_ROM": 13,
    "XBOX": 14,
    "WINDOWS_BOOT_APPLICATION": 16,
}

# Standard COFF File Characteristics bitmask (winnt.h)
COFF_CHAR_FLAGS = {
    "RELOCS_STRIPPED": 0x0001,
    "EXECUTABLE_IMAGE": 0x0002,
    "LINE_NUMS_STRIPPED": 0x0004,
    "LOCAL_SYMS_STRIPPED": 0x0008,
    "AGGRESSIVE_WS_TRIM": 0x0010,
    "LARGE_ADDRESS_AWARE": 0x0020,
    "BYTES_REVERSED_LO": 0x0080,
    "CHARA_32BIT_MACHINE": 0x0100,
    "DEBUG_STRIPPED": 0x0200,
    "REMOVABLE_RUN_FROM_SWAP": 0x0400,
    "NET_RUN_FROM_SWAP": 0x0800,
    "SYSTEM": 0x1000,
    "DLL": 0x2000,
    "UP_SYSTEM_ONLY": 0x4000,
    "BYTES_REVERSED_HI": 0x8000,
}

# Standard Optional Header DllCharacteristics bitmask (winnt.h)
DLL_CHAR_FLAGS = {
    "HIGH_ENTROPY_VA": 0x0020,
    "DYNAMIC_BASE": 0x0040,
    "FORCE_INTEGRITY": 0x0080,
    "NX_COMPAT": 0x0100,
    "NO_ISOLATION": 0x0200,
    "NO_SEH": 0x0400,
    "NO_BIND": 0x0800,
    "APPCONTAINER": 0x1000,
    "WDM_DRIVER": 0x2000,
    "GUARD_CF": 0x4000,
    "TERMINAL_SERVER_AWARE": 0x8000,
}


def _safe_float(val: Any, default: float = 0.0) -> float:
    if val is None:
        return float(default)
    if isinstance(val, (int, float)):
        return float(val) if math.isfinite(val) else float(default)
    if isinstance(val, str):
        try:
            f = float(val)
            return f if math.isfinite(f) else float(default)
        except ValueError:
            return float(default)
    if isinstance(val, (list, tuple, dict)):
        return float(len(val))
    return float(default)


def _bitmask_from_flags(val: Any, flag_map: Dict[str, int]) -> float:
    if isinstance(val, (int, float)):
        return float(val)
    if isinstance(val, list):
        mask = 0
        for item in val:
            mask |= flag_map.get(str(item).upper(), 0)
        return float(mask)
    return 0.0


def _entropy_from_histogram(hist: Any) -> float:
    if not isinstance(hist, list) or len(hist) != 256:
        return 0.0
    total = sum(hist)
    if total <= 0:
        return 0.0
    ent = 0.0
    for count in hist:
        if count > 0:
            p = count / total
            ent -= p * math.log2(p)
    return float(ent)


def map_ember_record(obj: dict) -> dict:
    """Convert one EMBER 2018 JSONL object into the 35-feature dictionary."""
    header = obj.get("header") or {}
    coff = header.get("coff") or {}
    opt = header.get("optional") or {}
    general = obj.get("general") or {}
    sections_data = (obj.get("section") or {}).get("sections") or []
    strings_data = obj.get("strings") or {}
    imports_data = obj.get("imports") or {}
    exports_data = obj.get("exports") or []

    machine_raw = coff.get("machine", 0)
    if isinstance(machine_raw, str):
        machine = float(MACHINE_MAP.get(machine_raw.upper(), 0))
    else:
        machine = _safe_float(machine_raw)

    subsystem_raw = opt.get("subsystem", 0)
    if isinstance(subsystem_raw, str):
        subsystem = float(SUBSYSTEM_MAP.get(subsystem_raw.upper(), 0))
    else:
        subsystem = _safe_float(subsystem_raw)

    characteristics = _bitmask_from_flags(coff.get("characteristics"), COFF_CHAR_FLAGS)
    dll_characteristics = _bitmask_from_flags(opt.get("dll_characteristics"), DLL_CHAR_FLAGS)

    entropies = [_safe_float(s.get("entropy", 0)) for s in sections_data] if sections_data else []
    vsizes = [_safe_float(s.get("vsize", 0)) for s in sections_data] if sections_data else []
    rsizes = [_safe_float(s.get("size", 0)) for s in sections_data] if sections_data else []

    sec_mean_ent = float(np.mean(entropies)) if entropies else 0.0
    sec_max_ent = float(np.max(entropies)) if entropies else 0.0
    sec_min_ent = float(np.min(entropies)) if entropies else 0.0
    sec_mean_vsize = float(np.mean(vsizes)) if vsizes else 0.0
    sec_mean_rsize = float(np.mean(rsizes)) if rsizes else 0.0

    has_upx = any("UPX" in str(s.get("name", "")).upper() for s in sections_data)
    high_ent_sec = sum(1 for e in entropies if e > 6.5)

    exec_sec = 0
    write_sec = 0
    for s in sections_data:
        props = s.get("props") or []
        if not isinstance(props, list):
            props = [props]
        props_upper = [str(p).upper() for p in props]
        if any("EXECUTE" in p or p == "X" for p in props_upper):
            exec_sec += 1
        if any("WRITE" in p or p == "W" for p in props_upper):
            write_sec += 1

    total_rsize = sum(rsizes)
    total_vsize = sum(vsizes)
    vr_ratio = (total_vsize / total_rsize) if total_rsize > 0 else 0.0

    suspicious_imports = 0
    has_debug = 1.0 if general.get("has_debug", 0) else 0.0
    has_network = 0.0
    has_crypto = 0.0
    has_process = 0.0
    has_registry = 0.0
    num_dlls = 0
    num_funcs = 0

    if isinstance(imports_data, dict):
        num_dlls = len(imports_data)
        for funcs in imports_data.values():
            if not isinstance(funcs, list):
                continue
            num_funcs += len(funcs)
            for fn in funcs:
                fn_name = str(fn)
                if fn_name in SUSPICIOUS_APIS:
                    suspicious_imports += 1
                if fn_name in debug_imports:
                    has_debug = 1.0
                if fn_name in network_imports:
                    has_network = 1.0
                if fn_name in crypto_imports:
                    has_crypto = 1.0
                if fn_name in process_imports:
                    has_process = 1.0
                if fn_name in registry_imports:
                    has_registry = 1.0

    file_entropy = _entropy_from_histogram(obj.get("histogram"))
    if file_entropy == 0.0 and sec_mean_ent > 0.0:
        file_entropy = sec_mean_ent

    # EMBER 2018 uses "avlength"; support "avglength" fallback if present
    avg_len = strings_data.get("avlength", strings_data.get("avglength", 0.0)) if isinstance(strings_data, dict) else 0.0
    size_of_image = opt.get("sizeof_image", general.get("vsize", 0))

    return {
        "machine_type": machine,
        "number_of_sections": float(len(sections_data)),
        "timestamp": _safe_float(coff.get("timestamp", 0)),
        "characteristics": characteristics,
        "entry_point": _safe_float(opt.get("addressof_entrypoint", 0)),
        "image_base": _safe_float(opt.get("imagebase", 0)),
        "subsystem": subsystem,
        "dll_characteristics": dll_characteristics,
        "size_of_image": _safe_float(size_of_image),
        "size_of_headers": _safe_float(opt.get("sizeof_headers", 0)),
        "section_mean_entropy": sec_mean_ent,
        "section_max_entropy": sec_max_ent,
        "section_min_entropy": sec_min_ent,
        "section_mean_virtual_size": sec_mean_vsize,
        "section_mean_raw_size": sec_mean_rsize,
        "executable_sections": float(exec_sec),
        "writable_sections": float(write_sec),
        "high_entropy_sections": float(high_ent_sec),
        "virtual_raw_size_ratio": float(vr_ratio),
        "num_imported_dlls": float(num_dlls),
        "num_imported_functions": float(num_funcs),
        "suspicious_import_count": float(suspicious_imports),
        "has_debug_imports": has_debug,
        "has_network_imports": has_network,
        "has_crypto_imports": has_crypto,
        "has_process_imports": has_process,
        "has_registry_imports": has_registry,
        "num_exports": float(len(exports_data)) if isinstance(exports_data, list) else _safe_float(general.get("exports", 0)),
        "file_size": _safe_float(general.get("size", 0)),
        "file_entropy": file_entropy,
        "printable_string_count": _safe_float(strings_data.get("numstrings", 0)) if isinstance(strings_data, dict) else 0.0,
        "avg_string_length": _safe_float(avg_len),
        "suspicious_string_count": 0.0,  # Not available in EMBER 2018 JSONL (never inferred from label)
        "url_count": _safe_float(strings_data.get("urls", 0)) if isinstance(strings_data, dict) else 0.0,
        "has_upx_signature": 1.0 if has_upx else 0.0,
    }
