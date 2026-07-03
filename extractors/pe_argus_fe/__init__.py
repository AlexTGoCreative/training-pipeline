"""ctypes bridge to agatha-fe's C API for feature extraction.

Loads the compiled ``libargus_fe.so`` (Linux) / ``argus_fe.dll`` (Windows,
for local smoke testing) that ships alongside this module and exposes a
single ``pe_extractor`` object satisfying the pipeline's ``Extractor``
ABC (``init()`` / ``extract(path) -> Optional[Dict[str, float]]``).

Uses the buffer-copy C API (``copy_values`` / ``copy_feature_name``)
rather than the raw-pointer accessors -- the raw ``get_feature_name``
hands back a pointer into a Rust ``&str`` that isn't guaranteed
NUL-terminated, which is unsafe to read via ctypes as a C string. The
copy variants are explicit, length-checked, and safe regardless of the
underlying string representation.

Malicious samples pulled from SOREL-20M are individually zlib-compressed
(verified: each object under s3://sorel-20m/.../binaries/ starts with
the zlib header 0x78 0x9c). Clean samples harvested separately are raw
PE bytes already. This module auto-detects which is which per file, so
the same extractor works for both labels without per-label config.
"""
from __future__ import annotations

import ctypes
import sys
import zlib
from pathlib import Path
from typing import Dict, Optional

_LIB_NAMES = {"win32": "argus_fe.dll", "linux": "libargus_fe.so"}
_NAME_BUF_SIZE = 256
_ARGUS_FILE_TYPE_PE = 0

_lib = None


def _load() -> ctypes.CDLL:
    global _lib
    if _lib is not None:
        return _lib

    lib_name = _LIB_NAMES.get(sys.platform)
    if not lib_name:
        raise RuntimeError(f"No agatha-fe build available for platform '{sys.platform}'")
    lib_path = Path(__file__).parent / lib_name
    if not lib_path.exists():
        raise FileNotFoundError(
            f"{lib_path} not found. Build agatha-fe (cargo build --release) and "
            f"copy target/release/{lib_name.replace('argus_fe', 'libargus_fe') if sys.platform != 'win32' else lib_name} here."
        )

    lib = ctypes.CDLL(str(lib_path))

    lib.argus_extractor_init.restype = ctypes.c_int32
    lib.argus_extractor_init.argtypes = []

    lib.argus_extractor_extract_for_type.restype = ctypes.c_void_p
    lib.argus_extractor_extract_for_type.argtypes = [ctypes.c_char_p, ctypes.c_int32]

    lib.argus_extractor_free_features.restype = None
    lib.argus_extractor_free_features.argtypes = [ctypes.c_void_p]

    lib.argus_extractor_get_feature_count.restype = ctypes.c_size_t
    lib.argus_extractor_get_feature_count.argtypes = [ctypes.c_void_p]

    lib.argus_extractor_copy_values.restype = ctypes.c_size_t
    lib.argus_extractor_copy_values.argtypes = [
        ctypes.c_void_p, ctypes.POINTER(ctypes.c_double), ctypes.c_size_t,
    ]

    lib.argus_extractor_copy_feature_name.restype = ctypes.c_size_t
    lib.argus_extractor_copy_feature_name.argtypes = [
        ctypes.c_void_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t,
    ]

    _lib = lib
    return lib


def _maybe_decompress(raw: bytes) -> bytes:
    """SOREL-20M binaries are individually zlib-compressed; our own
    clean-file corpus is already raw PE bytes. Detect via magic bytes."""
    if len(raw) >= 2 and raw[0] == 0x78 and raw[1] in (0x01, 0x5E, 0x9C, 0xDA):
        try:
            return zlib.decompress(raw)
        except zlib.error:
            return raw  # not actually zlib despite the magic bytes -- use as-is
    return raw


class ArgusFeExtractor:
    def init(self) -> None:
        lib = _load()
        rc = lib.argus_extractor_init()
        if rc != 0:
            raise RuntimeError(f"argus_extractor_init() failed with code {rc}")

    def extract(self, input: str) -> Optional[Dict[str, float]]:
        lib = _load()

        with open(input, "rb") as f:
            raw = f.read()
        pe_bytes = _maybe_decompress(raw)
        if pe_bytes[:2] != b"MZ":
            return None

        # agatha-fe's C API takes a file path, not a byte buffer -- write
        # the decompressed bytes back out only when we actually had to
        # decompress; otherwise parse the original file directly.
        if pe_bytes is raw:
            path_bytes = input.encode("utf-8")
            return self._extract_path(lib, path_bytes)

        import tempfile
        with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as tmp:
            tmp.write(pe_bytes)
            tmp_path = tmp.name
        try:
            return self._extract_path(lib, tmp_path.encode("utf-8"))
        finally:
            Path(tmp_path).unlink(missing_ok=True)

    @staticmethod
    def _extract_path(lib: ctypes.CDLL, path_bytes: bytes) -> Optional[Dict[str, float]]:
        handle = lib.argus_extractor_extract_for_type(path_bytes, _ARGUS_FILE_TYPE_PE)
        if not handle:
            return None
        try:
            count = lib.argus_extractor_get_feature_count(handle)
            if not count:
                return None
            values = (ctypes.c_double * count)()
            if lib.argus_extractor_copy_values(handle, values, count) != count:
                return None
            name_buf = ctypes.create_string_buffer(_NAME_BUF_SIZE)
            features: Dict[str, float] = {}
            for i in range(count):
                n = lib.argus_extractor_copy_feature_name(handle, i, name_buf, _NAME_BUF_SIZE)
                name = name_buf.raw[: n - 1].decode("utf-8") if n else f"feature_{i}"
                features[name] = float(values[i])
            return features
        finally:
            lib.argus_extractor_free_features(handle)


pe_extractor = ArgusFeExtractor()
