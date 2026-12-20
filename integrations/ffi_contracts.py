#!/usr/bin/env python3
"""Python ctypes ABI contracts matching `mojo/include/hagibis_mojo_ffi.h`.

Enforces explicit result-code checking and structured error-message translation
across Python <-> C/Mojo/Rust boundaries so callers never assume raw pointers
succeed or silently swallow native failures.
"""

from __future__ import annotations

import ctypes
from enum import IntEnum
from typing import Any, Callable


HGB_FFI_ERR_MSG_CAP = 128


class HgbFfiStatus(IntEnum):
    OK = 0
    ERR_NULL_PTR = -1
    ERR_BAD_OWNERSHIP = -2
    ERR_MUT_REQUIRED = -3
    ERR_BAD_ALIGN = -4
    ERR_MISALIGNED = -5
    ERR_NON_FINITE = -6
    ERR_FLATBUF_BAD_MAGIC = -10
    ERR_USE_AFTER_RELEASE = -30
    ERR_STALE_GENERATION = -31
    ERR_PANIC_CAUGHT = -40
    ERR_BUF_TOO_SMALL = -41


class HgbFfiError(ctypes.Structure):
    """Exact ABI mirror of `HgbFfiError` (136 bytes) in `hagibis_mojo_ffi.h`."""

    _fields_ = [
        ("code", ctypes.c_int32),
        ("reserved", ctypes.c_uint32),
        ("message", ctypes.c_char * HGB_FFI_ERR_MSG_CAP),
    ]

    def decoded_message(self) -> str:
        return self.message.decode("utf-8", errors="replace").rstrip("\x00")


class HagibisFfiException(RuntimeError):
    """Raised when a native C/Mojo/Rust FFI call returns a non-zero status code."""

    def __init__(self, op_name: str, code: int, message: str = "") -> None:
        self.op_name = op_name
        self.code = int(code)
        self.ffi_message = message
        detail = f": {message}" if message else ""
        super().__init__(f"FFI call '{op_name}' failed with status {self.code}{detail}")


def call_ffi_checked(
    op_name: str,
    fn: Callable[..., int],
    *args: Any,
    err_struct: HgbFfiError | None = None,
) -> int:
    """Invokes an FFI function returning `int32_t` and raises `HagibisFfiException` on error."""
    rc = int(fn(*args))
    if rc != HgbFfiStatus.OK:
        msg = err_struct.decoded_message() if err_struct is not None else ""
        raise HagibisFfiException(op_name, rc, msg)
    return rc
