//! Memory-safe FFI panic boundaries and unified status/error contracts.
//!
//! Mirrors `HgbFfiStatus` and `HgbFfiError` from `mojo/include/hagibis_mojo_ffi.h`
//! so Rust panics never unwind across `extern "C"` boundaries into Mojo, C, or Python.

use std::panic::{catch_unwind, AssertUnwindSafe};

pub const HGB_FFI_ERR_MSG_CAP: usize = 128;

/// Canonical status codes shared with `mojo/include/hagibis_mojo_ffi.h`.
#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HgbFfiStatus {
    Ok = 0,
    NullPtr = -1,
    BadOwnership = -2,
    MutRequired = -3,
    BadAlign = -4,
    Misaligned = -5,
    NonFinite = -6,
    FlatbufBadMagic = -10,
    UseAfterRelease = -30,
    StaleGeneration = -31,
    PanicCaught = -40,
    BufTooSmall = -41,
}

impl HgbFfiStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "OK",
            Self::NullPtr => "NULL_PTR_OR_INVALID_LEN",
            Self::BadOwnership => "BAD_OWNERSHIP_TAG",
            Self::MutRequired => "MUTABLE_OWNERSHIP_REQUIRED",
            Self::BadAlign => "ALIGNMENT_NOT_POWER_OF_TWO",
            Self::Misaligned => "POINTER_MISALIGNED",
            Self::NonFinite => "NON_FINITE_FLOAT_RESULT",
            Self::FlatbufBadMagic => "FLATBUF_BAD_MAGIC",
            Self::UseAfterRelease => "VIEW_USE_AFTER_RELEASE",
            Self::StaleGeneration => "VIEW_STALE_GENERATION",
            Self::PanicCaught => "FFI_PANIC_CAUGHT",
            Self::BufTooSmall => "OUTPUT_BUFFER_TOO_SMALL",
        }
    }
}

/// C-ABI error structure matching `HgbFfiError` in `hagibis_mojo_ffi.h`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct HgbFfiError {
    pub code: i32,
    pub reserved: u32,
    pub message: [u8; HGB_FFI_ERR_MSG_CAP],
}

impl Default for HgbFfiError {
    fn default() -> Self {
        Self {
            code: 0,
            reserved: 0,
            message: [0u8; HGB_FFI_ERR_MSG_CAP],
        }
    }
}

/// Safely copies a UTF-8 error message into a NUL-terminated fixed C buffer.
pub fn write_ffi_error_message(out: &mut HgbFfiError, code: i32, msg: &str) {
    out.code = code;
    out.reserved = 0;
    out.message.fill(0);
    let bytes = msg.as_bytes();
    let copy_len = bytes.len().min(HGB_FFI_ERR_MSG_CAP - 1);
    out.message[..copy_len].copy_from_slice(&bytes[..copy_len]);
}

/// Executes `f` inside a panic boundary, converting any panic into `HgbFfiStatus::PanicCaught`.
pub fn catch_ffi_panic<F>(out_err: Option<&mut HgbFfiError>, f: F) -> i32
where
    F: FnOnce() -> Result<(), (i32, String)>,
{
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(())) => {
            if let Some(err) = out_err {
                write_ffi_error_message(err, HgbFfiStatus::Ok as i32, "OK");
            }
            HgbFfiStatus::Ok as i32
        }
        Ok(Err((code, msg))) => {
            if let Some(err) = out_err {
                write_ffi_error_message(err, code, &msg);
            }
            code
        }
        Err(payload) => {
            let reason = if let Some(s) = payload.downcast_ref::<&str>() {
                format!("rust panic caught: {s}")
            } else if let Some(s) = payload.downcast_ref::<String>() {
                format!("rust panic caught: {s}")
            } else {
                "rust panic caught across FFI boundary".to_string()
            };
            if let Some(err) = out_err {
                write_ffi_error_message(err, HgbFfiStatus::PanicCaught as i32, &reason);
            }
            HgbFfiStatus::PanicCaught as i32
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ffi_error_abi_size_matches_header() {
        assert_eq!(std::mem::size_of::<HgbFfiError>(), 136);
    }

    #[test]
    fn catch_ffi_panic_captures_unwind() {
        let mut err = HgbFfiError::default();
        let rc = catch_ffi_panic(Some(&mut err), || panic!("boom across ffi"));
        assert_eq!(rc, HgbFfiStatus::PanicCaught as i32);
        assert_eq!(err.code, HgbFfiStatus::PanicCaught as i32);
        let msg = std::str::from_utf8(&err.message)
            .unwrap()
            .trim_end_matches('\0');
        assert!(msg.contains("boom across ffi"));
    }

    #[test]
    fn catch_ffi_panic_truncates_long_messages_safely() {
        let mut err = HgbFfiError::default();
        let long = "x".repeat(512);
        let rc = catch_ffi_panic(Some(&mut err), || Err((HgbFfiStatus::NullPtr as i32, long)));
        assert_eq!(rc, HgbFfiStatus::NullPtr as i32);
        assert_eq!(err.message[HGB_FFI_ERR_MSG_CAP - 1], 0);
    }
}
