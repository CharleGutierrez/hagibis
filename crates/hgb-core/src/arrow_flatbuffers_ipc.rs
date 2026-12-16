//! # Zero-Copy Inter-Process Communication via Apache Arrow C Data / IPC & FlatBuffers
//!
//! Standardizes cross-language zero-copy data exchange (**Python <-> Mojo <-> Rust <-> WASM**) on:
//! 1. **Official Apache Arrow C Data Interface** (`ArrowSchema` 72B, `ArrowArray` 80B, C `release` callbacks).
//! 2. **Apache Arrow IPC Encapsulated Framing** (`0xFFFFFFFF` continuation token, 64-byte aligned
//!    body buffers, FlatBuffers `Message` metadata for `Schema` and `RecordBatch`).
//! 3. **FlatBuffers `"HGBF"` Binary Protocol** (`FlatBufferBuilder`, strict bounds-checked `FlatBufferVerifier`,
//!    zero-copy `HgbFlatBufferTable`, `AstVectorEnvelope`, `TensorWeightFrame`, `TelemetryFrame`).
//! 4. **POSIX `MAP_SHARED` `mmap` Region** (`PosixMmapArrowIpcRegion`) shared across processes without copying.
//! 5. **Mojo C-FFI (`libhgb_mojo_arrow_ipc.so`) & Wasmtime Linear-Memory Bridge (`ArrowWasmIpcBridge`)**.

use std::borrow::Cow;
use std::collections::HashMap;
use std::ffi::{c_char, c_void, CString};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::Arc;

use memmap2::{MmapMut, MmapOptions};
use serde::{Deserialize, Serialize};
use wasmtime::{Caller, Config, Engine, Linker, Module, Store};

use crate::error::{HgbError, Result};

// ============================================================================
// 1. CONSTANTS & BINARY SPECIFICATION DEFINES
// ============================================================================

pub const ARROW_IPC_CONTINUATION_TOKEN: [u8; 4] = [0xFF, 0xFF, 0xFF, 0xFF];
pub const ARROW_IPC_EOS_MARKER: [u8; 8] = [0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00];
pub const ARROW_IPC_ALIGNMENT: usize = 64;

pub const ARROW_FLAG_DICTIONARY_ORDERED: i64 = 1;
pub const ARROW_FLAG_NULLABLE: i64 = 2;
pub const ARROW_FLAG_MAP_KEYS_SORTED: i64 = 4;

// Arrow FlatBuffers Message.fbs / Schema.fbs enums
pub const ARROW_METADATA_VERSION_V5: i16 = 4;
pub const ARROW_MESSAGE_HEADER_NONE: u8 = 0;
pub const ARROW_MESSAGE_HEADER_SCHEMA: u8 = 1;
pub const ARROW_MESSAGE_HEADER_DICTIONARY_BATCH: u8 = 2;
pub const ARROW_MESSAGE_HEADER_RECORD_BATCH: u8 = 3;

pub const ARROW_ENDIANNESS_LITTLE: i16 = 0;

pub const ARROW_TYPE_NONE: u8 = 0;
pub const ARROW_TYPE_INT: u8 = 2;
pub const ARROW_TYPE_FLOATING_POINT: u8 = 3;
pub const ARROW_TYPE_BINARY: u8 = 4;
pub const ARROW_TYPE_UTF8: u8 = 5;
pub const ARROW_TYPE_FIXED_SIZE_LIST: u8 = 16;

pub const ARROW_PRECISION_HALF: i16 = 0;
pub const ARROW_PRECISION_SINGLE: i16 = 1;
pub const ARROW_PRECISION_DOUBLE: i16 = 2;

pub const HGB_FLATBUF_FILE_IDENTIFIER: [u8; 4] = *b"HGBF";
pub const HGB_FRAME_KIND_AST_VECTOR: u16 = 1;
pub const HGB_FRAME_KIND_TENSOR_WEIGHT: u16 = 2;
pub const HGB_FRAME_KIND_TELEMETRY: u16 = 3;

#[inline]
pub fn align_up(value: usize, alignment: usize) -> usize {
    debug_assert!(alignment.is_power_of_two());
    let mask = alignment - 1;
    (value + mask) & !mask
}

#[inline]
fn read_u16_le(buf: &[u8], off: usize) -> Result<u16> {
    let slice = buf
        .get(off..off + 2)
        .ok_or_else(|| HgbError::InvalidInput(format!("FlatBuffer OOB u16 at {}", off)))?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

#[inline]
fn read_i16_le(buf: &[u8], off: usize) -> Result<i16> {
    Ok(read_u16_le(buf, off)? as i16)
}

#[inline]
fn read_u32_le(buf: &[u8], off: usize) -> Result<u32> {
    let slice = buf
        .get(off..off + 4)
        .ok_or_else(|| HgbError::InvalidInput(format!("FlatBuffer OOB u32 at {}", off)))?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

#[inline]
fn read_i32_le(buf: &[u8], off: usize) -> Result<i32> {
    Ok(read_u32_le(buf, off)? as i32)
}

#[inline]
fn read_u64_le(buf: &[u8], off: usize) -> Result<u64> {
    let slice = buf
        .get(off..off + 8)
        .ok_or_else(|| HgbError::InvalidInput(format!("FlatBuffer OOB u64 at {}", off)))?;
    Ok(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

#[inline]
fn read_i64_le(buf: &[u8], off: usize) -> Result<i64> {
    Ok(read_u64_le(buf, off)? as i64)
}

// ============================================================================
// 2. OFFICIAL APACHE ARROW C DATA INTERFACE ABI STRUCTS (72B & 80B)
// ============================================================================

/// Official Apache Arrow C Data Interface `ArrowSchema` C struct (72 bytes on x86_64).
#[repr(C)]
pub struct ArrowSchema {
    pub format: *const c_char,
    pub name: *const c_char,
    pub metadata: *const c_char,
    pub flags: i64,
    pub n_children: i64,
    pub children: *mut *mut ArrowSchema,
    pub dictionary: *mut ArrowSchema,
    pub release: Option<unsafe extern "C" fn(*mut ArrowSchema)>,
    pub private_data: *mut c_void,
}

/// Official Apache Arrow C Data Interface `ArrowArray` C struct (80 bytes on x86_64).
#[repr(C)]
pub struct ArrowArray {
    pub length: i64,
    pub null_count: i64,
    pub offset: i64,
    pub n_buffers: i64,
    pub n_children: i64,
    pub buffers: *mut *const c_void,
    pub children: *mut *mut ArrowArray,
    pub dictionary: *mut ArrowArray,
    pub release: Option<unsafe extern "C" fn(*mut ArrowArray)>,
    pub private_data: *mut c_void,
}

const _: () = assert!(std::mem::size_of::<ArrowSchema>() == 72);
const _: () = assert!(std::mem::size_of::<ArrowArray>() == 80);

struct SchemaPrivateData {
    _format: CString,
    _name: Option<CString>,
    _metadata: Option<CString>,
    _child_ptrs: Vec<*mut ArrowSchema>,
}

struct ArrayPrivateData {
    _buffers_f32: Option<Vec<f32>>,
    _buffers_i8: Option<Vec<i8>>,
    _buffers_u8: Option<Vec<u8>>,
    _buffer_ptrs: Vec<*const c_void>,
    _child_ptrs: Vec<*mut ArrowArray>,
    _mmap_pin: Option<Arc<MmapMut>>,
}

unsafe extern "C" fn release_rust_arrow_schema(schema: *mut ArrowSchema) {
    if schema.is_null() {
        return;
    }
    let s = &mut *schema;
    if s.release.is_none() {
        return;
    }
    if s.n_children > 0 && !s.children.is_null() {
        let slice = std::slice::from_raw_parts_mut(s.children, s.n_children as usize);
        for &mut child_ptr in slice {
            if !child_ptr.is_null() {
                if let Some(rel) = (*child_ptr).release {
                    rel(child_ptr);
                }
                drop(Box::from_raw(child_ptr));
            }
        }
    }
    if !s.dictionary.is_null() {
        if let Some(rel) = (*s.dictionary).release {
            rel(s.dictionary);
        }
        drop(Box::from_raw(s.dictionary));
    }
    s.release = None;
    s.children = ptr::null_mut();
    s.dictionary = ptr::null_mut();
    if !s.private_data.is_null() {
        drop(Box::from_raw(s.private_data as *mut SchemaPrivateData));
        s.private_data = ptr::null_mut();
    }
}

unsafe extern "C" fn release_rust_arrow_array(array: *mut ArrowArray) {
    if array.is_null() {
        return;
    }
    let a = &mut *array;
    if a.release.is_none() {
        return;
    }
    if a.n_children > 0 && !a.children.is_null() {
        let slice = std::slice::from_raw_parts_mut(a.children, a.n_children as usize);
        for &mut child_ptr in slice {
            if !child_ptr.is_null() {
                if let Some(rel) = (*child_ptr).release {
                    rel(child_ptr);
                }
                drop(Box::from_raw(child_ptr));
            }
        }
    }
    if !a.dictionary.is_null() {
        if let Some(rel) = (*a.dictionary).release {
            rel(a.dictionary);
        }
        drop(Box::from_raw(a.dictionary));
    }
    a.release = None;
    a.buffers = ptr::null_mut();
    a.children = ptr::null_mut();
    a.dictionary = ptr::null_mut();
    if !a.private_data.is_null() {
        drop(Box::from_raw(a.private_data as *mut ArrayPrivateData));
        a.private_data = ptr::null_mut();
    }
}

impl Drop for ArrowSchema {
    fn drop(&mut self) {
        if let Some(rel) = self.release {
            unsafe { rel(self as *mut ArrowSchema) };
        }
    }
}

impl Drop for ArrowArray {
    fn drop(&mut self) {
        if let Some(rel) = self.release {
            unsafe { rel(self as *mut ArrowArray) };
        }
    }
}

impl ArrowSchema {
    pub fn empty() -> Self {
        Self {
            format: ptr::null(),
            name: ptr::null(),
            metadata: ptr::null(),
            flags: 0,
            n_children: 0,
            children: ptr::null_mut(),
            dictionary: ptr::null_mut(),
            release: None,
            private_data: ptr::null_mut(),
        }
    }

    pub fn new_primitive(format_str: &str, name: Option<&str>, nullable: bool) -> Result<Self> {
        let c_fmt = CString::new(format_str)
            .map_err(|e| HgbError::InvalidInput(format!("Invalid format CString: {}", e)))?;
        let c_name = match name {
            Some(n) => Some(
                CString::new(n)
                    .map_err(|e| HgbError::InvalidInput(format!("Invalid name CString: {}", e)))?,
            ),
            None => None,
        };
        let fmt_ptr = c_fmt.as_ptr();
        let name_ptr = c_name.as_ref().map_or(ptr::null(), |s| s.as_ptr());
        let pdata = Box::new(SchemaPrivateData {
            _format: c_fmt,
            _name: c_name,
            _metadata: None,
            _child_ptrs: Vec::new(),
        });
        Ok(Self {
            format: fmt_ptr,
            name: name_ptr,
            metadata: ptr::null(),
            flags: if nullable { ARROW_FLAG_NULLABLE } else { 0 },
            n_children: 0,
            children: ptr::null_mut(),
            dictionary: ptr::null_mut(),
            release: Some(release_rust_arrow_schema),
            private_data: Box::into_raw(pdata) as *mut c_void,
        })
    }

    pub fn new_fixed_size_list(
        name: Option<&str>,
        list_size: i32,
        child: ArrowSchema,
        nullable: bool,
    ) -> Result<Self> {
        if list_size <= 0 {
            return Err(HgbError::InvalidInput("list_size must be > 0".into()));
        }
        let c_fmt = CString::new(format!("+w:{}", list_size))
            .map_err(|e| HgbError::InvalidInput(format!("Invalid format: {}", e)))?;
        let c_name = match name {
            Some(n) => Some(
                CString::new(n)
                    .map_err(|e| HgbError::InvalidInput(format!("Invalid name: {}", e)))?,
            ),
            None => None,
        };
        let fmt_ptr = c_fmt.as_ptr();
        let name_ptr = c_name.as_ref().map_or(ptr::null(), |s| s.as_ptr());

        let child_box = Box::into_raw(Box::new(child));
        let mut child_ptrs = vec![child_box];
        let children_ptr = child_ptrs.as_mut_ptr();
        let pdata = Box::new(SchemaPrivateData {
            _format: c_fmt,
            _name: c_name,
            _metadata: None,
            _child_ptrs: child_ptrs,
        });
        Ok(Self {
            format: fmt_ptr,
            name: name_ptr,
            metadata: ptr::null(),
            flags: if nullable { ARROW_FLAG_NULLABLE } else { 0 },
            n_children: 1,
            children: children_ptr,
            dictionary: ptr::null_mut(),
            release: Some(release_rust_arrow_schema),
            private_data: Box::into_raw(pdata) as *mut c_void,
        })
    }

    pub fn format_str(&self) -> Option<&str> {
        if self.format.is_null() {
            return None;
        }
        unsafe { std::ffi::CStr::from_ptr(self.format).to_str().ok() }
    }
}

impl ArrowArray {
    pub fn empty() -> Self {
        Self {
            length: 0,
            null_count: 0,
            offset: 0,
            n_buffers: 0,
            n_children: 0,
            buffers: ptr::null_mut(),
            children: ptr::null_mut(),
            dictionary: ptr::null_mut(),
            release: None,
            private_data: ptr::null_mut(),
        }
    }

    pub fn from_f32_vec(values: Vec<f32>, offset: i64) -> Self {
        let len = (values.len() as i64 - offset).max(0);
        let data_ptr = if values.is_empty() {
            ptr::null()
        } else {
            values.as_ptr() as *const c_void
        };
        let mut buf_ptrs = vec![ptr::null(), data_ptr];
        let bufs_raw = buf_ptrs.as_mut_ptr();
        let pdata = Box::new(ArrayPrivateData {
            _buffers_f32: Some(values),
            _buffers_i8: None,
            _buffers_u8: None,
            _buffer_ptrs: buf_ptrs,
            _child_ptrs: Vec::new(),
            _mmap_pin: None,
        });
        Self {
            length: len,
            null_count: 0,
            offset,
            n_buffers: 2,
            n_children: 0,
            buffers: bufs_raw,
            children: ptr::null_mut(),
            dictionary: ptr::null_mut(),
            release: Some(release_rust_arrow_array),
            private_data: Box::into_raw(pdata) as *mut c_void,
        }
    }

    pub fn from_i8_vec(values: Vec<i8>, offset: i64) -> Self {
        let len = (values.len() as i64 - offset).max(0);
        let data_ptr = if values.is_empty() {
            ptr::null()
        } else {
            values.as_ptr() as *const c_void
        };
        let mut buf_ptrs = vec![ptr::null(), data_ptr];
        let bufs_raw = buf_ptrs.as_mut_ptr();
        let pdata = Box::new(ArrayPrivateData {
            _buffers_f32: None,
            _buffers_i8: Some(values),
            _buffers_u8: None,
            _buffer_ptrs: buf_ptrs,
            _child_ptrs: Vec::new(),
            _mmap_pin: None,
        });
        Self {
            length: len,
            null_count: 0,
            offset,
            n_buffers: 2,
            n_children: 0,
            buffers: bufs_raw,
            children: ptr::null_mut(),
            dictionary: ptr::null_mut(),
            release: Some(release_rust_arrow_array),
            private_data: Box::into_raw(pdata) as *mut c_void,
        }
    }

    pub fn from_u8_vec(values: Vec<u8>, offset: i64) -> Self {
        let len = (values.len() as i64 - offset).max(0);
        let data_ptr = if values.is_empty() {
            ptr::null()
        } else {
            values.as_ptr() as *const c_void
        };
        let mut buf_ptrs = vec![ptr::null(), data_ptr];
        let bufs_raw = buf_ptrs.as_mut_ptr();
        let pdata = Box::new(ArrayPrivateData {
            _buffers_f32: None,
            _buffers_i8: None,
            _buffers_u8: Some(values),
            _buffer_ptrs: buf_ptrs,
            _child_ptrs: Vec::new(),
            _mmap_pin: None,
        });
        Self {
            length: len,
            null_count: 0,
            offset,
            n_buffers: 2,
            n_children: 0,
            buffers: bufs_raw,
            children: ptr::null_mut(),
            dictionary: ptr::null_mut(),
            release: Some(release_rust_arrow_array),
            private_data: Box::into_raw(pdata) as *mut c_void,
        }
    }

    pub fn from_fixed_size_list_child(num_rows: i64, child: ArrowArray, parent_offset: i64) -> Self {
        let child_box = Box::into_raw(Box::new(child));
        let mut buf_ptrs = vec![ptr::null()];
        let bufs_raw = buf_ptrs.as_mut_ptr();
        let mut child_ptrs = vec![child_box];
        let children_raw = child_ptrs.as_mut_ptr();
        let pdata = Box::new(ArrayPrivateData {
            _buffers_f32: None,
            _buffers_i8: None,
            _buffers_u8: None,
            _buffer_ptrs: buf_ptrs,
            _child_ptrs: child_ptrs,
            _mmap_pin: None,
        });
        Self {
            length: num_rows,
            null_count: 0,
            offset: parent_offset,
            n_buffers: 1,
            n_children: 1,
            buffers: bufs_raw,
            children: children_raw,
            dictionary: ptr::null_mut(),
            release: Some(release_rust_arrow_array),
            private_data: Box::into_raw(pdata) as *mut c_void,
        }
    }

    /// Exports a zero-copy `ArrowArray` pointing directly into an `Arc<MmapMut>` region.
    pub fn borrow_mmap_primitive(
        mmap: Arc<MmapMut>,
        length: i64,
        validity_addr: usize,
        data_addr: usize,
        null_count: i64,
    ) -> Self {
        let mut buf_ptrs = vec![validity_addr as *const c_void, data_addr as *const c_void];
        let bufs_raw = buf_ptrs.as_mut_ptr();
        let pdata = Box::new(ArrayPrivateData {
            _buffers_f32: None,
            _buffers_i8: None,
            _buffers_u8: None,
            _buffer_ptrs: buf_ptrs,
            _child_ptrs: Vec::new(),
            _mmap_pin: Some(mmap),
        });
        Self {
            length,
            null_count,
            offset: 0,
            n_buffers: 2,
            n_children: 0,
            buffers: bufs_raw,
            children: ptr::null_mut(),
            dictionary: ptr::null_mut(),
            release: Some(release_rust_arrow_array),
            private_data: Box::into_raw(pdata) as *mut c_void,
        }
    }

    pub fn borrow_mmap_fixed_size_list(
        mmap: Arc<MmapMut>,
        num_rows: i64,
        dim: i32,
        parent_validity_addr: usize,
        child_validity_addr: usize,
        child_data_addr: usize,
        null_count: i64,
    ) -> Self {
        let child = Self::borrow_mmap_primitive(
            Arc::clone(&mmap),
            num_rows * (dim as i64),
            child_validity_addr,
            child_data_addr,
            0,
        );
        let child_box = Box::into_raw(Box::new(child));
        let mut buf_ptrs = vec![parent_validity_addr as *const c_void];
        let bufs_raw = buf_ptrs.as_mut_ptr();
        let mut child_ptrs = vec![child_box];
        let children_raw = child_ptrs.as_mut_ptr();
        let pdata = Box::new(ArrayPrivateData {
            _buffers_f32: None,
            _buffers_i8: None,
            _buffers_u8: None,
            _buffer_ptrs: buf_ptrs,
            _child_ptrs: child_ptrs,
            _mmap_pin: Some(mmap),
        });
        Self {
            length: num_rows,
            null_count,
            offset: 0,
            n_buffers: 1,
            n_children: 1,
            buffers: bufs_raw,
            children: children_raw,
            dictionary: ptr::null_mut(),
            release: Some(release_rust_arrow_array),
            private_data: Box::into_raw(pdata) as *mut c_void,
        }
    }

    pub fn is_released(&self) -> bool {
        self.release.is_none()
    }
}

// ============================================================================
// 3. FLATBUFFERS BINARY BUILDER, VERIFIER & ZERO-COPY TABLE READER
// ============================================================================

/// Pure-Rust FlatBuffers binary encoder emitting back-to-front vtable/table graphs
/// bit-identical to Google FlatBuffers (`flatc`) and Python `FlatBufferBuilder`.
#[derive(Debug, Clone)]
pub struct FlatBufferBuilder {
    buf: Vec<u8>,
    space: usize,
    min_align: usize,
    nested: bool,
    table_end: usize,
    slots: Vec<(usize, usize)>, // (field_id, head_offset_from_end)
}

impl FlatBufferBuilder {
    pub fn with_capacity(initial_size: usize) -> Self {
        let sz = initial_size.max(64);
        Self {
            buf: vec![0u8; sz],
            space: sz,
            min_align: 1,
            nested: false,
            table_end: 0,
            slots: Vec::new(),
        }
    }

    #[inline]
    fn head(&self) -> usize {
        self.buf.len() - self.space
    }

    fn grow(&mut self, min_extra: usize) {
        let old_len = self.buf.len();
        let new_len = (old_len * 2).max(old_len + min_extra + 64);
        let shift = new_len - old_len;
        let mut next = vec![0u8; new_len];
        next[shift + self.space..].copy_from_slice(&self.buf[self.space..]);
        self.buf = next;
        self.space += shift;
    }

    fn prep(&mut self, size: usize, additional_bytes: usize) {
        if size > self.min_align {
            self.min_align = size;
        }
        let align_size = ((!(self.buf.len() - self.space + additional_bytes)).wrapping_add(1))
            & (size - 1);
        while self.space < align_size + size + additional_bytes {
            self.grow(align_size + size + additional_bytes);
        }
        for _ in 0..align_size {
            self.space -= 1;
            self.buf[self.space] = 0;
        }
    }

    fn place_bytes(&mut self, raw: &[u8]) {
        self.space -= raw.len();
        self.buf[self.space..self.space + raw.len()].copy_from_slice(raw);
    }

    fn place_u8(&mut self, v: u8) {
        self.space -= 1;
        self.buf[self.space] = v;
    }

    fn place_u16(&mut self, v: u16) {
        self.place_bytes(&v.to_le_bytes());
    }

    fn place_i16(&mut self, v: i16) {
        self.place_bytes(&v.to_le_bytes());
    }

    fn place_u32(&mut self, v: u32) {
        self.place_bytes(&v.to_le_bytes());
    }

    fn place_i32(&mut self, v: i32) {
        self.place_bytes(&v.to_le_bytes());
    }

    fn place_u64(&mut self, v: u64) {
        self.place_bytes(&v.to_le_bytes());
    }

    fn place_i64(&mut self, v: i64) {
        self.place_bytes(&v.to_le_bytes());
    }

    fn place_offset(&mut self, target_head: usize) {
        let rel = (self.head() + 4) - target_head;
        self.place_u32(rel as u32);
    }

    pub fn create_string(&mut self, s: &str) -> Result<usize> {
        if self.nested {
            return Err(HgbError::InvalidInput("Cannot serialize nested object while building table".into()));
        }
        let raw = s.as_bytes();
        self.prep(4, raw.len() + 1);
        self.place_u8(0);
        self.place_bytes(raw);
        self.place_u32(raw.len() as u32);
        Ok(self.head())
    }

    pub fn create_f32_vector(&mut self, values: &[f32]) -> Result<usize> {
        if self.nested {
            return Err(HgbError::InvalidInput("Nested vector inside active table".into()));
        }
        self.prep(4, values.len() * 4);
        for &v in values.iter().rev() {
            self.place_bytes(&v.to_le_bytes());
        }
        self.place_u32(values.len() as u32);
        Ok(self.head())
    }

    pub fn create_i8_vector(&mut self, values: &[i8]) -> Result<usize> {
        if self.nested {
            return Err(HgbError::InvalidInput("Nested vector inside active table".into()));
        }
        self.prep(4, values.len());
        for &v in values.iter().rev() {
            self.place_u8(v as u8);
        }
        self.place_u32(values.len() as u32);
        Ok(self.head())
    }

    pub fn create_offset_vector(&mut self, offsets: &[usize]) -> Result<usize> {
        if self.nested {
            return Err(HgbError::InvalidInput("Nested offset vector inside active table".into()));
        }
        self.prep(4, offsets.len() * 4);
        for &target in offsets.iter().rev() {
            self.prep(4, 0);
            self.place_offset(target);
        }
        self.place_u32(offsets.len() as u32);
        Ok(self.head())
    }

    pub fn create_struct_vector(&mut self, structs: &[[u8; 16]], elem_align: usize) -> Result<usize> {
        if self.nested {
            return Err(HgbError::InvalidInput("Nested struct vector inside active table".into()));
        }
        self.prep(4.max(elem_align), structs.len() * 16);
        for st in structs.iter().rev() {
            self.place_bytes(st);
        }
        self.place_u32(structs.len() as u32);
        Ok(self.head())
    }

    pub fn start_table(&mut self, num_fields: usize) -> Result<()> {
        if self.nested {
            return Err(HgbError::InvalidInput("Already building FlatBuffers table".into()));
        }
        self.nested = true;
        self.table_end = self.head();
        self.slots = vec![(0, 0); num_fields];
        Ok(())
    }

    pub fn add_u8(&mut self, fid: usize, val: u8, default: u8) {
        if val != default {
            self.prep(1, 0);
            self.place_u8(val);
            self.slots[fid] = (fid, self.head());
        }
    }

    pub fn add_u16(&mut self, fid: usize, val: u16, default: u16) {
        if val != default {
            self.prep(2, 0);
            self.place_u16(val);
            self.slots[fid] = (fid, self.head());
        }
    }

    pub fn add_i16(&mut self, fid: usize, val: i16, default: i16) {
        if val != default {
            self.prep(2, 0);
            self.place_i16(val);
            self.slots[fid] = (fid, self.head());
        }
    }

    pub fn add_u32(&mut self, fid: usize, val: u32, default: u32) {
        if val != default {
            self.prep(4, 0);
            self.place_u32(val);
            self.slots[fid] = (fid, self.head());
        }
    }

    pub fn add_i32(&mut self, fid: usize, val: i32, default: i32) {
        if val != default {
            self.prep(4, 0);
            self.place_i32(val);
            self.slots[fid] = (fid, self.head());
        }
    }

    pub fn add_u64(&mut self, fid: usize, val: u64, default: u64) {
        if val != default {
            self.prep(8, 0);
            self.place_u64(val);
            self.slots[fid] = (fid, self.head());
        }
    }

    pub fn add_i64(&mut self, fid: usize, val: i64, default: i64) {
        if val != default {
            self.prep(8, 0);
            self.place_i64(val);
            self.slots[fid] = (fid, self.head());
        }
    }

    pub fn add_offset(&mut self, fid: usize, target_head: usize) {
        self.prep(4, 0);
        self.place_offset(target_head);
        self.slots[fid] = (fid, self.head());
    }

    pub fn end_table(&mut self) -> Result<usize> {
        if !self.nested {
            return Err(HgbError::InvalidInput("end_table called without start_table".into()));
        }
        self.prep(4, 0);
        self.place_i32(0); // placeholder soffset
        let table_head = self.head();

        let mut last_non_zero = 0usize;
        for (i, &(_, off)) in self.slots.iter().enumerate() {
            if off != 0 {
                last_non_zero = i + 1;
            }
        }
        let table_len = table_head - self.table_end;
        let mut field_rels = vec![0u16; last_non_zero];
        for (i, rel_slot) in field_rels.iter_mut().enumerate() {
            let slot_head = self.slots[i].1;
            if slot_head != 0 {
                *rel_slot = (table_head - slot_head) as u16;
            }
        }

        self.prep(2, (2 + last_non_zero) * 2);
        for &rel in field_rels.iter().rev() {
            self.place_u16(rel);
        }
        self.place_u16(table_len as u16);
        let vtable_len = (4 + 2 * last_non_zero) as u16;
        self.place_u16(vtable_len);
        let vtable_head = self.head();
        let soffset = (vtable_head as i32) - (table_head as i32);
        let pos = self.buf.len() - table_head;
        self.buf[pos..pos + 4].copy_from_slice(&soffset.to_le_bytes());

        self.nested = false;
        self.slots.clear();
        Ok(table_head)
    }

    pub fn finish(&mut self, root_table: usize, file_identifier: Option<[u8; 4]>) -> Vec<u8> {
        if let Some(id) = file_identifier {
            self.prep(self.min_align.max(4), 8);
            self.place_bytes(&id);
        } else {
            self.prep(self.min_align.max(4), 4);
        }
        self.place_offset(root_table);
        self.buf[self.space..].to_vec()
    }
}

/// Zero-copy verified reader over any FlatBuffers table bytes/mmap.
#[derive(Debug, Clone, Copy)]
pub struct HgbFlatBufferTable<'a> {
    buf: &'a [u8],
    table_pos: usize,
    vtable_pos: usize,
    vtable_len: usize,
    table_len: usize,
}

impl<'a> HgbFlatBufferTable<'a> {
    pub fn verify_root(buf: &'a [u8], expected_id: Option<[u8; 4]>) -> Result<Self> {
        let min_len = if expected_id.is_some() { 12 } else { 8 };
        if buf.len() < min_len {
            return Err(HgbError::InvalidInput(format!(
                "FlatBuffer too short: {} < {}",
                buf.len(),
                min_len
            )));
        }
        if let Some(exp) = expected_id {
            if buf[4..8] != exp {
                return Err(HgbError::InvalidInput(format!(
                    "FlatBuffer file identifier mismatch: expected {:?}, got {:?}",
                    exp,
                    &buf[4..8]
                )));
            }
        }
        let root_off = read_u32_le(buf, 0)? as usize;
        let min_root = if expected_id.is_some() { 8 } else { 4 };
        if root_off < min_root || root_off + 4 > buf.len() || (root_off & 3) != 0 {
            return Err(HgbError::InvalidInput(format!(
                "Invalid FlatBuffer root_off={} (buf_len={})",
                root_off,
                buf.len()
            )));
        }
        Self::verify_table_at(buf, root_off)
    }

    pub fn verify_table_at(buf: &'a [u8], table_pos: usize) -> Result<Self> {
        if table_pos < 4 || table_pos + 4 > buf.len() || (table_pos & 3) != 0 {
            return Err(HgbError::InvalidInput(format!(
                "Invalid table position {} (len={})",
                table_pos,
                buf.len()
            )));
        }
        let soff = read_i32_le(buf, table_pos)? as i64;
        if soff == 0 {
            return Err(HgbError::InvalidInput("FlatBuffer vtable soffset is 0".into()));
        }
        let vtable_pos_i = (table_pos as i64) - soff;
        if vtable_pos_i < 4 || vtable_pos_i + 4 > (buf.len() as i64) || (vtable_pos_i & 1) != 0 {
            return Err(HgbError::InvalidInput(format!(
                "VTable out of bounds/misaligned: {}",
                vtable_pos_i
            )));
        }
        let vtable_pos = vtable_pos_i as usize;
        let vtable_len = read_u16_le(buf, vtable_pos)? as usize;
        let table_len = read_u16_le(buf, vtable_pos + 2)? as usize;
        if vtable_len < 4 || (vtable_len & 1) != 0 || vtable_pos + vtable_len > buf.len() {
            return Err(HgbError::InvalidInput(format!(
                "Invalid vtable_len={} at {}",
                vtable_len, vtable_pos
            )));
        }
        if table_len < 4 || table_pos + table_len > buf.len() {
            return Err(HgbError::InvalidInput(format!(
                "Invalid table_len={} at {}",
                table_len, table_pos
            )));
        }
        // VTable must NOT overlap table body
        if !(vtable_pos + vtable_len <= table_pos || vtable_pos >= table_pos + table_len) {
            return Err(HgbError::InvalidInput(format!(
                "VTable [{}..{}) overlaps table [{}..{})",
                vtable_pos,
                vtable_pos + vtable_len,
                table_pos,
                table_pos + table_len
            )));
        }
        let mut slot = 4;
        while slot < vtable_len {
            let f_off = read_u16_le(buf, vtable_pos + slot)? as usize;
            if f_off != 0 && (f_off < 4 || f_off >= table_len) {
                return Err(HgbError::InvalidInput(format!(
                    "VTable slot f_off={} out of [4..{})",
                    f_off, table_len
                )));
            }
            slot += 2;
        }
        Ok(Self {
            buf,
            table_pos,
            vtable_pos,
            vtable_len,
            table_len,
        })
    }

    fn verified_field_pos(&self, fid: usize, size: usize, align: usize) -> Result<Option<usize>> {
        let slot = 4 + 2 * fid;
        if slot >= self.vtable_len {
            return Ok(None);
        }
        let f_off = read_u16_le(self.buf, self.vtable_pos + slot)? as usize;
        if f_off == 0 {
            return Ok(None);
        }
        if f_off < 4 || f_off + size > self.table_len {
            return Err(HgbError::InvalidInput(format!(
                "Field {} offset {} size {} exceeds table_len {}",
                fid, f_off, size, self.table_len
            )));
        }
        let pos = self.table_pos + f_off;
        if (pos % align) != 0 {
            return Err(HgbError::InvalidInput(format!(
                "Field {} misaligned at {} (align={})",
                fid, pos, align
            )));
        }
        Ok(Some(pos))
    }

    pub fn get_u8(&self, fid: usize, default: u8) -> Result<u8> {
        Ok(match self.verified_field_pos(fid, 1, 1)? {
            Some(p) => self.buf[p],
            None => default,
        })
    }

    pub fn get_u16(&self, fid: usize, default: u16) -> Result<u16> {
        Ok(match self.verified_field_pos(fid, 2, 2)? {
            Some(p) => read_u16_le(self.buf, p)?,
            None => default,
        })
    }

    pub fn get_i16(&self, fid: usize, default: i16) -> Result<i16> {
        Ok(match self.verified_field_pos(fid, 2, 2)? {
            Some(p) => read_i16_le(self.buf, p)?,
            None => default,
        })
    }

    pub fn get_u32(&self, fid: usize, default: u32) -> Result<u32> {
        Ok(match self.verified_field_pos(fid, 4, 4)? {
            Some(p) => read_u32_le(self.buf, p)?,
            None => default,
        })
    }

    pub fn get_i32(&self, fid: usize, default: i32) -> Result<i32> {
        Ok(match self.verified_field_pos(fid, 4, 4)? {
            Some(p) => read_i32_le(self.buf, p)?,
            None => default,
        })
    }

    pub fn get_u64(&self, fid: usize, default: u64) -> Result<u64> {
        Ok(match self.verified_field_pos(fid, 8, 8)? {
            Some(p) => read_u64_le(self.buf, p)?,
            None => default,
        })
    }

    pub fn get_i64(&self, fid: usize, default: i64) -> Result<i64> {
        Ok(match self.verified_field_pos(fid, 8, 8)? {
            Some(p) => read_i64_le(self.buf, p)?,
            None => default,
        })
    }

    pub fn get_str(&self, fid: usize) -> Result<&'a str> {
        let Some(pos) = self.verified_field_pos(fid, 4, 4)? else {
            return Ok("");
        };
        let rel = read_u32_le(self.buf, pos)? as usize;
        if rel < 4 {
            return Err(HgbError::InvalidInput(format!("String field {} rel < 4", fid)));
        }
        let s_pos = pos + rel;
        if s_pos + 4 > self.buf.len() || (s_pos & 3) != 0 {
            return Err(HgbError::InvalidInput(format!("String header OOB at {}", s_pos)));
        }
        let slen = read_u32_le(self.buf, s_pos)? as usize;
        let end = s_pos
            .checked_add(4 + slen + 1)
            .ok_or_else(|| HgbError::InvalidInput("String overflow".into()))?;
        if end > self.buf.len() {
            return Err(HgbError::InvalidInput(format!(
                "String truncated: {} > {}",
                end,
                self.buf.len()
            )));
        }
        if self.buf[s_pos + 4 + slen] != 0 {
            return Err(HgbError::InvalidInput("FlatBuffer string missing trailing NUL".into()));
        }
        std::str::from_utf8(&self.buf[s_pos + 4..s_pos + 4 + slen])
            .map_err(|e| HgbError::InvalidInput(format!("Invalid UTF-8 in string field {}: {}", fid, e)))
    }

    pub fn get_table(&self, fid: usize) -> Result<Option<Self>> {
        let Some(pos) = self.verified_field_pos(fid, 4, 4)? else {
            return Ok(None);
        };
        let rel = read_u32_le(self.buf, pos)? as usize;
        if rel < 4 {
            return Err(HgbError::InvalidInput(format!("Table field {} rel < 4", fid)));
        }
        Ok(Some(Self::verify_table_at(self.buf, pos + rel)?))
    }

    pub fn get_offset_vector_tables(&self, fid: usize) -> Result<Vec<Self>> {
        let Some(pos) = self.verified_field_pos(fid, 4, 4)? else {
            return Ok(Vec::new());
        };
        let rel = read_u32_le(self.buf, pos)? as usize;
        if rel < 4 {
            return Err(HgbError::InvalidInput(format!("Vector field {} rel < 4", fid)));
        }
        let v_pos = pos + rel;
        if v_pos + 4 > self.buf.len() || (v_pos & 3) != 0 {
            return Err(HgbError::InvalidInput("Offset vector header OOB".into()));
        }
        let count = read_u32_le(self.buf, v_pos)? as usize;
        let end = v_pos + 4 + count * 4;
        if end > self.buf.len() {
            return Err(HgbError::InvalidInput("Offset vector truncated".into()));
        }
        let mut out = Vec::with_capacity(count);
        for i in 0..count {
            let elem_pos = v_pos + 4 + i * 4;
            let elem_rel = read_u32_le(self.buf, elem_pos)? as usize;
            if elem_rel < 4 {
                return Err(HgbError::InvalidInput("Vector table element rel < 4".into()));
            }
            out.push(Self::verify_table_at(self.buf, elem_pos + elem_rel)?);
        }
        Ok(out)
    }

    pub fn get_struct_vector_raw(&self, fid: usize, struct_size: usize, align: usize) -> Result<&'a [u8]> {
        let Some(pos) = self.verified_field_pos(fid, 4, 4)? else {
            return Ok(&[]);
        };
        let rel = read_u32_le(self.buf, pos)? as usize;
        if rel < 4 {
            return Err(HgbError::InvalidInput(format!("Struct vector field {} rel < 4", fid)));
        }
        let v_pos = pos + rel;
        if v_pos + 4 > self.buf.len() || (v_pos & 3) != 0 {
            return Err(HgbError::InvalidInput("Struct vector header OOB".into()));
        }
        let count = read_u32_le(self.buf, v_pos)? as usize;
        let data_start = v_pos + 4;
        if count > 0 && (data_start % align) != 0 {
            return Err(HgbError::InvalidInput("Struct vector payload misaligned".into()));
        }
        let data_end = data_start + count * struct_size;
        if data_end > self.buf.len() {
            return Err(HgbError::InvalidInput("Struct vector payload truncated".into()));
        }
        Ok(&self.buf[data_start..data_end])
    }

    pub fn get_f32_vector_zero_copy(&self, fid: usize) -> Result<Cow<'a, [f32]>> {
        let raw = self.get_struct_vector_raw(fid, 4, 4)?;
        if raw.is_empty() {
            return Ok(Cow::Borrowed(&[]));
        }
        let count = raw.len() / 4;
        if (raw.as_ptr() as usize) % 4 == 0 {
            let slice = unsafe { std::slice::from_raw_parts(raw.as_ptr() as *const f32, count) };
            Ok(Cow::Borrowed(slice))
        } else {
            let mut out = Vec::with_capacity(count);
            for c in raw.chunks_exact(4) {
                out.push(f32::from_le_bytes([c[0], c[1], c[2], c[3]]));
            }
            Ok(Cow::Owned(out))
        }
    }

    pub fn get_i8_vector(&self, fid: usize) -> Result<&'a [i8]> {
        let raw = self.get_struct_vector_raw(fid, 1, 1)?;
        Ok(unsafe { std::slice::from_raw_parts(raw.as_ptr() as *const i8, raw.len()) })
    }
}

// ============================================================================
// 4. HGBF DOMAIN FLATBUFFER ENVELOPES & NEGATIVE SOFFSET SUPPORT
// ============================================================================

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AstVectorEnvelope {
    pub symbol_name: String,
    pub file_path: String,
    pub dim: u32,
    pub num_vectors: u32,
    pub vectors: Vec<f32>,
    pub flags: u32,
    pub timestamp_ns: u64,
    pub frame_kind: u16,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TensorWeightFrame {
    pub layer_name: String,
    pub rows: u32,
    pub cols: u32,
    pub weights_i8: Vec<i8>,
    pub scales_f32: Vec<f32>,
    pub checksum: u64,
    pub quant_mode: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TelemetryFrame {
    pub span_name: String,
    pub trace_id_hi: u64,
    pub trace_id_lo: u64,
    pub timestamp_ns: u64,
    pub metrics_f32: Vec<f32>,
    pub status_code: i32,
    pub service_name: String,
}

pub fn build_ast_vector_envelope(env: &AstVectorEnvelope) -> Result<Vec<u8>> {
    let mut fbb = FlatBufferBuilder::with_capacity(256 + env.vectors.len() * 4);
    let sym_off = fbb.create_string(&env.symbol_name)?;
    let path_off = fbb.create_string(&env.file_path)?;
    let vec_off = fbb.create_f32_vector(&env.vectors)?;
    fbb.start_table(8)?;
    fbb.add_offset(0, sym_off);
    fbb.add_offset(1, path_off);
    fbb.add_u32(2, env.dim, 0);
    fbb.add_u32(3, env.num_vectors, 0);
    fbb.add_offset(4, vec_off);
    fbb.add_u32(5, env.flags, 0);
    fbb.add_u64(6, env.timestamp_ns, 0);
    fbb.add_u16(7, env.frame_kind, 0);
    let root = fbb.end_table()?;
    Ok(fbb.finish(root, Some(HGB_FLATBUF_FILE_IDENTIFIER)))
}

/// Emits a valid `"HGBF"` FlatBuffer whose vtable sits AFTER the table (`soffset < 0`).
pub fn build_ast_vector_envelope_negative_soffset(env: &AstVectorEnvelope) -> Result<Vec<u8>> {
    let mut buf = build_ast_vector_envelope(env)?;
    let root_off = read_u32_le(&buf, 0)? as usize;
    let soff = read_i32_le(&buf, root_off)? as i64;
    let vt_pos = ((root_off as i64) - soff) as usize;
    let vt_len = read_u16_le(&buf, vt_pos)? as usize;
    let vt_bytes = buf[vt_pos..vt_pos + vt_len].to_vec();
    for b in &mut buf[vt_pos..vt_pos + vt_len] {
        *b = 0;
    }
    if buf.len() % 2 != 0 {
        buf.push(0);
    }
    let new_vt_pos = buf.len();
    buf.extend_from_slice(&vt_bytes);
    let new_soff = (root_off as i32) - (new_vt_pos as i32);
    buf[root_off..root_off + 4].copy_from_slice(&new_soff.to_le_bytes());
    Ok(buf)
}

pub fn verify_and_read_ast_vector_envelope(buf: &[u8]) -> Result<(AstVectorEnvelope, Cow<'_, [f32]>)> {
    let tbl = HgbFlatBufferTable::verify_root(buf, Some(HGB_FLATBUF_FILE_IDENTIFIER))?;
    let symbol_name = tbl.get_str(0)?.to_string();
    let file_path = tbl.get_str(1)?.to_string();
    let dim = tbl.get_u32(2, 0)?;
    let num_vectors = tbl.get_u32(3, 0)?;
    let vec_cow = tbl.get_f32_vector_zero_copy(4)?;
    let flags = tbl.get_u32(5, 0)?;
    let timestamp_ns = tbl.get_u64(6, 0)?;
    let frame_kind = tbl.get_u16(7, HGB_FRAME_KIND_AST_VECTOR)?;
    let env = AstVectorEnvelope {
        symbol_name,
        file_path,
        dim,
        num_vectors,
        vectors: vec_cow.to_vec(),
        flags,
        timestamp_ns,
        frame_kind,
    };
    Ok((env, vec_cow))
}

pub fn build_tensor_weight_frame(frame: &TensorWeightFrame) -> Result<Vec<u8>> {
    let mut fbb =
        FlatBufferBuilder::with_capacity(256 + frame.weights_i8.len() + frame.scales_f32.len() * 4);
    let layer_off = fbb.create_string(&frame.layer_name)?;
    let w_off = fbb.create_i8_vector(&frame.weights_i8)?;
    let s_off = fbb.create_f32_vector(&frame.scales_f32)?;
    fbb.start_table(7)?;
    fbb.add_offset(0, layer_off);
    fbb.add_u32(1, frame.rows, 0);
    fbb.add_u32(2, frame.cols, 0);
    fbb.add_offset(3, w_off);
    fbb.add_offset(4, s_off);
    fbb.add_u64(5, frame.checksum, 0);
    fbb.add_u32(6, frame.quant_mode, 0);
    let root = fbb.end_table()?;
    Ok(fbb.finish(root, Some(HGB_FLATBUF_FILE_IDENTIFIER)))
}

pub fn verify_and_read_tensor_weight_frame(buf: &[u8]) -> Result<TensorWeightFrame> {
    let tbl = HgbFlatBufferTable::verify_root(buf, Some(HGB_FLATBUF_FILE_IDENTIFIER))?;
    Ok(TensorWeightFrame {
        layer_name: tbl.get_str(0)?.to_string(),
        rows: tbl.get_u32(1, 0)?,
        cols: tbl.get_u32(2, 0)?,
        weights_i8: tbl.get_i8_vector(3)?.to_vec(),
        scales_f32: tbl.get_f32_vector_zero_copy(4)?.into_owned(),
        checksum: tbl.get_u64(5, 0)?,
        quant_mode: tbl.get_u32(6, 1)?,
    })
}

pub fn build_telemetry_frame(frame: &TelemetryFrame) -> Result<Vec<u8>> {
    let mut fbb = FlatBufferBuilder::with_capacity(256 + frame.metrics_f32.len() * 4);
    let span_off = fbb.create_string(&frame.span_name)?;
    let vec_off = fbb.create_f32_vector(&frame.metrics_f32)?;
    let svc_off = fbb.create_string(&frame.service_name)?;
    fbb.start_table(7)?;
    fbb.add_offset(0, span_off);
    fbb.add_u64(1, frame.trace_id_hi, 0);
    fbb.add_u64(2, frame.trace_id_lo, 0);
    fbb.add_u64(3, frame.timestamp_ns, 0);
    fbb.add_offset(4, vec_off);
    fbb.add_i32(5, frame.status_code, 0);
    fbb.add_offset(6, svc_off);
    let root = fbb.end_table()?;
    Ok(fbb.finish(root, Some(HGB_FLATBUF_FILE_IDENTIFIER)))
}

pub fn verify_and_read_telemetry_frame(buf: &[u8]) -> Result<TelemetryFrame> {
    let tbl = HgbFlatBufferTable::verify_root(buf, Some(HGB_FLATBUF_FILE_IDENTIFIER))?;
    Ok(TelemetryFrame {
        span_name: tbl.get_str(0)?.to_string(),
        trace_id_hi: tbl.get_u64(1, 0)?,
        trace_id_lo: tbl.get_u64(2, 0)?,
        timestamp_ns: tbl.get_u64(3, 0)?,
        metrics_f32: tbl.get_f32_vector_zero_copy(4)?.into_owned(),
        status_code: tbl.get_i32(5, 0)?,
        service_name: tbl.get_str(6)?.to_string(),
    })
}

// ============================================================================
// 5. APACHE ARROW IPC ENCAPSULATED STREAM FRAMING
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ArrowIpcFieldKind {
    F32,
    I8,
    U32,
    Utf8,
    FixedSizeListF32(i32),
    FixedSizeListI8(i32),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArrowIpcFieldSpec {
    pub name: String,
    pub kind: ArrowIpcFieldKind,
    pub nullable: bool,
}

impl ArrowIpcFieldSpec {
    pub fn new(name: impl Into<String>, kind: ArrowIpcFieldKind, nullable: bool) -> Self {
        Self {
            name: name.into(),
            kind,
            nullable,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum ArrowIpcColumnData<'a> {
    F32(&'a [f32]),
    I8(&'a [i8]),
    U32(&'a [u32]),
    Utf8(&'a [&'a str]),
    FixedSizeListF32(&'a [f32]),
    FixedSizeListI8(&'a [i8]),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArrowIpcFieldNode {
    pub length: i64,
    pub null_count: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArrowIpcBufferSlice {
    pub offset: i64,
    pub length: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedArrowIpcBatch {
    pub num_rows: i64,
    pub fields: Vec<ArrowIpcFieldSpec>,
    pub nodes: Vec<ArrowIpcFieldNode>,
    pub buffers: Vec<ArrowIpcBufferSlice>,
    pub body_offset: usize,
    pub body_length: usize,
}

fn build_arrow_field_fb(fbb: &mut FlatBufferBuilder, spec: &ArrowIpcFieldSpec) -> Result<usize> {
    let (t_type, t_off, children_vec) = match spec.kind {
        ArrowIpcFieldKind::F32 => {
            fbb.start_table(1)?;
            fbb.add_i16(0, ARROW_PRECISION_SINGLE, 0);
            (ARROW_TYPE_FLOATING_POINT, fbb.end_table()?, None)
        }
        ArrowIpcFieldKind::I8 => {
            fbb.start_table(2)?;
            fbb.add_i32(0, 8, 0);
            fbb.add_u8(1, 1, 0);
            (ARROW_TYPE_INT, fbb.end_table()?, None)
        }
        ArrowIpcFieldKind::U32 => {
            fbb.start_table(2)?;
            fbb.add_i32(0, 32, 0);
            fbb.add_u8(1, 0, 1);
            (ARROW_TYPE_INT, fbb.end_table()?, None)
        }
        ArrowIpcFieldKind::Utf8 => {
            fbb.start_table(0)?;
            (ARROW_TYPE_UTF8, fbb.end_table()?, None)
        }
        ArrowIpcFieldKind::FixedSizeListF32(list_size) => {
            let child = ArrowIpcFieldSpec::new("item", ArrowIpcFieldKind::F32, false);
            let child_off = build_arrow_field_fb(fbb, &child)?;
            let cvec = fbb.create_offset_vector(&[child_off])?;
            fbb.start_table(1)?;
            fbb.add_i32(0, list_size, 0);
            (ARROW_TYPE_FIXED_SIZE_LIST, fbb.end_table()?, Some(cvec))
        }
        ArrowIpcFieldKind::FixedSizeListI8(list_size) => {
            let child = ArrowIpcFieldSpec::new("item", ArrowIpcFieldKind::I8, false);
            let child_off = build_arrow_field_fb(fbb, &child)?;
            let cvec = fbb.create_offset_vector(&[child_off])?;
            fbb.start_table(1)?;
            fbb.add_i32(0, list_size, 0);
            (ARROW_TYPE_FIXED_SIZE_LIST, fbb.end_table()?, Some(cvec))
        }
    };

    let name_off = fbb.create_string(&spec.name)?;
    fbb.start_table(7)?;
    fbb.add_offset(0, name_off);
    fbb.add_u8(1, u8::from(spec.nullable), 0);
    fbb.add_u8(2, t_type, 0);
    fbb.add_offset(3, t_off);
    if let Some(cv) = children_vec {
        fbb.add_offset(5, cv);
    }
    fbb.end_table()
}

pub fn encode_arrow_ipc_schema_message(fields: &[ArrowIpcFieldSpec]) -> Result<Vec<u8>> {
    let mut fbb = FlatBufferBuilder::with_capacity(512);
    let mut field_offs = Vec::with_capacity(fields.len());
    for f in fields {
        field_offs.push(build_arrow_field_fb(&mut fbb, f)?);
    }
    let fields_vec = fbb.create_offset_vector(&field_offs)?;
    fbb.start_table(4)?;
    fbb.add_i16(0, ARROW_ENDIANNESS_LITTLE, -1);
    fbb.add_offset(1, fields_vec);
    let schema_off = fbb.end_table()?;

    fbb.start_table(5)?;
    fbb.add_i16(0, ARROW_METADATA_VERSION_V5, -1);
    fbb.add_u8(1, ARROW_MESSAGE_HEADER_SCHEMA, 0);
    fbb.add_offset(2, schema_off);
    fbb.add_i64(3, 0, -1);
    let msg_off = fbb.end_table()?;
    let fb = fbb.finish(msg_off, None);

    let padded_meta_len = align_up(8 + fb.len(), ARROW_IPC_ALIGNMENT) - 8;
    let pad = padded_meta_len - fb.len();
    let mut out = Vec::with_capacity(8 + padded_meta_len);
    out.extend_from_slice(&ARROW_IPC_CONTINUATION_TOKEN);
    out.extend_from_slice(&(padded_meta_len as i32).to_le_bytes());
    out.extend_from_slice(&fb);
    out.resize(out.len() + pad, 0);
    Ok(out)
}

pub fn encode_arrow_ipc_record_batch(
    fields: &[ArrowIpcFieldSpec],
    columns: &[ArrowIpcColumnData<'_>],
    num_rows: usize,
) -> Result<Vec<u8>> {
    if fields.len() != columns.len() {
        return Err(HgbError::InvalidInput("Field count must match column count".into()));
    }

    let mut nodes = Vec::new();
    let mut buffers_meta = Vec::new();
    let mut body = Vec::new();
    let mut cursor = 0usize;

    let mut append_buf = |raw: &[u8]| {
        buffers_meta.push(ArrowIpcBufferSlice {
            offset: cursor as i64,
            length: raw.len() as i64,
        });
        if !raw.is_empty() {
            let padded = align_up(raw.len(), ARROW_IPC_ALIGNMENT);
            body.extend_from_slice(raw);
            body.resize(body.len() + (padded - raw.len()), 0);
            cursor += padded;
        }
    };

    for (spec, col) in fields.iter().zip(columns.iter()) {
        // Non-null validity bitmap when rows > 0
        if num_rows > 0 {
            let nbytes = (num_rows + 7) / 8;
            let mut bmp = vec![0xFFu8; nbytes];
            let rem = num_rows & 7;
            if rem != 0 {
                bmp[nbytes - 1] = (1u8 << rem) - 1;
            }
            append_buf(&bmp);
        } else {
            append_buf(&[]);
        }

        match (&spec.kind, col) {
            (ArrowIpcFieldKind::F32, ArrowIpcColumnData::F32(vals)) => {
                if vals.len() != num_rows {
                    return Err(HgbError::InvalidInput("F32 column row mismatch".into()));
                }
                nodes.push(ArrowIpcFieldNode {
                    length: num_rows as i64,
                    null_count: 0,
                });
                let mut raw = Vec::with_capacity(vals.len() * 4);
                for &v in *vals {
                    raw.extend_from_slice(&v.to_le_bytes());
                }
                append_buf(&raw);
            }
            (ArrowIpcFieldKind::I8, ArrowIpcColumnData::I8(vals)) => {
                if vals.len() != num_rows {
                    return Err(HgbError::InvalidInput("I8 column row mismatch".into()));
                }
                nodes.push(ArrowIpcFieldNode {
                    length: num_rows as i64,
                    null_count: 0,
                });
                let raw: Vec<u8> = vals.iter().map(|&v| v as u8).collect();
                append_buf(&raw);
            }
            (ArrowIpcFieldKind::U32, ArrowIpcColumnData::U32(vals)) => {
                if vals.len() != num_rows {
                    return Err(HgbError::InvalidInput("U32 column row mismatch".into()));
                }
                nodes.push(ArrowIpcFieldNode {
                    length: num_rows as i64,
                    null_count: 0,
                });
                let mut raw = Vec::with_capacity(vals.len() * 4);
                for &v in *vals {
                    raw.extend_from_slice(&v.to_le_bytes());
                }
                append_buf(&raw);
            }
            (ArrowIpcFieldKind::Utf8, ArrowIpcColumnData::Utf8(strs)) => {
                if strs.len() != num_rows {
                    return Err(HgbError::InvalidInput("Utf8 column row mismatch".into()));
                }
                nodes.push(ArrowIpcFieldNode {
                    length: num_rows as i64,
                    null_count: 0,
                });
                let mut offsets = Vec::with_capacity((strs.len() + 1) * 4);
                offsets.extend_from_slice(&0i32.to_le_bytes());
                let mut bytes_buf = Vec::new();
                let mut running: i32 = 0;
                for &s in *strs {
                    let b = s.as_bytes();
                    bytes_buf.extend_from_slice(b);
                    running += b.len() as i32;
                    offsets.extend_from_slice(&running.to_le_bytes());
                }
                append_buf(&offsets);
                append_buf(&bytes_buf);
            }
            (ArrowIpcFieldKind::FixedSizeListF32(dim), ArrowIpcColumnData::FixedSizeListF32(vals)) => {
                let expected = num_rows * (*dim as usize);
                if vals.len() != expected {
                    return Err(HgbError::InvalidInput(format!(
                        "FixedSizeListF32 expected {} floats, got {}",
                        expected,
                        vals.len()
                    )));
                }
                nodes.push(ArrowIpcFieldNode {
                    length: num_rows as i64,
                    null_count: 0,
                });
                nodes.push(ArrowIpcFieldNode {
                    length: expected as i64,
                    null_count: 0,
                });
                append_buf(&[]); // child empty validity
                let mut raw = Vec::with_capacity(vals.len() * 4);
                for &v in *vals {
                    raw.extend_from_slice(&v.to_le_bytes());
                }
                append_buf(&raw);
            }
            (ArrowIpcFieldKind::FixedSizeListI8(dim), ArrowIpcColumnData::FixedSizeListI8(vals)) => {
                let expected = num_rows * (*dim as usize);
                if vals.len() != expected {
                    return Err(HgbError::InvalidInput("FixedSizeListI8 count mismatch".into()));
                }
                nodes.push(ArrowIpcFieldNode {
                    length: num_rows as i64,
                    null_count: 0,
                });
                nodes.push(ArrowIpcFieldNode {
                    length: expected as i64,
                    null_count: 0,
                });
                append_buf(&[]);
                let raw: Vec<u8> = vals.iter().map(|&v| v as u8).collect();
                append_buf(&raw);
            }
            _ => {
                return Err(HgbError::InvalidInput(
                    "Mismatched ArrowIpcFieldKind and ArrowIpcColumnData".into(),
                ))
            }
        }
    }

    let mut fbb = FlatBufferBuilder::with_capacity(512 + buffers_meta.len() * 16);
    let node_structs: Vec<[u8; 16]> = nodes
        .iter()
        .map(|n| {
            let mut arr = [0u8; 16];
            arr[..8].copy_from_slice(&n.length.to_le_bytes());
            arr[8..].copy_from_slice(&n.null_count.to_le_bytes());
            arr
        })
        .collect();
    let buf_structs: Vec<[u8; 16]> = buffers_meta
        .iter()
        .map(|b| {
            let mut arr = [0u8; 16];
            arr[..8].copy_from_slice(&b.offset.to_le_bytes());
            arr[8..].copy_from_slice(&b.length.to_le_bytes());
            arr
        })
        .collect();
    let nodes_vec = fbb.create_struct_vector(&node_structs, 8)?;
    let bufs_vec = fbb.create_struct_vector(&buf_structs, 8)?;

    fbb.start_table(5)?;
    fbb.add_i64(0, num_rows as i64, -1);
    fbb.add_offset(1, nodes_vec);
    fbb.add_offset(2, bufs_vec);
    let rb_off = fbb.end_table()?;

    fbb.start_table(5)?;
    fbb.add_i16(0, ARROW_METADATA_VERSION_V5, -1);
    fbb.add_u8(1, ARROW_MESSAGE_HEADER_RECORD_BATCH, 0);
    fbb.add_offset(2, rb_off);
    fbb.add_i64(3, body.len() as i64, -1);
    let msg_off = fbb.end_table()?;
    let fb = fbb.finish(msg_off, None);

    let padded_meta_len = align_up(8 + fb.len(), ARROW_IPC_ALIGNMENT) - 8;
    let pad = padded_meta_len - fb.len();
    let mut out = Vec::with_capacity(8 + padded_meta_len + body.len());
    out.extend_from_slice(&ARROW_IPC_CONTINUATION_TOKEN);
    out.extend_from_slice(&(padded_meta_len as i32).to_le_bytes());
    out.extend_from_slice(&fb);
    out.resize(out.len() + pad, 0);
    out.extend_from_slice(&body);
    Ok(out)
}

pub fn build_arrow_ipc_stream(
    fields: &[ArrowIpcFieldSpec],
    columns: &[ArrowIpcColumnData<'_>],
    num_rows: usize,
) -> Result<Vec<u8>> {
    let mut out = encode_arrow_ipc_schema_message(fields)?;
    out.extend_from_slice(&encode_arrow_ipc_record_batch(fields, columns, num_rows)?);
    out.extend_from_slice(&ARROW_IPC_EOS_MARKER);
    Ok(out)
}

fn decode_arrow_field_fb(tbl: &HgbFlatBufferTable<'_>) -> Result<ArrowIpcFieldSpec> {
    let name = tbl.get_str(0)?.to_string();
    let nullable = tbl.get_u8(1, 0)? != 0;
    let type_tag = tbl.get_u8(2, 0)?;
    let type_tbl = tbl
        .get_table(3)?
        .ok_or_else(|| HgbError::InvalidInput("Arrow Field missing type table".into()))?;
    let kind = match type_tag {
        ARROW_TYPE_FLOATING_POINT => ArrowIpcFieldKind::F32,
        ARROW_TYPE_INT => {
            let signed = type_tbl.get_u8(1, 0)?;
            if signed == 0 {
                ArrowIpcFieldKind::U32
            } else {
                ArrowIpcFieldKind::I8
            }
        }
        ARROW_TYPE_UTF8 => ArrowIpcFieldKind::Utf8,
        ARROW_TYPE_FIXED_SIZE_LIST => {
            let list_size = type_tbl.get_i32(0, 0)?;
            let children = tbl.get_offset_vector_tables(5)?;
            let is_i8 = children
                .first()
                .and_then(|c| c.get_u8(2, 0).ok())
                == Some(ARROW_TYPE_INT);
            if is_i8 {
                ArrowIpcFieldKind::FixedSizeListI8(list_size)
            } else {
                ArrowIpcFieldKind::FixedSizeListF32(list_size)
            }
        }
        other => {
            return Err(HgbError::InvalidInput(format!(
                "Unsupported Arrow IPC type tag: {}",
                other
            )))
        }
    };
    Ok(ArrowIpcFieldSpec {
        name,
        kind,
        nullable,
    })
}

pub fn parse_arrow_ipc_stream_metadata(
    stream: &[u8],
) -> Result<(Vec<ArrowIpcFieldSpec>, Vec<DecodedArrowIpcBatch>)> {
    let mut pos = 0usize;
    let total = stream.len();
    let mut schema_fields: Option<Vec<ArrowIpcFieldSpec>> = None;
    let mut batches = Vec::new();

    while pos + 8 <= total {
        if stream[pos..pos + 4] != ARROW_IPC_CONTINUATION_TOKEN {
            return Err(HgbError::InvalidInput(format!(
                "Invalid Arrow IPC continuation token at {}",
                pos
            )));
        }
        let meta_len = read_i32_le(stream, pos + 4)?;
        pos += 8;
        if meta_len == 0 {
            break; // EOS
        }
        if meta_len < 0 || pos + (meta_len as usize) > total {
            return Err(HgbError::InvalidInput(format!(
                "Arrow IPC metadata length {} invalid at {}",
                meta_len, pos
            )));
        }
        let meta_slice = &stream[pos..pos + (meta_len as usize)];
        let msg = HgbFlatBufferTable::verify_root(meta_slice, None)?;
        let header_type = msg.get_u8(1, ARROW_MESSAGE_HEADER_NONE)?;
        let header_tbl = msg
            .get_table(2)?
            .ok_or_else(|| HgbError::InvalidInput("Arrow IPC Message missing header".into()))?;
        let body_len = msg.get_i64(3, 0)? as usize;
        let body_start = pos + (meta_len as usize);
        if body_start + body_len > total {
            return Err(HgbError::InvalidInput("Arrow IPC body truncated".into()));
        }

        match header_type {
            ARROW_MESSAGE_HEADER_SCHEMA => {
                let mut fields = Vec::new();
                for f_tbl in header_tbl.get_offset_vector_tables(1)? {
                    fields.push(decode_arrow_field_fb(&f_tbl)?);
                }
                schema_fields = Some(fields);
            }
            ARROW_MESSAGE_HEADER_RECORD_BATCH => {
                let fields = schema_fields
                    .as_ref()
                    .ok_or_else(|| HgbError::InvalidInput("RecordBatch before Schema".into()))?
                    .clone();
                let num_rows = header_tbl.get_i64(0, 0)?;
                let nodes_raw = header_tbl.get_struct_vector_raw(1, 16, 8)?;
                let mut nodes = Vec::with_capacity(nodes_raw.len() / 16);
                for chunk in nodes_raw.chunks_exact(16) {
                    nodes.push(ArrowIpcFieldNode {
                        length: i64::from_le_bytes(chunk[..8].try_into().unwrap()),
                        null_count: i64::from_le_bytes(chunk[8..16].try_into().unwrap()),
                    });
                }
                let bufs_raw = header_tbl.get_struct_vector_raw(2, 16, 8)?;
                let mut buffers = Vec::with_capacity(bufs_raw.len() / 16);
                for chunk in bufs_raw.chunks_exact(16) {
                    buffers.push(ArrowIpcBufferSlice {
                        offset: i64::from_le_bytes(chunk[..8].try_into().unwrap()),
                        length: i64::from_le_bytes(chunk[8..16].try_into().unwrap()),
                    });
                }
                batches.push(DecodedArrowIpcBatch {
                    num_rows,
                    fields,
                    nodes,
                    buffers,
                    body_offset: body_start,
                    body_length: body_len,
                });
            }
            _ => {}
        }
        pos = body_start + body_len;
    }

    let fields = schema_fields
        .ok_or_else(|| HgbError::InvalidInput("Arrow IPC stream missing Schema message".into()))?;
    Ok((fields, batches))
}

// ============================================================================
// 6. POSIX SHARED MEMORY `mmap` REGION & ZERO-COPY EXPORT
// ============================================================================

pub struct PosixMmapArrowIpcRegion {
    path: PathBuf,
    _file: File,
    mmap: Arc<MmapMut>,
    size: usize,
    unlink_on_drop: bool,
}

impl PosixMmapArrowIpcRegion {
    pub fn create(path: impl AsRef<Path>, size: usize, unlink_on_drop: bool) -> Result<Self> {
        if size == 0 {
            return Err(HgbError::InvalidInput("mmap size must be > 0".into()));
        }
        let p = path.as_ref().to_path_buf();
        if let Some(parent) = p.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&p)?;
        file.set_len(size as u64)?;
        let mmap = unsafe { MmapOptions::new().len(size).map_mut(&file)? };
        Ok(Self {
            path: p,
            _file: file,
            mmap: Arc::new(mmap),
            size,
            unlink_on_drop,
        })
    }

    pub fn open_existing(path: impl AsRef<Path>) -> Result<Self> {
        let p = path.as_ref().to_path_buf();
        let file = OpenOptions::new().read(true).write(true).open(&p)?;
        let size = file.metadata()?.len() as usize;
        let mmap = unsafe { MmapOptions::new().len(size).map_mut(&file)? };
        Ok(Self {
            path: p,
            _file: file,
            mmap: Arc::new(mmap),
            size,
            unlink_on_drop: false,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn len(&self) -> usize {
        self.size
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.mmap[..]
    }

    pub fn write_bytes_at(&mut self, offset: usize, data: &[u8]) -> Result<()> {
        let end = offset
            .checked_add(data.len())
            .ok_or_else(|| HgbError::InvalidInput("Offset overflow".into()))?;
        if end > self.size {
            return Err(HgbError::InvalidInput(format!(
                "Write out of bounds: {} > {}",
                end, self.size
            )));
        }
        let mmap_mut = Arc::get_mut(&mut self.mmap).ok_or_else(|| {
            HgbError::Execution("Cannot mutate mmap while zero-copy ArrowArrays are borrowed".into())
        })?;
        mmap_mut[offset..end].copy_from_slice(data);
        mmap_mut.flush()?;
        Ok(())
    }

    #[inline]
    pub fn base_address(&self, offset: usize) -> Result<usize> {
        if offset > self.size {
            return Err(HgbError::InvalidInput("Offset out of bounds".into()));
        }
        Ok(unsafe { self.mmap.as_ptr().add(offset) as usize })
    }

    /// Exports a zero-copy `ArrowArray` whose pointers point straight into POSIX `mmap` memory.
    pub fn export_arrow_column_from_batch(
        &self,
        batch: &DecodedArrowIpcBatch,
        field_idx: usize,
    ) -> Result<ArrowArray> {
        let mut buf_cursor = 0usize;
        for (idx, spec) in batch.fields.iter().enumerate() {
            let n_bufs = match spec.kind {
                ArrowIpcFieldKind::F32
                | ArrowIpcFieldKind::I8
                | ArrowIpcFieldKind::U32 => 2,
                ArrowIpcFieldKind::Utf8
                | ArrowIpcFieldKind::FixedSizeListF32(_)
                | ArrowIpcFieldKind::FixedSizeListI8(_) => 3,
            };
            if idx == field_idx {
                let node_nulls = batch.nodes.get(idx).map_or(0, |n| n.null_count);
                match spec.kind {
                    ArrowIpcFieldKind::F32 | ArrowIpcFieldKind::I8 | ArrowIpcFieldKind::U32 => {
                        let b_val = batch.buffers[buf_cursor];
                        let b_dat = batch.buffers[buf_cursor + 1];
                        let v_addr = if b_val.length > 0 {
                            self.base_address(batch.body_offset + b_val.offset as usize)?
                        } else {
                            0
                        };
                        let d_addr = if b_dat.length > 0 {
                            self.base_address(batch.body_offset + b_dat.offset as usize)?
                        } else {
                            0
                        };
                        return Ok(ArrowArray::borrow_mmap_primitive(
                            Arc::clone(&self.mmap),
                            batch.num_rows,
                            v_addr,
                            d_addr,
                            node_nulls,
                        ));
                    }
                    ArrowIpcFieldKind::FixedSizeListF32(dim)
                    | ArrowIpcFieldKind::FixedSizeListI8(dim) => {
                        let b_lval = batch.buffers[buf_cursor];
                        let b_cval = batch.buffers[buf_cursor + 1];
                        let b_cdat = batch.buffers[buf_cursor + 2];
                        let lv_addr = if b_lval.length > 0 {
                            self.base_address(batch.body_offset + b_lval.offset as usize)?
                        } else {
                            0
                        };
                        let cv_addr = if b_cval.length > 0 {
                            self.base_address(batch.body_offset + b_cval.offset as usize)?
                        } else {
                            0
                        };
                        let cd_addr = if b_cdat.length > 0 {
                            self.base_address(batch.body_offset + b_cdat.offset as usize)?
                        } else {
                            0
                        };
                        return Ok(ArrowArray::borrow_mmap_fixed_size_list(
                            Arc::clone(&self.mmap),
                            batch.num_rows,
                            dim,
                            lv_addr,
                            cv_addr,
                            cd_addr,
                            node_nulls,
                        ));
                    }
                    ArrowIpcFieldKind::Utf8 => {
                        return Err(HgbError::InvalidInput(
                            "Numeric ArrowArray export requested on Utf8 column".into(),
                        ))
                    }
                }
            }
            buf_cursor += n_bufs;
        }
        Err(HgbError::NotFound(format!("Field {} out of range", field_idx)))
    }
}

impl Drop for PosixMmapArrowIpcRegion {
    fn drop(&mut self) {
        if self.unlink_on_drop {
            let _ = fs::remove_file(&self.path);
        }
    }
}

// ============================================================================
// 7. MOJO C-FFI ZERO-COPY BRIDGE (`libhgb_mojo_arrow_ipc.so`)
// ============================================================================

type MojoAbiSizesFn = unsafe extern "C" fn(*mut i32, *mut i32) -> i32;
type MojoCosineBatchFn =
    unsafe extern "C" fn(*const ArrowArray, *const ArrowArray, *mut f32, i32, i32) -> i32;
type MojoInt8DequantDotFn =
    unsafe extern "C" fn(*const ArrowArray, *const f32, *const f32, *mut f64, i32) -> i32;
type MojoFlatBufVerifySumFn = unsafe extern "C" fn(*const u8, i32, *mut f64) -> i32;
type MojoMultimodalRingInitFn = unsafe extern "C" fn(*mut u8, i64, i32, i32) -> i32;
type MojoMultimodalPushVideoFn =
    unsafe extern "C" fn(*mut u8, *const ArrowArray, i32, i32, i32, u64) -> i32;
type MojoMultimodalPushAudioFn =
    unsafe extern "C" fn(*mut u8, *const ArrowArray, i32, i32, u64) -> i32;
type MojoMultimodalPopNpuFn = unsafe extern "C" fn(
    *mut u8,
    *const ArrowArray,
    i32,
    *mut i32,
    *mut f32,
    *mut u32,
    *mut u64,
    i32,
) -> i32;

pub struct MojoArrowIpcFfi {
    _dl_handle: *mut c_void,
    lib_path: PathBuf,
    abi_sizes_fn: MojoAbiSizesFn,
    cosine_batch_fn: MojoCosineBatchFn,
    int8_dequant_dot_fn: MojoInt8DequantDotFn,
    flatbuf_verify_sum_fn: MojoFlatBufVerifySumFn,
    mm_ring_init_fn: Option<MojoMultimodalRingInitFn>,
    mm_push_video_fn: Option<MojoMultimodalPushVideoFn>,
    mm_push_audio_fn: Option<MojoMultimodalPushAudioFn>,
    mm_pop_npu_fn: Option<MojoMultimodalPopNpuFn>,
}

unsafe impl Send for MojoArrowIpcFfi {}
unsafe impl Sync for MojoArrowIpcFfi {}

impl Drop for MojoArrowIpcFfi {
    fn drop(&mut self) {
        if !self._dl_handle.is_null() {
            unsafe { libc::dlclose(self._dl_handle) };
            self._dl_handle = ptr::null_mut();
        }
    }
}

impl MojoArrowIpcFfi {
    pub fn discover() -> Result<Self> {
        let mut candidates = Vec::new();
        if let Ok(env_p) = std::env::var("HGB_MOJO_ARROW_LIB") {
            if !env_p.trim().is_empty() {
                candidates.push(PathBuf::from(env_p.trim()));
            }
        }
        candidates.push(PathBuf::from("/home/toshiba/.local/lib/libhgb_mojo_arrow_ipc.so"));
        candidates.push(PathBuf::from("/var/tmp/hagibis-lexar-target/release/libhgb_mojo_arrow_ipc.so"));
        candidates.push(PathBuf::from("/var/tmp/hagibis-target/release/libhgb_mojo_arrow_ipc.so"));
        candidates.push(PathBuf::from("/home/toshiba/hagibis/target/release/libhgb_mojo_arrow_ipc.so"));
        candidates.push(PathBuf::from("/home/toshiba/.cargo/bin/libhgb_mojo_arrow_ipc.so"));
        candidates.push(PathBuf::from("target/release/libhgb_mojo_arrow_ipc.so"));

        for path in candidates {
            if path.is_file() {
                if let Ok(loaded) = Self::from_path(&path) {
                    return Ok(loaded);
                }
            }
        }
        Err(HgbError::NotFound(
            "Could not locate libhgb_mojo_arrow_ipc.so".into(),
        ))
    }

    pub fn from_path(path: impl AsRef<Path>) -> Result<Self> {
        let p = path.as_ref().to_path_buf();
        let c_path = CString::new(p.to_string_lossy().as_ref())
            .map_err(|e| HgbError::InvalidInput(e.to_string()))?;
        let handle = unsafe { libc::dlopen(c_path.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
        if handle.is_null() {
            let err = unsafe {
                let ep = libc::dlerror();
                if ep.is_null() {
                    "unknown dlopen error".to_string()
                } else {
                    std::ffi::CStr::from_ptr(ep).to_string_lossy().into_owned()
                }
            };
            return Err(HgbError::Execution(format!(
                "dlopen({}) failed: {}",
                p.display(),
                err
            )));
        }

        unsafe fn load_sym<T>(handle: *mut c_void, name: &str) -> Result<T> {
            let c_name = CString::new(name).unwrap();
            let ptr = libc::dlsym(handle, c_name.as_ptr());
            if ptr.is_null() {
                return Err(HgbError::NotFound(format!("Missing symbol {}", name)));
            }
            Ok(std::mem::transmute_copy(&ptr))
        }

        unsafe {
            let abi_sizes_fn = load_sym(handle, "hgb_mojo_arrow_abi_sizes")?;
            let cosine_batch_fn = load_sym(handle, "hgb_mojo_arrow_cosine_batch")?;
            let int8_dequant_dot_fn = load_sym(handle, "hgb_mojo_arrow_int8_dequant_dot")?;
            let flatbuf_verify_sum_fn = load_sym(handle, "hgb_mojo_flatbuf_verify_and_sum_f32")?;
            let mm_ring_init_fn = load_sym(handle, "hgb_mojo_arrow_multimodal_ring_init").ok();
            let mm_push_video_fn = load_sym(handle, "hgb_mojo_arrow_multimodal_push_video_u8").ok();
            let mm_push_audio_fn = load_sym(handle, "hgb_mojo_arrow_multimodal_push_audio_f32").ok();
            let mm_pop_npu_fn = load_sym(handle, "hgb_mojo_arrow_multimodal_pop_npu_batch").ok();
            Ok(Self {
                _dl_handle: handle,
                lib_path: p,
                abi_sizes_fn,
                cosine_batch_fn,
                int8_dequant_dot_fn,
                flatbuf_verify_sum_fn,
                mm_ring_init_fn,
                mm_push_video_fn,
                mm_push_audio_fn,
                mm_pop_npu_fn,
            })
        }
    }

    pub fn lib_path(&self) -> &Path {
        &self.lib_path
    }

    pub fn abi_sizes(&self) -> Result<(i32, i32)> {
        let mut s = 0i32;
        let mut a = 0i32;
        let rc = unsafe { (self.abi_sizes_fn)(&mut s, &mut a) };
        if rc != 0 {
            return Err(HgbError::Execution(format!("abi_sizes rc={}", rc)));
        }
        Ok((s, a))
    }

    pub fn arrow_cosine_batch(
        &self,
        query: &ArrowArray,
        keys: &ArrowArray,
        num_rows: usize,
        dim: usize,
    ) -> Result<Vec<f32>> {
        let mut scores = vec![0.0f32; num_rows.max(1)];
        let rc = unsafe {
            (self.cosine_batch_fn)(
                query as *const ArrowArray,
                keys as *const ArrowArray,
                scores.as_mut_ptr(),
                num_rows as i32,
                dim as i32,
            )
        };
        if rc < 0 {
            return Err(HgbError::Execution(format!(
                "hgb_mojo_arrow_cosine_batch failed rc={}",
                rc
            )));
        }
        scores.truncate(num_rows);
        Ok(scores)
    }

    pub fn arrow_int8_dequant_dot(
        &self,
        weights: &ArrowArray,
        scales: &[f32],
        inputs: &[f32],
        len: usize,
    ) -> Result<f64> {
        let mut out = 0.0f64;
        let rc = unsafe {
            (self.int8_dequant_dot_fn)(
                weights as *const ArrowArray,
                scales.as_ptr(),
                inputs.as_ptr(),
                &mut out,
                len as i32,
            )
        };
        if rc < 0 {
            return Err(HgbError::Execution(format!(
                "hgb_mojo_arrow_int8_dequant_dot failed rc={}",
                rc
            )));
        }
        Ok(out)
    }

    pub fn flatbuf_verify_and_sum_f32(&self, buf: &[u8]) -> Result<(usize, f64)> {
        let mut out = 0.0f64;
        let rc = unsafe { (self.flatbuf_verify_sum_fn)(buf.as_ptr(), buf.len() as i32, &mut out) };
        if rc < 0 {
            return Err(HgbError::InvalidInput(format!(
                "hgb_mojo_flatbuf_verify_and_sum_f32 failed rc={}",
                rc
            )));
        }
        Ok((rc as usize, out))
    }

    pub fn multimodal_ring_init(
        &self,
        region: &mut PosixMmapArrowIpcRegion,
        capacity_slots: i32,
        output_dim: i32,
    ) -> Result<i32> {
        let f = self.mm_ring_init_fn.ok_or_else(|| {
            HgbError::NotFound("Missing hgb_mojo_arrow_multimodal_ring_init in Mojo lib".into())
        })?;
        let base_ptr = region.base_address(0)? as *mut u8;
        let rc = unsafe { f(base_ptr, region.len() as i64, capacity_slots, output_dim) };
        if rc < 0 {
            return Err(HgbError::Execution(format!(
                "hgb_mojo_arrow_multimodal_ring_init failed rc={rc}"
            )));
        }
        Ok(rc)
    }

    pub fn multimodal_push_video_u8(
        &self,
        region: &mut PosixMmapArrowIpcRegion,
        pixel_array: &ArrowArray,
        width: i32,
        height: i32,
        channels: i32,
        seq: u64,
    ) -> Result<()> {
        let f = self.mm_push_video_fn.ok_or_else(|| {
            HgbError::NotFound("Missing hgb_mojo_arrow_multimodal_push_video_u8 in Mojo lib".into())
        })?;
        let base_ptr = region.base_address(0)? as *mut u8;
        let rc = unsafe {
            f(
                base_ptr,
                pixel_array as *const ArrowArray,
                width,
                height,
                channels,
                seq,
            )
        };
        if rc < 0 {
            return Err(HgbError::Execution(format!(
                "hgb_mojo_arrow_multimodal_push_video_u8 failed rc={rc}"
            )));
        }
        Ok(())
    }

    pub fn multimodal_push_audio_f32(
        &self,
        region: &mut PosixMmapArrowIpcRegion,
        pcm_array: &ArrowArray,
        num_samples: i32,
        channels: i32,
        seq: u64,
    ) -> Result<()> {
        let f = self.mm_push_audio_fn.ok_or_else(|| {
            HgbError::NotFound("Missing hgb_mojo_arrow_multimodal_push_audio_f32 in Mojo lib".into())
        })?;
        let base_ptr = region.base_address(0)? as *mut u8;
        let rc = unsafe {
            f(
                base_ptr,
                pcm_array as *const ArrowArray,
                num_samples,
                channels,
                seq,
            )
        };
        if rc < 0 {
            return Err(HgbError::Execution(format!(
                "hgb_mojo_arrow_multimodal_push_audio_f32 failed rc={rc}"
            )));
        }
        Ok(())
    }

    pub fn multimodal_pop_npu_batch(
        &self,
        region: &mut PosixMmapArrowIpcRegion,
        proto_array: &ArrowArray,
        proto_count: i32,
        max_items: usize,
    ) -> Result<Vec<(u64, u32, f32, i32)>> {
        let f = self.mm_pop_npu_fn.ok_or_else(|| {
            HgbError::NotFound("Missing hgb_mojo_arrow_multimodal_pop_npu_batch in Mojo lib".into())
        })?;
        let base_ptr = region.base_address(0)? as *mut u8;
        let cap = max_items.max(1);
        let mut protos = vec![0i32; cap];
        let mut scores = vec![0.0f32; cap];
        let mut modalities = vec![0u32; cap];
        let mut seqs = vec![0u64; cap];
        let popped = unsafe {
            f(
                base_ptr,
                proto_array as *const ArrowArray,
                proto_count,
                protos.as_mut_ptr(),
                scores.as_mut_ptr(),
                modalities.as_mut_ptr(),
                seqs.as_mut_ptr(),
                cap as i32,
            )
        };
        if popped < 0 {
            return Err(HgbError::Execution(format!(
                "hgb_mojo_arrow_multimodal_pop_npu_batch failed rc={popped}"
            )));
        }
        let n = popped as usize;
        Ok((0..n)
            .map(|i| (seqs[i], modalities[i], scores[i], protos[i]))
            .collect())
    }
}

// ============================================================================
// 8. WASMTIME LINEAR-MEMORY ARROW/FLATBUFFERS BRIDGE
// ============================================================================

const ARROW_WASM_BRIDGE_WAT: &str = r#"
(module
  (import "hgb_arrow" "read_f32" (func $host_read_f32 (param i32 i32) (result f32)))
  (import "hgb_arrow" "flatbuf_sum_f32" (func $host_fb_sum (param i32 i32) (result f64)))
  (memory (export "memory") 4)

  ;; Sums `count` f32 values directly from host Arrow mmap slot `col_id`
  (func (export "wasm_sum_arrow_column") (param $col_id i32) (param $count i32) (result f32)
    (local $i i32)
    (local $acc f32)
    (local.set $i (i32.const 0))
    (local.set $acc (f32.const 0.0))
    (loop $lbl
      (if (i32.lt_s (local.get $i) (local.get $count))
        (then
          (local.set $acc (f32.add (local.get $acc) (call $host_read_f32 (local.get $col_id) (local.get $i))))
          (local.set $i (i32.add (local.get $i) (i32.const 1)))
          (br $lbl)
        )
      )
    )
    (local.get $acc)
  )

  ;; Dot product directly inside Wasm linear memory between vectors placed at $a_ptr and $b_ptr
  (func (export "wasm_linear_f32_dot") (param $a_ptr i32) (param $b_ptr i32) (param $len i32) (result f32)
    (local $i i32)
    (local $acc f32)
    (local $va f32)
    (local $vb f32)
    (local.set $i (i32.const 0))
    (local.set $acc (f32.const 0.0))
    (loop $dot_loop
      (if (i32.lt_s (local.get $i) (local.get $len))
        (then
          (local.set $va (f32.load (i32.add (local.get $a_ptr) (i32.mul (local.get $i) (i32.const 4)))))
          (local.set $vb (f32.load (i32.add (local.get $b_ptr) (i32.mul (local.get $i) (i32.const 4)))))
          (local.set $acc (f32.add (local.get $acc) (f32.mul (local.get $va) (local.get $vb))))
          (local.set $i (i32.add (local.get $i) (i32.const 1)))
          (br $dot_loop)
        )
      )
    )
    (local.get $acc)
  )

  ;; Invokes host FlatBuffer verifier & sums verified vector elements
  (func (export "wasm_verify_flatbuf_sum") (param $offset i32) (param $len i32) (result f64)
    (call $host_fb_sum (local.get $offset) (local.get $len))
  )
)
"#;

#[derive(Default)]
struct WasmArrowHostState {
    columns: HashMap<i32, (*const f32, usize)>,
    flatbuf_ptr: (*const u8, usize),
}

unsafe impl Send for WasmArrowHostState {}

/// Executes zero-copy Arrow & FlatBuffers reads inside Wasmtime linear memory & host views.
pub struct ArrowWasmIpcBridge {
    store: Store<WasmArrowHostState>,
    memory: wasmtime::Memory,
    fn_sum_arrow: wasmtime::TypedFunc<(i32, i32), f32>,
    fn_dot_linear: wasmtime::TypedFunc<(i32, i32, i32), f32>,
    fn_verify_fb: wasmtime::TypedFunc<(i32, i32), f64>,
}

impl ArrowWasmIpcBridge {
    pub fn new(fuel: u64) -> Result<Self> {
        let wasm = wat::parse_str(ARROW_WASM_BRIDGE_WAT)
            .map_err(|e| HgbError::Execution(format!("WAT parse error: {}", e)))?;
        let mut cfg = Config::new();
        cfg.consume_fuel(true);
        let engine = Engine::new(&cfg)
            .map_err(|e| HgbError::Execution(format!("Wasmtime engine error: {}", e)))?;
        let module = Module::new(&engine, &wasm)
            .map_err(|e| HgbError::Execution(format!("Wasmtime module error: {}", e)))?;

        let mut linker: Linker<WasmArrowHostState> = Linker::new(&engine);
        linker
            .func_wrap(
                "hgb_arrow",
                "read_f32",
                |caller: Caller<'_, WasmArrowHostState>, col_id: i32, idx: i32| -> wasmtime::Result<f32> {
                    let (ptr, len) = caller
                        .data()
                        .columns
                        .get(&col_id)
                        .copied()
                        .ok_or_else(|| wasmtime::Error::msg(format!("No Arrow col {}", col_id)))?;
                    let i = usize::try_from(idx)
                        .map_err(|_| wasmtime::Error::msg("Negative Arrow index"))?;
                    if i >= len || ptr.is_null() {
                        return Err(wasmtime::Error::msg("Arrow host read OOB"));
                    }
                    unsafe { Ok(*ptr.add(i)) }
                },
            )
            .map_err(|e| HgbError::Execution(e.to_string()))?;

        linker
            .func_wrap(
                "hgb_arrow",
                "flatbuf_sum_f32",
                |caller: Caller<'_, WasmArrowHostState>, offset: i32, len: i32| -> wasmtime::Result<f64> {
                    let (base, total) = caller.data().flatbuf_ptr;
                    let off = usize::try_from(offset).map_err(|_| wasmtime::Error::msg("OOB"))?;
                    let n = usize::try_from(len).map_err(|_| wasmtime::Error::msg("OOB"))?;
                    if base.is_null() || off + n > total {
                        return Err(wasmtime::Error::msg("FlatBuffer host view OOB"));
                    }
                    let slice = unsafe { std::slice::from_raw_parts(base.add(off), n) };
                    let (_env, vec) = verify_and_read_ast_vector_envelope(slice)
                        .map_err(|e| wasmtime::Error::msg(e.to_string()))?;
                    Ok(vec.iter().map(|&x| x as f64).sum())
                },
            )
            .map_err(|e| HgbError::Execution(e.to_string()))?;

        let mut store = Store::new(&engine, WasmArrowHostState::default());
        store
            .set_fuel(fuel)
            .map_err(|e| HgbError::Execution(e.to_string()))?;
        let instance = linker
            .instantiate(&mut store, &module)
            .map_err(|e| HgbError::Execution(e.to_string()))?;
        let memory = instance
            .get_memory(&mut store, "memory")
            .ok_or_else(|| HgbError::Execution("Missing memory export".into()))?;
        let fn_sum_arrow = instance
            .get_typed_func::<(i32, i32), f32>(&mut store, "wasm_sum_arrow_column")
            .map_err(|e| HgbError::Execution(e.to_string()))?;
        let fn_dot_linear = instance
            .get_typed_func::<(i32, i32, i32), f32>(&mut store, "wasm_linear_f32_dot")
            .map_err(|e| HgbError::Execution(e.to_string()))?;
        let fn_verify_fb = instance
            .get_typed_func::<(i32, i32), f64>(&mut store, "wasm_verify_flatbuf_sum")
            .map_err(|e| HgbError::Execution(e.to_string()))?;

        Ok(Self {
            store,
            memory,
            fn_sum_arrow,
            fn_dot_linear,
            fn_verify_fb,
        })
    }

    pub fn sum_arrow_f32_column_zero_copy(&mut self, values: &[f32]) -> Result<f32> {
        self.store
            .data_mut()
            .columns
            .insert(0, (values.as_ptr(), values.len()));
        let res = self
            .fn_sum_arrow
            .call(&mut self.store, (0, values.len() as i32))
            .map_err(|e| HgbError::Execution(format!("WASM sum_arrow failed: {}", e)));
        self.store.data_mut().columns.clear();
        res
    }

    pub fn verify_and_sum_flatbuffer_host_mmap(&mut self, fb_bytes: &[u8]) -> Result<f64> {
        self.store.data_mut().flatbuf_ptr = (fb_bytes.as_ptr(), fb_bytes.len());
        let res = self
            .fn_verify_fb
            .call(&mut self.store, (0, fb_bytes.len() as i32))
            .map_err(|e| HgbError::Execution(format!("WASM FlatBuffer verify failed: {}", e)));
        self.store.data_mut().flatbuf_ptr = (ptr::null(), 0);
        res
    }

    pub fn dot_f32_linear_memory(&mut self, a: &[f32], b: &[f32]) -> Result<f32> {
        if a.len() != b.len() {
            return Err(HgbError::InvalidInput("Vector length mismatch".into()));
        }
        let n_bytes = a.len() * 4;
        let a_off = 1024usize;
        let b_off = 1024usize + align_up(n_bytes, 64);
        let needed = b_off + n_bytes;
        if needed > self.memory.data_size(&self.store) {
            return Err(HgbError::InvalidInput("Vectors exceed WASM linear memory".into()));
        }
        {
            let mem = self.memory.data_mut(&mut self.store);
            for (i, &v) in a.iter().enumerate() {
                mem[a_off + i * 4..a_off + i * 4 + 4].copy_from_slice(&v.to_le_bytes());
            }
            for (i, &v) in b.iter().enumerate() {
                mem[b_off + i * 4..b_off + i * 4 + 4].copy_from_slice(&v.to_le_bytes());
            }
        }
        self.fn_dot_linear
            .call(&mut self.store, (a_off as i32, b_off as i32, a.len() as i32))
            .map_err(|e| HgbError::Execution(format!("WASM linear dot failed: {}", e)))
    }
}

// ============================================================================
// 9. PHASE 2 (v3.0): UNIFIED COGNITIVE TENSOR ZERO-COPY SHM FABRIC ("HGBCOG03")
// ============================================================================

pub const HGB_COGNITIVE_FABRIC_MAGIC: u64 = 0x4847_4243_4F47_3033; // "HGBCOG03"
pub const COGNITIVE_SOURCE_OTEL_HARDWARE: u32 = 1;
pub const COGNITIVE_SOURCE_NPU_INFERENCE: u32 = 2;
pub const COGNITIVE_SOURCE_ENTERPRISE_EVENT: u32 = 3;
pub const COGNITIVE_SOURCE_AUTOPOIETIC_PROFILE: u32 = 4;

type MojoCogInitFn = unsafe extern "C" fn(*mut u8, i64, i32, i32) -> i32;
type MojoCogIngestFn = unsafe extern "C" fn(*mut u8, *const ArrowArray, i32, u32, u64, u64) -> i32;
type MojoNpuRouteCogFn = unsafe extern "C" fn(
    *mut u8,
    *const f32,
    i32,
    f32,
    i32,
    f32,
    *mut i32,
    *mut f32,
    *mut i32,
    *mut u64,
    i32,
) -> i32;

/// Zero-copy NPU routing receipt produced directly from an `HGBCOG03` shared memory cognitive tensor slot.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CognitiveNpuRouteReceipt {
    pub seq: u64,
    pub best_prototype_idx: i32,
    pub cosine_similarity: f32,
    pub selected_backend: i32,
    pub mojo_accelerated: bool,
}

/// Zero-copy `MAP_SHARED` cognitive tensor fabric uniting Python `otel_sink_daemon.py`,
/// Mojo `arrow_flatbuffers_bridge.mojo` / `npu_tensor_router.mojo`, and Rust `ArrowArray` views.
pub struct UnifiedCognitiveShmFabric {
    region: PosixMmapArrowIpcRegion,
    capacity_slots: usize,
    tensor_dim: usize,
    slot_bytes: usize,
    arrow_handle: *mut c_void,
    npu_handle: *mut c_void,
    cog_init_fn: Option<MojoCogInitFn>,
    cog_ingest_fn: Option<MojoCogIngestFn>,
    npu_route_fn: Option<MojoNpuRouteCogFn>,
}

unsafe impl Send for UnifiedCognitiveShmFabric {}
unsafe impl Sync for UnifiedCognitiveShmFabric {}

impl Drop for UnifiedCognitiveShmFabric {
    fn drop(&mut self) {
        unsafe {
            if !self.arrow_handle.is_null() {
                libc::dlclose(self.arrow_handle);
                self.arrow_handle = ptr::null_mut();
            }
            if !self.npu_handle.is_null() {
                libc::dlclose(self.npu_handle);
                self.npu_handle = ptr::null_mut();
            }
        }
    }
}

impl UnifiedCognitiveShmFabric {
    fn resolve_optional_mojo() -> (
        *mut c_void,
        *mut c_void,
        Option<MojoCogInitFn>,
        Option<MojoCogIngestFn>,
        Option<MojoNpuRouteCogFn>,
    ) {
        let dirs = [
            "/home/toshiba/.local/lib",
            "/var/tmp/hagibis-lexar-target/release",
            "/var/tmp/hagibis-target/release",
            "/home/toshiba/hagibis/target/release",
            "target/release",
        ];
        let mut arrow_h: *mut c_void = ptr::null_mut();
        let mut npu_h: *mut c_void = ptr::null_mut();
        let mut f_init = None;
        let mut f_ingest = None;
        let mut f_route = None;

        for d in dirs {
            if arrow_h.is_null() {
                if let Ok(cp) = CString::new(format!("{d}/libhgb_mojo_arrow_ipc.so")) {
                    let h = unsafe { libc::dlopen(cp.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
                    if !h.is_null() {
                        let p1 = unsafe { libc::dlsym(h, c"hgb_mojo_cognitive_fabric_init".as_ptr()) };
                        let p2 = unsafe {
                            libc::dlsym(h, c"hgb_mojo_cognitive_fabric_ingest_otel_f32".as_ptr())
                        };
                        if !p1.is_null() && !p2.is_null() {
                            arrow_h = h;
                            f_init = unsafe { Some(std::mem::transmute_copy(&p1)) };
                            f_ingest = unsafe { Some(std::mem::transmute_copy(&p2)) };
                        } else {
                            unsafe { libc::dlclose(h) };
                        }
                    }
                }
            }
            if npu_h.is_null() {
                if let Ok(cp) = CString::new(format!("{d}/libhgb_mojo_npu.so")) {
                    let h = unsafe { libc::dlopen(cp.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
                    if !h.is_null() {
                        let p3 = unsafe {
                            libc::dlsym(h, c"hgb_mojo_npu_route_cognitive_fabric_zero_copy".as_ptr())
                        };
                        if !p3.is_null() {
                            npu_h = h;
                            f_route = unsafe { Some(std::mem::transmute_copy(&p3)) };
                        } else {
                            unsafe { libc::dlclose(h) };
                        }
                    }
                }
            }
        }
        (arrow_h, npu_h, f_init, f_ingest, f_route)
    }

    #[inline]
    fn fnv1a_f32(vals: &[f32]) -> u32 {
        let mut h: u32 = 0x811C_9DC5;
        for &v in vals {
            h = (h ^ v.to_bits()).wrapping_mul(0x0100_0193);
        }
        h
    }

    pub fn create(
        path: impl AsRef<Path>,
        capacity_slots: usize,
        tensor_dim: usize,
        unlink_on_drop: bool,
    ) -> Result<Self> {
        if capacity_slots < 2 || !capacity_slots.is_power_of_two() {
            return Err(HgbError::InvalidInput(
                "capacity_slots must be a power of two >= 2".into(),
            ));
        }
        if !(8..=4096).contains(&tensor_dim) {
            return Err(HgbError::InvalidInput("tensor_dim must be in 8..=4096".into()));
        }
        let slot_bytes = align_up(64 + tensor_dim * 4, 64);
        let total_bytes = align_up(128 + capacity_slots * slot_bytes, 4096);
        let region = PosixMmapArrowIpcRegion::create(path, total_bytes, unlink_on_drop)?;
        let (arrow_handle, npu_handle, cog_init_fn, cog_ingest_fn, npu_route_fn) =
            Self::resolve_optional_mojo();

        let base_ptr = region.base_address(0)? as *mut u8;
        if let Some(init_f) = cog_init_fn {
            let rc = unsafe {
                init_f(
                    base_ptr,
                    total_bytes as i64,
                    capacity_slots as i32,
                    tensor_dim as i32,
                )
            };
            if rc < 0 {
                return Err(HgbError::Execution(format!(
                    "hgb_mojo_cognitive_fabric_init failed rc={rc}"
                )));
            }
        } else {
            unsafe {
                ptr::write_bytes(base_ptr, 0, 128);
                ptr::write_unaligned(base_ptr as *mut u64, HGB_COGNITIVE_FABRIC_MAGIC.to_le());
                ptr::write_unaligned(base_ptr.add(8) as *mut u32, 3u32.to_le());
                ptr::write_unaligned(base_ptr.add(12) as *mut u32, (capacity_slots as u32).to_le());
                ptr::write_unaligned(base_ptr.add(16) as *mut u32, (slot_bytes as u32).to_le());
                ptr::write_unaligned(base_ptr.add(20) as *mut u32, (tensor_dim as u32).to_le());
                std::sync::atomic::fence(std::sync::atomic::Ordering::Release);
            }
        }

        Ok(Self {
            region,
            capacity_slots,
            tensor_dim,
            slot_bytes,
            arrow_handle,
            npu_handle,
            cog_init_fn,
            cog_ingest_fn,
            npu_route_fn,
        })
    }

    pub fn attach_existing(path: impl AsRef<Path>) -> Result<Self> {
        let region = PosixMmapArrowIpcRegion::open_existing(path)?;
        if region.len() < 128 {
            return Err(HgbError::InvalidInput("Cognitive fabric file too small".into()));
        }
        let raw = region.as_slice();
        let magic = read_u64_le(raw, 0)?;
        if magic != HGB_COGNITIVE_FABRIC_MAGIC {
            return Err(HgbError::InvalidInput(format!(
                "Invalid cognitive fabric magic: 0x{magic:016x}"
            )));
        }
        let capacity_slots = read_u32_le(raw, 12)? as usize;
        let slot_bytes = read_u32_le(raw, 16)? as usize;
        let tensor_dim = read_u32_le(raw, 20)? as usize;
        let (arrow_handle, npu_handle, cog_init_fn, cog_ingest_fn, npu_route_fn) =
            Self::resolve_optional_mojo();
        Ok(Self {
            region,
            capacity_slots,
            tensor_dim,
            slot_bytes,
            arrow_handle,
            npu_handle,
            cog_init_fn,
            cog_ingest_fn,
            npu_route_fn,
        })
    }

    pub fn path(&self) -> &Path {
        self.region.path()
    }

    pub fn tensor_dim(&self) -> usize {
        self.tensor_dim
    }

    pub fn cursors(&self) -> (u64, u64) {
        std::sync::atomic::fence(std::sync::atomic::Ordering::Acquire);
        let raw = self.region.as_slice();
        let head = read_u64_le(raw, 64).unwrap_or(0);
        let tail = read_u64_le(raw, 96).unwrap_or(0);
        (head, tail)
    }

    /// Streams raw telemetry floats into the next 64-byte-aligned SHM cognitive tensor slot without serialization.
    pub fn ingest_otel_metrics_zero_copy(
        &mut self,
        metrics: &[f32],
        source_kind: u32,
        seq: u64,
        timestamp_ns: u64,
    ) -> Result<usize> {
        if metrics.is_empty() {
            return Err(HgbError::InvalidInput("Empty OTel metrics slice".into()));
        }
        let base_ptr = self.region.base_address(0)? as *mut u8;
        if let Some(ingest_f) = self.cog_ingest_fn {
            let arr = ArrowArray::from_f32_vec(metrics.to_vec(), 0);
            let rc = unsafe {
                ingest_f(
                    base_ptr,
                    &arr as *const ArrowArray,
                    metrics.len() as i32,
                    source_kind,
                    seq,
                    timestamp_ns,
                )
            };
            if rc < 0 {
                return Err(HgbError::Execution(format!(
                    "hgb_mojo_cognitive_fabric_ingest_otel_f32 failed rc={rc}"
                )));
            }
            return Ok(rc as usize);
        }

        let (head, tail) = self.cursors();
        if head.saturating_sub(tail) >= self.capacity_slots as u64 {
            return Err(HgbError::Execution("Cognitive SHM fabric ring full".into()));
        }
        let slot_idx = (head as usize) & (self.capacity_slots - 1);
        let slot_off = 128 + slot_idx * self.slot_bytes;
        let mut proj = vec![0.0f32; self.tensor_dim];
        let n_in = metrics.len();
        if n_in == self.tensor_dim {
            for (i, &v) in metrics.iter().enumerate() {
                proj[i] = if v.is_finite() { v } else { 0.0 };
            }
        } else {
            for idx in 0..self.tensor_dim {
                let raw_v = metrics[idx % n_in];
                let safe_v = if raw_v.is_finite() { raw_v } else { 0.0 };
                let harm = if idx < n_in {
                    1.0
                } else if ((idx / n_in) & 1) == 1 {
                    0.5
                } else {
                    -0.5
                };
                proj[idx] += safe_v * harm;
            }
        }
        let norm = proj.iter().map(|v| v * v).sum::<f32>().sqrt();
        if norm > 1e-12 && norm.is_finite() {
            for v in &mut proj {
                *v /= norm;
            }
        }
        let ck = Self::fnv1a_f32(&proj);
        unsafe {
            let slot_ptr = base_ptr.add(slot_off);
            ptr::write_bytes(slot_ptr, 0, 64);
            ptr::write_unaligned(slot_ptr as *mut u32, source_kind.to_le());
            ptr::write_unaligned(slot_ptr.add(4) as *mut u32, (self.tensor_dim as u32).to_le());
            ptr::write_unaligned(slot_ptr.add(8) as *mut u32, ck.to_le());
            ptr::write_unaligned(slot_ptr.add(16) as *mut u64, seq.to_le());
            ptr::write_unaligned(slot_ptr.add(24) as *mut u64, timestamp_ns.to_le());
            ptr::write_unaligned(slot_ptr.add(32) as *mut i32, (-1i32).to_le());
            let dst_f32 = slot_ptr.add(64) as *mut f32;
            ptr::copy_nonoverlapping(proj.as_ptr(), dst_f32, self.tensor_dim);
            std::sync::atomic::fence(std::sync::atomic::Ordering::Release);
            ptr::write_unaligned(base_ptr.add(64) as *mut u64, (head + 1).to_le());
        }
        Ok(slot_idx)
    }

    /// Exports an official 80-byte Apache Arrow C Data `ArrowArray` pointing directly at the 64-byte-aligned SHM slot.
    pub fn borrow_slot_arrow_array(&self, slot_cursor: u64) -> Result<(ArrowArray, usize)> {
        let (head, _) = self.cursors();
        if slot_cursor >= head {
            return Err(HgbError::NotFound(format!(
                "Cognitive cursor {slot_cursor} >= head {head}"
            )));
        }
        let slot_idx = (slot_cursor as usize) & (self.capacity_slots - 1);
        let data_off = 128 + slot_idx * self.slot_bytes + 64;
        let data_addr = self.region.base_address(data_off)?;
        let arr = ArrowArray::borrow_mmap_primitive(
            Arc::clone(&self.region.mmap),
            self.tensor_dim as i64,
            0,
            data_addr,
            0,
        );
        Ok((arr, data_addr))
    }

    /// Routes pending cognitive tensors directly in-place through Mojo NPU SIMD kernels (or Rust parity fallback).
    pub fn route_pending_npu_zero_copy(
        &mut self,
        prototypes_flat: &[f32],
        proto_count: usize,
        cpu_temp_c: f32,
        npu_available: bool,
        gpu_vram_free_mb: f32,
        max_items: usize,
    ) -> Result<Vec<CognitiveNpuRouteReceipt>> {
        if proto_count == 0 || prototypes_flat.len() < proto_count * self.tensor_dim {
            return Err(HgbError::InvalidInput("Invalid prototype matrix dimensions".into()));
        }
        let cap = max_items.max(1);
        let base_ptr = self.region.base_address(0)? as *mut u8;

        if let Some(route_f) = self.npu_route_fn {
            let mut best_protos = vec![0i32; cap];
            let mut best_scores = vec![0.0f32; cap];
            let mut backends = vec![0i32; cap];
            let mut seqs = vec![0u64; cap];
            let rc = unsafe {
                route_f(
                    base_ptr,
                    prototypes_flat.as_ptr(),
                    proto_count as i32,
                    cpu_temp_c,
                    i32::from(npu_available),
                    gpu_vram_free_mb,
                    best_protos.as_mut_ptr(),
                    best_scores.as_mut_ptr(),
                    backends.as_mut_ptr(),
                    seqs.as_mut_ptr(),
                    cap as i32,
                )
            };
            if rc < 0 {
                return Err(HgbError::Execution(format!(
                    "hgb_mojo_npu_route_cognitive_fabric_zero_copy failed rc={rc}"
                )));
            }
            let n = rc as usize;
            return Ok((0..n)
                .map(|i| CognitiveNpuRouteReceipt {
                    seq: seqs[i],
                    best_prototype_idx: best_protos[i],
                    cosine_similarity: best_scores[i],
                    selected_backend: backends[i],
                    mojo_accelerated: true,
                })
                .collect());
        }

        let (head, tail) = self.cursors();
        if head <= tail {
            return Ok(Vec::new());
        }
        let to_route = ((head - tail) as usize).min(cap);
        let backend = if npu_available { 1 } else { 0 };
        let mut out = Vec::with_capacity(to_route);

        for k in 0..to_route {
            let slot_idx = ((tail + k as u64) as usize) & (self.capacity_slots - 1);
            let slot_off = 128 + slot_idx * self.slot_bytes;
            let raw = self.region.as_slice();
            let expected_ck = read_u32_le(raw, slot_off + 8)?;
            let seq = read_u64_le(raw, slot_off + 16)?;
            let tensor_slice = unsafe {
                std::slice::from_raw_parts(
                    base_ptr.add(slot_off + 64) as *const f32,
                    self.tensor_dim,
                )
            };
            if Self::fnv1a_f32(tensor_slice) != expected_ck {
                return Err(HgbError::Verification("Cognitive tensor checksum mismatch".into()));
            }
            let t_norm = tensor_slice.iter().map(|v| v * v).sum::<f32>().sqrt();
            let mut best_p = 0i32;
            let mut best_s = -2.0f32;
            for p in 0..proto_count {
                let prow = &prototypes_flat[p * self.tensor_dim..(p + 1) * self.tensor_dim];
                let dot: f32 = tensor_slice.iter().zip(prow.iter()).map(|(a, b)| a * b).sum();
                let p_norm = prow.iter().map(|v| v * v).sum::<f32>().sqrt();
                let denom = t_norm * p_norm;
                let sim = if denom > 1e-12 {
                    (dot / denom).clamp(-1.0, 1.0)
                } else {
                    0.0
                };
                if p == 0 || sim > best_s {
                    best_s = sim;
                    best_p = p as i32;
                }
            }
            unsafe {
                let slot_ptr = base_ptr.add(slot_off);
                ptr::write_unaligned(slot_ptr.add(12) as *mut u32, (backend as u32).to_le());
                ptr::write_unaligned(slot_ptr.add(32) as *mut i32, best_p.to_le());
                ptr::write_unaligned(slot_ptr.add(36) as *mut f32, best_s);
            }
            out.push(CognitiveNpuRouteReceipt {
                seq,
                best_prototype_idx: best_p,
                cosine_similarity: best_s,
                selected_backend: backend,
                mojo_accelerated: false,
            });
        }
        unsafe {
            std::sync::atomic::fence(std::sync::atomic::Ordering::Release);
            let prev_consumed = ptr::read_unaligned(base_ptr.add(104) as *const u64);
            ptr::write_unaligned(base_ptr.add(104) as *mut u64, prev_consumed + to_route as u64);
            ptr::write_unaligned(base_ptr.add(96) as *mut u64, tail + to_route as u64);
        }
        Ok(out)
    }
}
