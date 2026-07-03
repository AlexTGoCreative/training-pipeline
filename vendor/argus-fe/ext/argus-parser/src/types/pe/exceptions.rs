//! Exception/Unwind information type definitions

use serde::{Deserialize, Serialize};

/// Information about exception handling
#[derive(Debug, Serialize, Deserialize, Default)]
pub struct ExceptionInfo {
    /// RVA of the start of the function
    pub rva_start: Option<u32>,

    /// RVA of the end of the function
    pub rva_end: Option<u32>,

    /// Size of the exception entry
    pub size: Option<u32>,

    /// Unwind information details
    pub unwind_info: UnwindInfo,
}

/// Unwind information structure
#[derive(Debug, Serialize, Deserialize, Default)]
pub struct UnwindInfo {
    /// Flags indicating exception handler presence
    pub flags: Option<u8>,

    /// Size of the function prologue
    pub sizeof_prologue: Option<u8>,

    /// Number of unwind codes
    pub count_opcodes: Option<u8>,

    /// Frame register used
    pub frame_register: Option<u8>,

    /// Exception handler RVA (if present)
    pub exception_handler: Option<u32>,
    
    /// Chained unwind info RVA (if present)
    pub chained_info: Option<u32>,
}
