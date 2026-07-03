//! PE Optional header types
//! 
//! Contains structures for the optional header (IMAGE_OPTIONAL_HEADER)

use serde::{Deserialize, Serialize};

/// Optional header information
#[derive(Debug, Serialize, Deserialize, Default)]
pub struct OptionalHeaderInfo {
    
    /// The linker major version
    pub major_linker_version: Option<u8>,
    
    /// The linker minor version
    pub minor_linker_version: Option<u8>,
    
    /// The size of the code section or sum of all code sections
    pub sizeof_code: Option<u32>,
    
    /// The size of the initialized data section(s)
    pub sizeof_initialized_data: Option<u32>,
    
    /// The size of the uninitialized data section(s)
    pub sizeof_uninitialized_data: Option<u32>,
    
    /// The address of the entry point relative to the image base
    pub addressof_entrypoint: Option<u32>,
    
    /// Address relative to the imagebase where the binary's code starts
    pub baseof_code: Option<u32>,
    
    /// The preferred base address when mapping the binary in memory
    pub imagebase: Option<u64>,
    
    /// The alignment of sections when loaded into memory
    pub section_alignment: Option<u32>,
    
    /// The section's file alignment
    pub file_alignment: Option<u32>,
    
    /// The major version number of the required operating system
    pub major_operating_system_version: Option<u16>,
    
    /// The minor version number of the required operating system
    pub minor_operating_system_version: Option<u16>,
    
    /// The major version number of the image
    pub major_image_version: Option<u16>,
    
    /// The minor version number of the image
    pub minor_image_version: Option<u16>,
    
    /// The major version number of the subsystem
    pub major_subsystem_version: Option<u16>,
    
    /// The minor version number of the subsystem
    pub minor_subsystem_version: Option<u16>,
    
    /// Reserved value (should be 0)
    pub win32_version_value: Option<u32>,
    
    /// The size of the image, including all headers, as loaded in memory
    pub sizeof_image: Option<u32>,
    
    /// Size of headers rounded up to a multiple of file_alignment
    pub sizeof_headers: Option<u32>,
    
    /// The image file checksum
    pub checksum: Option<u32>,
    
    /// Target subsystem (e.g., WINDOWS_GUI, WINDOWS_CUI)
    pub subsystem: &'static str,
    
    /// Human-readable list of DLL characteristics
    pub dll_characteristics_list: Vec<&'static str>,
    
    /// Size of the stack to reserve
    pub sizeof_stack_reserve: Option<u64>,
    
    /// Size of the stack to commit
    pub sizeof_stack_commit: Option<u64>,
    
    /// Size of the heap to reserve
    pub sizeof_heap_reserve: Option<u64>,
    
    /// Size of the heap to commit
    pub sizeof_heap_commit: Option<u64>,
    
    /// Reserved value (should be 0)
    pub loader_flags: Option<u32>,
    
    /// The number of data directories that follow this header
    pub numberof_rva_and_size: Option<u32>,
}
