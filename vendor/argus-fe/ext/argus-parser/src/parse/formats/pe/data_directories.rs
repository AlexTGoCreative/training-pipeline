//! PE data directories extraction module
//! 
//! Extracts data directory information (IMAGE_DATA_DIRECTORY array).

use lief::pe::Binary;
use lief::pe::data_directory::Type;
use crate::types::pe::data_directories::DataDirectoryInfo;
use crate::parse::errors::{ErrorCollector, BinaryComponent, collect_component_part};

/// Mapping of data directory types to string names
const DATA_DIRECTORY_TYPES: &[(Type, &str)] = &[
    (Type::EXPORT_TABLE, "EXPORT_TABLE"),
    (Type::IMPORT_TABLE, "IMPORT_TABLE"),
    (Type::RESOURCE_TABLE, "RESOURCE_TABLE"),
    (Type::EXCEPTION_TABLE, "EXCEPTION_TABLE"),
    (Type::CERTIFICATE_TABLE, "CERTIFICATE_TABLE"),
    (Type::BASE_RELOCATION_TABLE, "BASE_RELOCATION_TABLE"),
    (Type::DEBUG_DIR, "DEBUG_DIR"),
    (Type::ARCHITECTURE, "ARCHITECTURE"),
    (Type::GLOBAL_PTR, "GLOBAL_PTR"),
    (Type::TLS_TABLE, "TLS_TABLE"),
    (Type::LOAD_CONFIG_TABLE, "LOAD_CONFIG_TABLE"),
    (Type::BOUND_IMPORT, "BOUND_IMPORT"),
    (Type::IAT, "IAT"),
    (Type::DELAY_IMPORT_DESCRIPTOR, "DELAY_IMPORT_DESCRIPTOR"),
    (Type::CLR_RUNTIME_HEADER, "CLR_RUNTIME_HEADER"),
    (Type::RESERVED, "RESERVED"),
];

/// Extract data directories information from a PE binary
/// 
/// Returns a vector of data directory entries.
pub fn extract_data_directories(pe: &Binary, error_collector: &mut ErrorCollector) -> Vec<DataDirectoryInfo> {
    let dirs_result = collect_component_part(BinaryComponent::PEDataDirectories, error_collector, || Some(pe.data_directories()));
    
    match dirs_result {
        Some(dirs_iter) => {
            let mut directories = Vec::new();
            
            for dir in dirs_iter {
                let mut dir_info = DataDirectoryInfo::default();
                
                // Get the type and convert to string
                let dir_type_value: u32 = dir.get_type().into();
                if (dir_type_value as usize) < DATA_DIRECTORY_TYPES.len() {
                    dir_info.r#type = Some(DATA_DIRECTORY_TYPES[dir_type_value as usize].1);
                } else {
                    dir_info.r#type = Some("UNKNOWN");
                }
                
                // Get RVA and size
                dir_info.rva = Some(dir.rva());
                dir_info.size = Some(dir.size());
                
                directories.push(dir_info);
            }
            
            directories
        }
        None => Vec::new(),
    }
}