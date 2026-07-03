use crate::types::pe::optional_header::OptionalHeaderInfo;
use lief::pe::Binary;
use lief::pe::headers::{DllCharacteristics, Subsystem};
use crate::parse::errors::{ErrorCollector, BinaryComponent, collect_component_part};

/// Mapping of DLL characteristics flags to string names
const DLL_CHARACTERISTIC_FLAGS: &[(DllCharacteristics, &str)] = &[
    (DllCharacteristics::HIGH_ENTROPY_VA, "HIGH_ENTROPY_VA"),
    (DllCharacteristics::DYNAMIC_BASE, "DYNAMIC_BASE"),
    (DllCharacteristics::FORCE_INTEGRITY, "FORCE_INTEGRITY"),
    (DllCharacteristics::NX_COMPAT, "NX_COMPAT"),
    (DllCharacteristics::NO_ISOLATION, "NO_ISOLATION"),
    (DllCharacteristics::NO_SEH, "NO_SEH"),
    (DllCharacteristics::NO_BIND, "NO_BIND"),
    (DllCharacteristics::APPCONTAINER, "APPCONTAINER"),
    (DllCharacteristics::WDM_DRIVER, "WDM_DRIVER"),
    (DllCharacteristics::GUARD_CF, "GUARD_CF"),
    (DllCharacteristics::TERMINAL_SERVER_AWARE, "TERMINAL_SERVER_AWARE"),
];

/// Mapping of Subsystem enum values to string names
const SUBSYSTEM_NAMES: &[(Subsystem, &str)] = &[
    (Subsystem::NATIVE, "NATIVE"),
    (Subsystem::WINDOWS_GUI, "WINDOWS_GUI"),
    (Subsystem::WINDOWS_CUI, "WINDOWS_CUI"),
    (Subsystem::OS2_CUI, "OS2_CUI"),
    (Subsystem::POSIX_CUI, "POSIX_CUI"),
    (Subsystem::NATIVE_WINDOWS, "NATIVE_WINDOWS"),
    (Subsystem::WINDOWS_CE_GUI, "WINDOWS_CE_GUI"),
    (Subsystem::EFI_APPLICATION, "EFI_APPLICATION"),
    (Subsystem::EFI_BOOT_SERVICE_DRIVER, "EFI_BOOT_SERVICE_DRIVER"),
    (Subsystem::EFI_RUNTIME_DRIVER, "EFI_RUNTIME_DRIVER"),
    (Subsystem::EFI_ROM, "EFI_ROM"),
    (Subsystem::XBOX, "XBOX"),
    (Subsystem::WINDOWS_BOOT_APPLICATION, "WINDOWS_BOOT_APPLICATION"),
];

/// Extract optional header information from the PE binary
///
/// Returns optional header with default values for any fields that fail to extract.
pub fn extract_optional_header(binary: &Binary, error_collector: &mut ErrorCollector) -> OptionalHeaderInfo {
    let opt_header = collect_component_part(BinaryComponent::PEOptionalHeader, error_collector, || {
        Some(binary.optional_header())
    });
    
    let opt_header = match opt_header {
        Some(h) => h,
        None => return OptionalHeaderInfo::default(),
    };
    
    let mut optional_header_info = OptionalHeaderInfo::default();
    
    // Basic version information
    optional_header_info.major_linker_version = Some(opt_header.major_linker_version());
    optional_header_info.minor_linker_version = Some(opt_header.minor_linker_version());
    
    // Size information
    optional_header_info.sizeof_code = Some(opt_header.sizeof_code());
    optional_header_info.sizeof_initialized_data = Some(opt_header.sizeof_initialized_data());
    optional_header_info.sizeof_uninitialized_data = Some(opt_header.sizeof_uninitialized_data());
    
    // Address information
    optional_header_info.addressof_entrypoint = Some(opt_header.addressof_entrypoint());
    optional_header_info.baseof_code = Some(opt_header.baseof_code());
    optional_header_info.imagebase = Some(opt_header.imagebase());
    
    // Alignment information
    optional_header_info.section_alignment = Some(opt_header.section_alignment());
    optional_header_info.file_alignment = Some(opt_header.file_alignment());
    
    // Version numbers
    optional_header_info.major_operating_system_version = Some(opt_header.major_operating_system_version());
    optional_header_info.minor_operating_system_version = Some(opt_header.minor_operating_system_version());
    optional_header_info.major_image_version = Some(opt_header.major_image_version());
    optional_header_info.minor_image_version = Some(opt_header.minor_image_version());
    optional_header_info.major_subsystem_version = Some(opt_header.major_subsystem_version());
    optional_header_info.minor_subsystem_version = Some(opt_header.minor_subsystem_version());
    
    // Reserved and size fields
    optional_header_info.win32_version_value = Some(opt_header.win32_version_value());
    optional_header_info.sizeof_image = Some(opt_header.sizeof_image());
    optional_header_info.sizeof_headers = Some(opt_header.sizeof_headers());
    optional_header_info.checksum = Some(opt_header.checksum());
    
    // Subsystem
    let subsystem = opt_header.subsystem();

    // Default to UNKNOWN, then search for match in known subsystems
    let mut subsystem_str = "UNKNOWN";
    for (s, name) in SUBSYSTEM_NAMES.iter() {
        if *s == subsystem {
            subsystem_str = *name;
            break;
        }
    }
    optional_header_info.subsystem = subsystem_str;
    
    // DLL characteristics
    let dll_chars = opt_header.dll_characteristics();

    // Extract individual DLL characteristics flags
    let mut characteristics_list = Vec::with_capacity(5);
    for (flag, name) in DLL_CHARACTERISTIC_FLAGS.iter() {
        if dll_chars.contains(*flag) {
            characteristics_list.push(*name);
        }
    }
    optional_header_info.dll_characteristics_list = characteristics_list;
    
    // Stack and heap sizes
    optional_header_info.sizeof_stack_reserve = Some(opt_header.sizeof_stack_reserve());
    optional_header_info.sizeof_stack_commit = Some(opt_header.sizeof_stack_commit());
    optional_header_info.sizeof_heap_reserve = Some(opt_header.sizeof_heap_reserve());
    optional_header_info.sizeof_heap_commit = Some(opt_header.sizeof_heap_commit());
    
    // Reserved and directory count
    optional_header_info.loader_flags = Some(opt_header.loader_flags());
    optional_header_info.numberof_rva_and_size = Some(opt_header.numberof_rva_and_size());
    
    optional_header_info
}
