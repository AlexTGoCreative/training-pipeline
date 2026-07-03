//! Additional suspicious-API import category features
//! (category = "import_categories_ext")
//!
//! `engineering::pe::imports` already covers injection, anti_debug, crypto,
//! network, file_ops, registry, process, persistence, keylogging, and
//! privilege categories. This module adds categories not already covered:
//! service-control-manager abuse, COM/WMI usage, dynamic API resolution
//! (LoadLibrary+GetProcAddress), runtime memory-protection changes, and
//! single-instance mutex checks.

use crate::extractor::FeatureVector;
use argus_parser::PEData;
use std::collections::HashSet;
use std::sync::OnceLock;

const SUSPICIOUS_SERVICE_CONTROL: &[&str] = &[
    "openscmanager", "createservice", "startservice", "controlservice", "deleteservice",
];
const SUSPICIOUS_COM_WMI: &[&str] = &[
    "cocreateinstance", "coinitialize", "coinitializeex", "cogetclassobject",
];
const SUSPICIOUS_DYNAMIC_RESOLUTION: &[&str] = &[
    "loadlibrary", "loadlibraryex", "getprocaddress",
];
const SUSPICIOUS_MEMORY_PROTECTION: &[&str] = &[
    "virtualprotect", "virtualalloc", "virtualfree", "heapcreate",
];
const SUSPICIOUS_MUTEX_CHECK: &[&str] = &[
    "createmutex", "openmutex", "createeventa", "createeventw",
];

struct ExtCategorySets {
    service_control: HashSet<&'static str>,
    com_wmi: HashSet<&'static str>,
    dynamic_resolution: HashSet<&'static str>,
    memory_protection: HashSet<&'static str>,
    mutex_check: HashSet<&'static str>,
}

fn get_ext_category_sets() -> &'static ExtCategorySets {
    static SETS: OnceLock<ExtCategorySets> = OnceLock::new();
    SETS.get_or_init(|| ExtCategorySets {
        service_control: SUSPICIOUS_SERVICE_CONTROL.iter().copied().collect(),
        com_wmi: SUSPICIOUS_COM_WMI.iter().copied().collect(),
        dynamic_resolution: SUSPICIOUS_DYNAMIC_RESOLUTION.iter().copied().collect(),
        memory_protection: SUSPICIOUS_MEMORY_PROTECTION.iter().copied().collect(),
        mutex_check: SUSPICIOUS_MUTEX_CHECK.iter().copied().collect(),
    })
}

pub fn extract(pe_data: &PEData) -> FeatureVector {
    let mut features = FeatureVector::with_capacity(13);
    let sets = get_ext_category_sets();

    let mut service_control_count = 0usize;
    let mut com_wmi_count = 0usize;
    let mut dynamic_resolution_count = 0usize;
    let mut memory_protection_count = 0usize;
    let mut mutex_check_count = 0usize;
    let mut has_loadlibrary = false;
    let mut has_getprocaddress = false;

    for entry in pe_data.imports.iter().flat_map(|imp| &imp.entries) {
        let Some(name) = &entry.name else { continue };
        if name.is_empty() { continue; }
        let name_lower = name.to_lowercase();
        let n = name_lower.as_str();

        if sets.service_control.contains(n) { service_control_count += 1; }
        if sets.com_wmi.contains(n) { com_wmi_count += 1; }
        if sets.dynamic_resolution.contains(n) { dynamic_resolution_count += 1; }
        if sets.memory_protection.contains(n) { memory_protection_count += 1; }
        if sets.mutex_check.contains(n) { mutex_check_count += 1; }

        if n == "loadlibrary" || n == "loadlibraryex" { has_loadlibrary = true; }
        if n == "getprocaddress" { has_getprocaddress = true; }
    }

    let dynamic_resolution_combo = if has_loadlibrary && has_getprocaddress { 1.0 } else { 0.0 };
    let new_category_total_hits = (service_control_count + com_wmi_count + dynamic_resolution_count
        + memory_protection_count + mutex_check_count) as f64;

    features.push("import_categories_ext.service_control.count", service_control_count as f64);
    features.push("import_categories_ext.service_control.present", if service_control_count > 0 { 1.0 } else { 0.0 });
    features.push("import_categories_ext.com_wmi.count", com_wmi_count as f64);
    features.push("import_categories_ext.com_wmi.present", if com_wmi_count > 0 { 1.0 } else { 0.0 });
    features.push("import_categories_ext.dynamic_resolution.count", dynamic_resolution_count as f64);
    features.push("import_categories_ext.dynamic_resolution.present", if dynamic_resolution_count > 0 { 1.0 } else { 0.0 });
    features.push("import_categories_ext.dynamic_resolution.loadlibrary_and_getprocaddress", dynamic_resolution_combo);
    features.push("import_categories_ext.memory_protection.count", memory_protection_count as f64);
    features.push("import_categories_ext.memory_protection.present", if memory_protection_count > 0 { 1.0 } else { 0.0 });
    features.push("import_categories_ext.mutex_check.count", mutex_check_count as f64);
    features.push("import_categories_ext.mutex_check.present", if mutex_check_count > 0 { 1.0 } else { 0.0 });
    features.push("import_categories_ext.summary.new_category_total_hits", new_category_total_hits);
    features.push("import_categories_ext.summary.new_category_types_hit",
        [service_control_count, com_wmi_count, dynamic_resolution_count, memory_protection_count, mutex_check_count]
            .iter().filter(|&&c| c > 0).count() as f64);

    features
}
