//! Import table feature extraction for PE files
//! Extracts features from PE import tables including suspicious API analysis.

use crate::extractor::FeatureVector;
use argus_parser::PEData;
use argus_parser::toolkit::{encoding, stats};
use std::collections::HashSet;
use std::sync::OnceLock;

/// Standard Windows system DLLs
const KNOWN_SYSTEM_DLLS: &[&str] = &[
    // core OS
    "kernel32.dll", "kernelbase.dll", "ntdll.dll",
    // user interface
    "user32.dll", "gdi32.dll", "comctl32.dll", "comdlg32.dll",
    // security & crypto
    "advapi32.dll", "crypt32.dll", "bcrypt.dll", "ncrypt.dll",
    "wintrust.dll", "secur32.dll",
    // runtime
    "msvcrt.dll", "ucrtbase.dll", "vcruntime140.dll", "msvcp140.dll",
    // shell
    "shell32.dll", "shlwapi.dll", "ole32.dll", "oleaut32.dll",
    // networking
    "ws2_32.dll", "wsock32.dll", "wininet.dll", "winhttp.dll",
    "urlmon.dll", "iphlpapi.dll", "dnsapi.dll",
    // system services
    "rpcrt4.dll", "setupapi.dll", "version.dll", "psapi.dll",
    "dbghelp.dll", "netapi32.dll", "wtsapi32.dll", "cabinet.dll",
    "mpr.dll",
];

/// DLLs whose presence individually carries security signal
/// Each tuple is (dll_name, feature_key) to avoid format!() in loops
const NOTABLE_DLLS_BEFORE_BOUND: &[(&str, &str)] = &[
    ("bcrypt.dll", "imports.import_table_info.has_bcrypt_dll"),
];
const NOTABLE_DLLS_AFTER_BOUND: &[(&str, &str)] = &[
    ("cabinet.dll", "imports.import_table_info.has_cabinet_dll"),
    ("crypt32.dll", "imports.import_table_info.has_crypt32_dll"),
    ("dbghelp.dll", "imports.import_table_info.has_dbghelp_dll"),
    ("ntdll.dll", "imports.import_table_info.has_ntdll_dll"),
    ("urlmon.dll", "imports.import_table_info.has_urlmon_dll"),
    ("winhttp.dll", "imports.import_table_info.has_winhttp_dll"),
    ("wininet.dll", "imports.import_table_info.has_wininet_dll"),
    ("ws2_32.dll", "imports.import_table_info.has_ws2_32_dll"),
];

/// Subsets for aggregate counts
const NETWORK_DLLS: &[&str] = &["ws2_32.dll", "wininet.dll", "winhttp.dll", "urlmon.dll"];
const CRYPTO_DLLS: &[&str] = &["crypt32.dll", "bcrypt.dll"];

/// Suspicious APIs by category (names lowercase for case-insensitive matching)
const SUSPICIOUS_INJECTION: &[&str] = &[
    "virtualallocex", "writeprocessmemory", "createremotethread",
    "ntcreatethread", "ntcreateprocess", "zwcreatethread",
    "rtlcreateuserthread", "setwindowshookex", "queueuserapc"
];
const SUSPICIOUS_ANTI_DEBUG: &[&str] = &[
    "isdebuggerpresent", "checkremotedebuggerpresent", "ntqueryinformationprocess",
    "outputdebugstring", "ntsetinformationthread", "ntqueryobject"
];
const SUSPICIOUS_CRYPTO: &[&str] = &[
    "cryptencrypt", "cryptdecrypt", "cryptacquirecontext", "cryptcreatekey",
    "cryptgenrandom", "crypthashdata", "bcryptencrypt", "bcryptdecrypt"
];
const SUSPICIOUS_NETWORK: &[&str] = &[
    "internetopen", "internetopenurl", "internetreadfile", "httpsendrequestex",
    "wsastartup", "socket", "connect", "send", "recv", "accept", "bind", "listen"
];
const SUSPICIOUS_FILE_OPS: &[&str] = &[
    "createfile", "writefile", "readfile", "deletefile", "copyfile", "movefile",
    "createfilemapping", "mapviewoffile", "findfirstfile", "findnextfile"
];
const SUSPICIOUS_REGISTRY: &[&str] = &[
    "regopenkeyex", "regsetvalueex", "regqueryvalueex", "regdeletekey",
    "regdeletekeyvalue", "regcreatekey", "regcreatekeyex"
];
const SUSPICIOUS_PROCESS: &[&str] = &[
    "createprocess", "createprocessinternal", "openprocess", "terminateprocess",
    "suspendthread", "resumethread", "getthreadcontext", "setthreadcontext"
];
const SUSPICIOUS_PERSISTENCE: &[&str] = &[
    "createservice", "startservice", "openservice", "createtoolhelp32snapshot",
    "writeprocessmemory", "setwindowshookex"
];
const SUSPICIOUS_KEYLOGGING: &[&str] = &[
    "getkeystate", "getasynckeystate", "setwindowshookex", "getforegroundwindow",
    "getwindowtext"
];
const SUSPICIOUS_PRIVILEGE: &[&str] = &[
    "adjusttokenprivileges", "lookupprivilegevalue", "openprocesstoken",
    "impersonateloggedonuser", "reverttoself"
];

const NUM_MURMURHASH_BINS: u32 = 16;

/// Lazy-initialized HashSet for fast suspicious API lookup
fn get_suspicious_api_sets() -> &'static SuspiciousApiSets {
    static SETS: OnceLock<SuspiciousApiSets> = OnceLock::new();
    SETS.get_or_init(|| {
        SuspiciousApiSets {
            injection: SUSPICIOUS_INJECTION.iter().copied().collect(),
            anti_debug: SUSPICIOUS_ANTI_DEBUG.iter().copied().collect(),
            crypto: SUSPICIOUS_CRYPTO.iter().copied().collect(),
            network: SUSPICIOUS_NETWORK.iter().copied().collect(),
            file_ops: SUSPICIOUS_FILE_OPS.iter().copied().collect(),
            registry: SUSPICIOUS_REGISTRY.iter().copied().collect(),
            process: SUSPICIOUS_PROCESS.iter().copied().collect(),
            persistence: SUSPICIOUS_PERSISTENCE.iter().copied().collect(),
            keylogging: SUSPICIOUS_KEYLOGGING.iter().copied().collect(),
            privilege: SUSPICIOUS_PRIVILEGE.iter().copied().collect(),
        }
    })
}

struct SuspiciousApiSets {
    injection: HashSet<&'static str>,
    anti_debug: HashSet<&'static str>,
    crypto: HashSet<&'static str>,
    network: HashSet<&'static str>,
    file_ops: HashSet<&'static str>,
    registry: HashSet<&'static str>,
    process: HashSet<&'static str>,
    persistence: HashSet<&'static str>,
    keylogging: HashSet<&'static str>,
    privilege: HashSet<&'static str>,
}

pub fn extract(pe_data: &PEData) -> FeatureVector {
    let mut features = FeatureVector::with_capacity(70);
    let imports = &pe_data.imports;

    extract_import_entry_info(imports, &mut features);
    extract_import_table_info(imports, &mut features);

    features
}

fn extract_import_table_info(
    imports: &[argus_parser::types::pe::imports::ImportInfo],
    features: &mut FeatureVector,
) {
    let num_libs = imports.len();
    let mut import_counts: Vec<i64> = Vec::with_capacity(num_libs);
    let mut dll_names: Vec<String> = Vec::with_capacity(num_libs);
    let mut known_count: u32 = 0;
    let mut unknown_names: Vec<String> = Vec::with_capacity(num_libs);
    let mut has_bound = false;

    for imp in imports {
        let entry_count = imp.entries.len();
        import_counts.push(entry_count as i64);

        let name = imp.name.as_deref().unwrap_or("").trim().to_lowercase();
        if !name.is_empty() {
            if KNOWN_SYSTEM_DLLS.contains(&name.as_str()) {
                known_count += 1;
                dll_names.push(name);
            } else {
                dll_names.push(name.clone());
                unknown_names.push(name);
            }
        }

        if !has_bound {
            if let Some(ts) = imp.timedatestamp {
                if ts != 0 {
                    has_bound = true;
                }
            }
        }
    }

    let total_imports: i64 = import_counts.iter().sum();
    let avg_imports_per_library = if num_libs > 0 { stats::avg_i64(&import_counts) } else { 0.0 };
    let max_imports_per_library = if num_libs > 0 { *import_counts.iter().max().unwrap() as f64 } else { 0.0 };

    let unknown_dll_count = unknown_names.len();

    let (unknown_dll_bins_mode, unknown_dll_bins_avg, unknown_dll_bins_max) = if !unknown_names.is_empty() {
        let unknown_bins: Vec<i64> = unknown_names.iter()
            .map(|n| encoding::murmurhash_str(n, NUM_MURMURHASH_BINS) as i64)
            .collect();
        (
            stats::mode(&unknown_bins).unwrap_or(0) as f64,
            stats::avg_i64(&unknown_bins),
            *unknown_bins.iter().max().unwrap() as f64,
        )
    } else {
        (0.0, 0.0, 0.0)
    };

    let dll_set: HashSet<&str> = dll_names.iter().map(|s| s.as_str()).collect();

    let network_dll_count = NETWORK_DLLS.iter().filter(|&&d| dll_set.contains(d)).count();
    let crypto_dll_count = CRYPTO_DLLS.iter().filter(|&&d| dll_set.contains(d)).count();

    features.push("imports.import_table_info.avg_imports_per_library",    avg_imports_per_library);
    features.push("imports.import_table_info.crypto_dll_count",           crypto_dll_count as f64);
    for &(dll_name, feature_key) in NOTABLE_DLLS_BEFORE_BOUND {
        features.push(feature_key, if dll_set.contains(dll_name) { 1.0 } else { 0.0 });
    }
    features.push("imports.import_table_info.has_bound_imports",          if has_bound { 1.0 } else { 0.0 });
    for &(dll_name, feature_key) in NOTABLE_DLLS_AFTER_BOUND {
        features.push(feature_key, if dll_set.contains(dll_name) { 1.0 } else { 0.0 });
    }
    features.push("imports.import_table_info.known_dll_count",            known_count as f64);
    features.push("imports.import_table_info.max_imports_per_library",    max_imports_per_library);
    features.push("imports.import_table_info.network_dll_count",          network_dll_count as f64);
    features.push("imports.import_table_info.num_libraries",              num_libs as f64);
    features.push("imports.import_table_info.total_imports",              total_imports as f64);
    features.push("imports.import_table_info.unknown_dll_bins_avg",       unknown_dll_bins_avg);
    features.push("imports.import_table_info.unknown_dll_bins_max",       unknown_dll_bins_max);
    features.push("imports.import_table_info.unknown_dll_bins_mode",      unknown_dll_bins_mode);
    features.push("imports.import_table_info.unknown_dll_count",          unknown_dll_count as f64);
}

fn extract_import_entry_info(
    imports: &[argus_parser::types::pe::imports::ImportInfo],
    features: &mut FeatureVector,
) {
    let mut ordinal_count: u32 = 0;
    let mut named_count: u32 = 0;
    let mut unique_names: HashSet<String> = HashSet::new();
    let mut all_names: Vec<String> = Vec::new();  // All names containing duplictates
    let mut all_names_lower: Vec<String> = Vec::new();  // Pre-lowercased for fast suspicious API lookup

    // Flatten nested loops using iterator adapters
    for entry in imports.iter().flat_map(|imp| &imp.entries) {
        if entry.is_ordinal.unwrap_or(false) {
            ordinal_count += 1;
        } else {
            named_count += 1;
        }
        if let Some(name) = &entry.name {
            if !name.is_empty() {
                unique_names.insert(name.clone());
                all_names.push(name.clone());
                all_names_lower.push(name.to_lowercase());
            }
        }
    }

    let total = ordinal_count + named_count;
    let ordinal_import_ratio = if total > 0 { ordinal_count as f64 / total as f64 } else { 0.0 };
    let unique_function_count = unique_names.len();

    // Suspicious API analysis
    let mut injection_count = 0;
    let mut anti_debug_count = 0;
    let mut crypto_count = 0;
    let mut network_count = 0;
    let mut file_ops_count = 0;
    let mut registry_count = 0;
    let mut process_count = 0;
    let mut persistence_count = 0;
    let mut keylogging_count = 0;
    let mut privilege_count = 0;

    let mut has_virtualallocex = 0.0;
    let mut has_writeprocessmemory = 0.0;
    let mut has_createremotethread = 0.0;
    let mut has_ntcreatethread = 0.0;
    let mut has_rtlcreateuserthread = 0.0;
    let mut has_createprocess = 0.0;
    let mut has_adjusttokenprivileges = 0.0;
    let mut has_regsetvalueex = 0.0;

    // Get precomputed suspicious API sets
    let api_sets = get_suspicious_api_sets();

    for name_lower in &all_names_lower {
        let name_str = name_lower.as_str();

        // Check categories using HashSet contains
        if api_sets.injection.contains(name_str) { injection_count += 1; }
        if api_sets.anti_debug.contains(name_str) { anti_debug_count += 1; }
        if api_sets.crypto.contains(name_str) { crypto_count += 1; }
        if api_sets.network.contains(name_str) { network_count += 1; }
        if api_sets.file_ops.contains(name_str) { file_ops_count += 1; }
        if api_sets.registry.contains(name_str) { registry_count += 1; }
        if api_sets.process.contains(name_str) { process_count += 1; }
        if api_sets.persistence.contains(name_str) { persistence_count += 1; }
        if api_sets.keylogging.contains(name_str) { keylogging_count += 1; }
        if api_sets.privilege.contains(name_str) { privilege_count += 1; }

        // Check high-risk APIs
        match name_str {
            "virtualallocex" => has_virtualallocex = 1.0,
            "writeprocessmemory" => has_writeprocessmemory = 1.0,
            "createremotethread" => has_createremotethread = 1.0,
            "ntcreatethread" => has_ntcreatethread = 1.0,
            "rtlcreateuserthread" => has_rtlcreateuserthread = 1.0,
            "createprocess" => has_createprocess = 1.0,
            "adjusttokenprivileges" => has_adjusttokenprivileges = 1.0,
            "regsetvalueex" => has_regsetvalueex = 1.0,
            _ => {}
        }
    }

    // Function name diversity via murmurhash bins
    // uses all_names (with duplicates), not unique names
    let (function_name_bins_mode, function_name_bins_avg, function_name_bins_max) = if !all_names.is_empty() {
        let name_bins: Vec<i64> = all_names.iter()
            .map(|n| encoding::murmurhash_str(n, NUM_MURMURHASH_BINS) as i64)
            .collect();
        (
            stats::mode(&name_bins).unwrap_or(0) as f64,
            stats::avg_i64(&name_bins),
            *name_bins.iter().max().unwrap() as f64,
        )
    } else {
        (0.0, 0.0, 0.0)
    };

    // push all features in alphabetical order
    features.push("imports.import_entry_info.function_name_bins_avg",          function_name_bins_avg);
    features.push("imports.import_entry_info.function_name_bins_max",          function_name_bins_max);
    features.push("imports.import_entry_info.function_name_bins_mode",         function_name_bins_mode);
    features.push("imports.import_entry_info.has_adjusttokenprivileges",       has_adjusttokenprivileges);
    features.push("imports.import_entry_info.has_createprocess",               has_createprocess);
    features.push("imports.import_entry_info.has_createremotethread",          has_createremotethread);
    features.push("imports.import_entry_info.has_ntcreatethread",              has_ntcreatethread);
    features.push("imports.import_entry_info.has_regsetvalueex",               has_regsetvalueex);
    features.push("imports.import_entry_info.has_rtlcreateuserthread",         has_rtlcreateuserthread);
    features.push("imports.import_entry_info.has_suspicious_anti_debug",       if anti_debug_count > 0 { 1.0 } else { 0.0 });
    features.push("imports.import_entry_info.has_suspicious_crypto",           if crypto_count > 0 { 1.0 } else { 0.0 });
    features.push("imports.import_entry_info.has_suspicious_file_ops",         if file_ops_count > 0 { 1.0 } else { 0.0 });
    features.push("imports.import_entry_info.has_suspicious_injection",        if injection_count > 0 { 1.0 } else { 0.0 });
    features.push("imports.import_entry_info.has_suspicious_keylogging",       if keylogging_count > 0 { 1.0 } else { 0.0 });
    features.push("imports.import_entry_info.has_suspicious_network",          if network_count > 0 { 1.0 } else { 0.0 });
    features.push("imports.import_entry_info.has_suspicious_persistence",      if persistence_count > 0 { 1.0 } else { 0.0 });
    features.push("imports.import_entry_info.has_suspicious_privilege",        if privilege_count > 0 { 1.0 } else { 0.0 });
    features.push("imports.import_entry_info.has_suspicious_process",          if process_count > 0 { 1.0 } else { 0.0 });
    features.push("imports.import_entry_info.has_suspicious_registry",         if registry_count > 0 { 1.0 } else { 0.0 });
    features.push("imports.import_entry_info.has_virtualallocex",              has_virtualallocex);
    features.push("imports.import_entry_info.has_writeprocessmemory",          has_writeprocessmemory);
    features.push("imports.import_entry_info.named_import_count",              named_count as f64);
    features.push("imports.import_entry_info.ordinal_import_count",            ordinal_count as f64);
    features.push("imports.import_entry_info.ordinal_import_ratio",            ordinal_import_ratio);
    features.push("imports.import_entry_info.suspicious_anti_debug_count",     anti_debug_count as f64);
    features.push("imports.import_entry_info.suspicious_crypto_count",         crypto_count as f64);
    features.push("imports.import_entry_info.suspicious_file_ops_count",       file_ops_count as f64);
    features.push("imports.import_entry_info.suspicious_injection_count",      injection_count as f64);
    features.push("imports.import_entry_info.suspicious_keylogging_count",     keylogging_count as f64);
    features.push("imports.import_entry_info.suspicious_network_count",        network_count as f64);
    features.push("imports.import_entry_info.suspicious_persistence_count",    persistence_count as f64);
    features.push("imports.import_entry_info.suspicious_privilege_count",      privilege_count as f64);
    features.push("imports.import_entry_info.suspicious_process_count",        process_count as f64);
    features.push("imports.import_entry_info.suspicious_registry_count",       registry_count as f64);
    features.push("imports.import_entry_info.unique_function_count",           unique_function_count as f64);
}
