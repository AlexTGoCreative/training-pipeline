//! Debug information extraction from PE binaries

use lief::pe::Binary as PEBinary;
use lief::pe::debug::{Entries, DebugEntry as LiefDebugEntry, Type, ExtendedDLLCharacteristics};
use crate::types::pe::debug::*;
use crate::parse::errors::{ErrorCollector, BinaryComponent, collect_component_part};

/// Extract all debug entries from the PE binary
pub fn extract_debug(pe: &PEBinary, error_collector: &mut ErrorCollector) -> DebugInfo {
    let mut debug_info = DebugInfo::default();
    
    let debug_result = collect_component_part(BinaryComponent::PEDebug, error_collector, || Some(pe.debug()));
    
    if let Some(debug_iter) = debug_result {
        for entry in debug_iter {
        let sizeof_data = Some(entry.sizeof_data());
        let debug_type = Some(debug_type_to_string(entry.get_type()));

        match entry {
            Entries::CodeViewPDB(cv) => {
                debug_info.code_view = DebugEntryCodeView {
                    debug_type,
                    sizeof_data,
                    guid: Some(cv.guid()),
                    age: Some(cv.age()),
                    filename: Some(cv.filename()),
                };
            },
            Entries::Pogo(pogo) => {
                debug_info.pogo = DebugEntryPogo {
                    debug_type,
                    sizeof_data,
                    entries: pogo.entries()
                        .map(|e| PogoEntryInfo {
                            size: Some(e.size()),
                            name: Some(e.name()),
                        })
                        .collect(),
                };
            },
            Entries::Repro(_repro) => {
                debug_info.repro = DebugEntryRepro {
                    debug_type,
                    sizeof_data,
                };
            },
            Entries::PDBChecksum(pdb) => {
                debug_info.pdb_checksum = DebugEntryPdbChecksum {
                    debug_type,
                    sizeof_data,
                    algorithm: Some(match pdb.algorithm() {
                        lief::pe::debug::ChecksumAlgorithm::SHA256 => "SHA256",
                        lief::pe::debug::ChecksumAlgorithm::UNKNOWN(_) => "UNKNOWN",
                    }),
                };
            },
            Entries::VCFeature(vc) => {
                debug_info.vc_feature = DebugEntryVcFeature {
                    debug_type,
                    sizeof_data,
                    pre_vcpp: Some(vc.pre_vcpp()),
                    c_cpp: Some(vc.c_cpp()),
                    gs: Some(vc.gs()),
                    sdl: Some(vc.sdl()),
                    guards: Some(vc.guards()),
                };
            },
            Entries::ExDllCharacteristics(ex) => {
                debug_info.ex_dll_characteristics = DebugEntryExDllCharacteristics {
                    debug_type,
                    sizeof_data,
                    extended_characteristics: extended_dll_characteristics_to_list(ex.characteristics()),
                };
            },
            Entries::FPO(fpo) => {
                debug_info.fpo = DebugEntryFpo {
                    debug_type,
                    sizeof_data,
                    entries: fpo.entries()
                        .map(|e| FPOEntryInfo {
                            proc_size: Some(e.proc_size()),
                            nb_locals: Some(e.nb_locals()),
                            prolog_size: Some(e.prolog_size()),
                            use_seh: Some(e.use_seh()),
                            use_bp: Some(e.use_bp()),
                        })
                        .collect(),
                };
            },
            _ => {
                // For Generic or any other type
                debug_info.generic = DebugEntryGeneric {
                    debug_type,
                    sizeof_data,
                };
            }
        }
    }
    }

    debug_info
}

/// Convert Debug Type enum to string
fn debug_type_to_string(debug_type: Type) -> &'static str {
    match debug_type {
        Type::COFF => "COFF",
        Type::CODEVIEW => "CODEVIEW",
        Type::FPO => "FPO",
        Type::MISC => "MISC",
        Type::EXCEPTION => "EXCEPTION",
        Type::FIXUP => "FIXUP",
        Type::OMAP_TO_SRC => "OMAP_TO_SRC",
        Type::OMAP_FROM_SRC => "OMAP_FROM_SRC",
        Type::BORLAND => "BORLAND",
        Type::RESERVED10 => "RESERVED10",
        Type::CLSID => "CLSID",
        Type::VC_FEATURE => "VC_FEATURE",
        Type::POGO => "POGO",
        Type::ILTCG => "ILTCG",
        Type::MPX => "MPX",
        Type::REPRO => "REPRO",
        Type::PDBCHECKSUM => "PDBCHECKSUM",
        Type::EX_DLLCHARACTERISTICS => "EX_DLLCHARACTERISTICS",
        Type::UNKNOWN(_) => "UNKNOWN",
    }
}

/// Convert ExtendedDLLCharacteristics flags to string list
fn extended_dll_characteristics_to_list(chars: ExtendedDLLCharacteristics) -> Vec<&'static str> {
    let mut list = Vec::with_capacity(5);
    
    if chars.contains(ExtendedDLLCharacteristics::CET_COMPAT) {
        list.push("CET_COMPAT");
    }
    if chars.contains(ExtendedDLLCharacteristics::CET_COMPAT_STRICT_MODE) {
        list.push("CET_COMPAT_STRICT_MODE");
    }
    if chars.contains(ExtendedDLLCharacteristics::CET_SET_CONTEXT_IP_VALIDATION_RELAXED_MODE) {
        list.push("CET_SET_CONTEXT_IP_VALIDATION_RELAXED_MODE");
    }
    if chars.contains(ExtendedDLLCharacteristics::CET_DYNAMIC_APIS_ALLOW_IN_PROC) {
        list.push("CET_DYNAMIC_APIS_ALLOW_IN_PROC");
    }
    if chars.contains(ExtendedDLLCharacteristics::CET_RESERVED_1) {
        list.push("CET_RESERVED_1");
    }
    if chars.contains(ExtendedDLLCharacteristics::CET_RESERVED_2) {
        list.push("CET_RESERVED_2");
    }
    if chars.contains(ExtendedDLLCharacteristics::FORWARD_CFI_COMPAT) {
        list.push("FORWARD_CFI_COMPAT");
    }
    if chars.contains(ExtendedDLLCharacteristics::HOTPATCH_COMPATIBLE) {
        list.push("HOTPATCH_COMPATIBLE");
    }
    
    list
}
