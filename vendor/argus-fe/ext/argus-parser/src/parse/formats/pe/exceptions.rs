//! Exception/Unwind information extraction module
//!
//! Extracts exception handling and unwind information from PE binaries.

use lief::pe::Binary;
use lief::pe::RuntimeExceptionFunction;
use lief::pe::exception::ExceptionInfo as LiefExceptionInfo;
use crate::types::pe::exceptions::*;
use crate::parse::errors::{ErrorCollector, BinaryComponent, collect_component_part};

/// Extract exception information from a PE binary
///
/// Returns a vector of ExceptionInfo with default values if not present.
pub fn extract_exceptions(pe: &Binary, error_collector: &mut ErrorCollector) -> Vec<ExceptionInfo> {
    let exceptions_result = collect_component_part(BinaryComponent::PEExceptions, error_collector, || Some(pe.exceptions()));
    
    match exceptions_result {
        Some(exceptions_iter) => {
            let mut exceptions = Vec::with_capacity(exceptions_iter.size_hint().0);
    
    for exception in exceptions_iter {
        let exception_info = match exception {
            RuntimeExceptionFunction::X86_64(x64_func) => {
                let unwind_info = extract_x64_unwind_info(&x64_func);

                ExceptionInfo {
                    rva_start: Some(x64_func.rva_start()),
                    rva_end: Some(x64_func.rva_end()),
                    size: Some(x64_func.size()),
                    unwind_info,
                }
            }
            RuntimeExceptionFunction::AArch64(aarch64_func) => {
                ExceptionInfo {
                    rva_start: Some(aarch64_func.rva_start()),
                    rva_end: None,
                    size: None,
                    unwind_info: UnwindInfo::default(),
                }
            }
        };
        
        exceptions.push(exception_info);
    }
    
    exceptions
        }
        None => Vec::new(),
    }
}

/// Extract unwind information from an x64 exception entry
fn extract_x64_unwind_info(x64_func: &lief::pe::exception_x64::RuntimeFunction) -> UnwindInfo {
    match x64_func.unwind_info() {
        Some(unwind) => {
            UnwindInfo {
                flags: Some(unwind.flags().bits()),
                sizeof_prologue: Some(unwind.sizeof_prologue()),
                count_opcodes: Some(unwind.count_opcodes()),
                frame_register: Some(unwind.frame_reg()),
                exception_handler: unwind.handler(),
                chained_info: None, // Not directly available in simple form
            }
        }
        None => UnwindInfo::default(),
    }
}
