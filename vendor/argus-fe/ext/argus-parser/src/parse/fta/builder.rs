//! JSON payload builders for the FTA SDK.
//!
//! Constructs the `initialize` and `process` input JSON strings so callers
//! never have to hand-craft them.

/// Build the `initialize` input JSON.
///
/// # Arguments
/// * `core_version`            – e.g. `"5.8.0"`
/// * `core_interface_version`  – typically `20`
/// * `engine_logs_dir`         – directory where the engine should write logs
/// * `temp_dir`                – working directory for temporary files
pub fn build_init_json(
    core_version: &str,
    core_interface_version: u32,
    engine_logs_dir: &str,
    temp_dir: &str,
) -> String {
    format!(
        r#"{{"version":1,"core_info":{{"core_version":"{core_version}","core_interface_version":{core_interface_version},"engine_logs_directory":"{logs}"}},"temp_dir":"{tmp}"}}"#,
        core_version = core_version,
        core_interface_version = core_interface_version,
        logs = escape_json_string(engine_logs_dir),
        tmp  = escape_json_string(temp_dir),
    )
}

/// Build a `process` task JSON.
///
/// # Arguments
/// * `file_path`  – absolute path to the file to analyse
/// * `extension`  – file-type hint for the engine (e.g. `"PE"`, `"ELF"`).
///                  Pass `""` for pure auto-detection.
/// * `task_id`    – arbitrary task identifier (e.g. `"process"`, `"detect"`)
pub fn build_process_json(file_path: &str, extension: &str, task_id: &str) -> String {
    format!(
        r#"{{"version":2,"task_id":"{task_id}","task_input":{{"extension":"{ext}","input_file":"{path}","metadata":{{}}}}}}"#,
        task_id = task_id,
        ext    = extension,
        path   = escape_json_string(file_path),
    )
}

// ---------------------------------------------------------------------------
// Internal helper
// ---------------------------------------------------------------------------

/// Minimal JSON string escaping: backslashes and double-quotes only.
/// Sufficient for file-system paths and version strings.
pub(super) fn escape_json_string(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}
