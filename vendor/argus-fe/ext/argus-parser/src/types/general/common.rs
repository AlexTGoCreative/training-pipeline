use serde::Serialize;

#[derive(Debug, Serialize, Clone, Default)]
pub struct Error {
    pub r#type: Option<&'static str>,
    pub message: Option<String>,
    pub traceback: Option<String>,

}

#[derive(Debug, Serialize, Clone, Default)]
pub struct Warning {
    pub r#type: Option<String>,
    pub message: Option<String>,
    pub source: Option<String>,
}

#[derive(Debug, Serialize, Default)]
pub struct CommonData {
    pub file_path: Option<String>,
    pub file_size: Option<u64>,
    pub file_type: Option<&'static str>,
    pub parse_success: Option<bool>,
    pub file_exists: Option<bool>,
    pub is_valid_file_type: Option<bool>,
    pub file_subtype: Option<&'static str>,
    pub errors: Option<Vec<Error>>,
    pub warnings: Option<Vec<Warning>>,
}
