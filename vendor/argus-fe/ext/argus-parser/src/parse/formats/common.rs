use crate::parse::errors::{ParserError, ParserWarning};
use crate::types::general::common::{CommonData, Error, Warning};

pub fn collect_common_info(common_data: &mut CommonData, path: &str) -> Result<(), ParserError> {
    let file_size = std::fs::metadata(path)?.len();

    common_data.file_path = Some(path.to_string());
    common_data.file_size = Some(file_size);
    common_data.file_exists = Some(true);

    Ok(())
}

pub fn set_parse_result(
    common_data: &mut CommonData,
    parser_errors: Vec<ParserError>,
    parser_warnings: &[ParserWarning],
) {
    // Populate warnings (independent of success / failure)
    if !parser_warnings.is_empty() {
        common_data.warnings = Some(
            parser_warnings.iter().map(|w| Warning {
                r#type: Some("parser_warning".into()),
                message: Some(w.message.clone()),
                source: w.source.clone(),
            }).collect(),
        );
    }

    if parser_errors.is_empty() {
        common_data.parse_success = Some(true);
        common_data.errors = None;
    } else {
        // Convert ParserErrors to Error structures
        let errors: Vec<Error> = parser_errors.iter().map(|e| {
            let (error_type, traceback) = match e {
                ParserError::IoError { traceback, .. } => ("io_error", traceback.clone()),
                ParserError::ParsingFailed { traceback, .. } => ("parsing_failed", traceback.clone()),
                ParserError::ComponentPanic { traceback, .. } => ("lief_panic", traceback.clone()),
            };
            Error {
                r#type: Some(error_type),
                message: Some(e.to_string()),
                traceback,
            }
        }).collect();

        common_data.errors = Some(errors);
        common_data.parse_success = Some(false);
    }
}
