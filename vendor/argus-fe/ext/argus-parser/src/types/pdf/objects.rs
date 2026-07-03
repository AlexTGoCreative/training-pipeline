use serde::Serialize;

/// Collection of all object categories extracted from a PDF file.
#[derive(Debug, Serialize, Default)]
pub struct ObjectsInfo {
    /// All standard stream objects (Type/Subtype/Length/Filter from stream dict)
    pub stream_objects: Option<Vec<StreamObjectInfo>>,
    /// Streams of type ObjStm (compressed object streams, PDF 1.5+)
    pub object_streams: Option<Vec<ObjectStreamInfo>>,
    /// Action objects with /S /JavaScript containing embedded JS code
    pub javascript_objects: Option<Vec<JavaScriptObjectInfo>>,
    /// AcroForm field dictionaries (/FT present)
    pub form_objects: Option<Vec<FormObjectInfo>>,
    /// Streams of type EmbeddedFile, with metadata from /Params and linked file spec
    pub embedded_files: Option<Vec<EmbeddedFileInfo>>,
}

/// A stream object with its dictionary metadata.
#[derive(Debug, Serialize)]
pub struct StreamObjectInfo {
    /// Generation number from the cross-reference table
    pub generation: Option<u16>,
    /// Value of the /Type key in the stream dictionary
    #[serde(rename = "type")]
    pub obj_type: Option<String>,
    /// Value of the /Subtype key in the stream dictionary
    pub subtype: Option<String>,
    /// Value of the /Length key (declared byte length of encoded stream data)
    pub length: Option<i64>,
    /// First (or only) filter name from /Filter (e.g. "FlateDecode")
    pub filter: Option<String>,
}

/// A PDF Object Stream (/Type /ObjStm) – stores N compressed objects.
#[derive(Debug, Serialize)]
pub struct ObjectStreamInfo {
    /// Value of /N: number of compressed objects stored in this stream
    pub compressed_objects_count: Option<i64>,
    /// Value of /First: byte offset of the first compressed object in decoded data
    pub first_object_offset: Option<i64>,
    /// Object IDs of items stored in this object stream (decoded from stream body).
    pub contained_objects: Option<Vec<u32>>,
}

/// An action dictionary whose /S value is /JavaScript.
#[derive(Debug, Serialize)]
pub struct JavaScriptObjectInfo {
    /// Object ID from the cross-reference table
    pub object_id: Option<u32>,
    /// The JavaScript source code from the /JS key (string variant only)
    pub code: Option<String>,
}

/// An AcroForm interactive-form field dictionary.
#[derive(Debug, Serialize)]
pub struct FormObjectInfo {
    /// /FT value: Btn | Tx | Ch | Sig
    pub field_type: Option<String>,
    /// /T value: partial (leaf) field name
    pub field_name: Option<String>,
    /// Action trigger keys found in the /AA (Additional Actions) dictionary
    pub actions: Option<Vec<String>>,
}

/// A stream of type /EmbeddedFile, with metadata from /Params and its file spec.
#[derive(Debug, Serialize)]
pub struct EmbeddedFileInfo {
    /// File name from the associated /Filespec dictionary (/F or /UF)
    pub name: Option<String>,
    /// Uncompressed size in bytes from /Params /Size
    pub size: Option<i64>,
    /// Creation date string from /Params /CreationDate (raw PDF date format)
    pub creation_date: Option<String>,
    /// Modification date string from /Params /ModDate (raw PDF date format)
    pub modification_date: Option<String>,
    /// MD5 checksum hex string from /Params /CheckSum
    pub checksum: Option<String>,
    /// MIME type from the stream /Subtype key (e.g. "application/pdf")
    pub mime_type: Option<String>,
    /// /AFRelationship value from the associated file spec (e.g. "Data", "Source")
    pub relationship: Option<String>,
}

impl ObjectsInfo {
    /// Returns `true` when every category is empty.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.stream_objects.is_none()
            && self.object_streams.is_none()
            && self.javascript_objects.is_none()
            && self.form_objects.is_none()
            && self.embedded_files.is_none()
    }
}
