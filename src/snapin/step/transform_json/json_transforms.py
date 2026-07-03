import json
import logging
from pathlib import Path
from typing import List, Any, Union


logger = logging.getLogger(__name__)


def extract_field_to_list(
    input_file: Union[str, Path],
    output_file: Union[str, Path],
    field_path: str
) -> List[Any]:
    """
    Extract a specific field from each element in a JSON array and save as a list.
    
    This function reads a JSON file containing an array of objects, extracts a
    specified field from each object, and writes the extracted values as a simple
    list to a new JSON file.
    
    Args:
        input_file: Path to input JSON file (should contain an array of objects)
        output_file: Path to output JSON file (will contain a simple list)
        field_path: Field to extract from each object (supports dot notation for nested fields)
                   Examples: "_id", "metadata.sha256", "results.0.status"
        
    Returns:
        List of extracted values
        
    Raises:
        FileNotFoundError: If input file doesn't exist
        ValueError: If JSON is not an array or field not found
        
    Example:
        Input file (results.json):
        [
            {"_id": "abc123", "name": "file1.exe"},
            {"_id": "def456", "name": "file2.exe"}
        ]
        
        extract_field_to_list("results.json", "hashes.json", "_id")
        
        Output file (hashes.json):
        ["abc123", "def456"]
    """
    input_path = Path(input_file)
    output_path = Path(output_file)
    
    if not input_path.exists():
        raise FileNotFoundError(f"Input file not found: {input_path}")
    
    # load input json
    logger.info(f"Loading input file: {input_path}")
    with open(input_path, 'r') as f:
        data = json.load(f)
    
    if not isinstance(data, list):
        raise ValueError(
            f"Input JSON must be an array, got {type(data).__name__}"
        )
    
    logger.info(f"Loaded {len(data)} items from {input_path}")
    
    # Extract field from each item
    extracted_values = []
    field_parts = field_path.split('.')
    
    for idx, item in enumerate(data):
        try:
            # navigate through nested fields
            value = item
            for part in field_parts:
                # handle array indices
                if part.isdigit():
                    value = value[int(part)]
                else:
                    value = value[part]
            
            extracted_values.append(value)
            
        except (KeyError, IndexError, TypeError) as e:
            logger.warning(
                f"Could not extract field '{field_path}' from item {idx}: {e}"
            )
            continue
    
    logger.info(f"Extracted {len(extracted_values)} values for field '{field_path}'")
    
    # save to output file
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, 'w') as f:
        json.dump(extracted_values, f, indent=2)
    
    logger.info(f"Saved extracted list to {output_path}")
    
    return extracted_values


def extract_multiple_fields_to_list(
    input_file: Union[str, Path],
    output_dir: Union[str, Path],
    field_mapping: dict
) -> dict:
    """
    Extract multiple fields from a JSON array, creating separate list files for each.
    
    Args:
        input_file: Path to input JSON file (should contain an array of objects)
        output_dir: Directory to save output files
        field_mapping: Dict mapping output filename to field path
                      Example: {"hashes.json": "_id", "names.json": "name"}
        
    Returns:
        Dict mapping output filename to extracted values
        
    Example:
        field_mapping = {
            "hashes.json": "_id",
            "names.json": "metadata.name"
        }
        extract_multiple_fields_to_list("results.json", "./output", field_mapping)
    """
    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)
    
    results = {}
    
    for output_filename, field_path in field_mapping.items():
        output_file = output_path / output_filename
        extracted = extract_field_to_list(input_file, output_file, field_path)
        results[output_filename] = extracted
    
    return results


def copy_json(
    input_file: Union[str, Path],
    output_file: Union[str, Path],
    indent: int = 2
) -> None:
    """
    Copy a JSON file with optional reformatting.
    
    Args:
        input_file: Path to input JSON file
        output_file: Path to output JSON file
        indent: Indentation level for output (default: 2)
        
    Example:
        copy_json("input.json", "output.json", indent=4)
    """
    input_path = Path(input_file)
    output_path = Path(output_file)
    
    if not input_path.exists():
        raise FileNotFoundError(f"Input file not found: {input_path}")
    
    logger.info(f"Copying {input_path.name} to {output_path.name}")
    
    with open(input_path, 'r') as f:
        data = json.load(f)
    
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, 'w') as f:
        json.dump(data, f, indent=indent)
    
    logger.info(f"Copied JSON file to {output_path}")


def filter_json_array(
    input_file: Union[str, Path],
    output_file: Union[str, Path],
    field_path: str,
    operator: str = "==",
    value: Any = None
) -> List[Any]:
    """
    Filter a JSON array based on a field condition.
    
    Args:
        input_file: Path to input JSON file (must be an array)
        output_file: Path to output JSON file
        field_path: Dot-notation path to field to filter on
        operator: Comparison operator:
            - Standard: ==, !=, >, <, >=, <=
            - Count operators (for arrays/lists): count_eq, count_ne, count_gt, count_lt, count_gte, count_lte
        value: Value to compare against
        
    Returns:
        Filtered array
        
    Raises:
        FileNotFoundError: If input file doesn't exist
        ValueError: If JSON is not an array or parameters are invalid
        
    Examples:
        # Filter for large files
        filter_json_array(
            "files.json",
            "large_files.json",
            field_path="size",
            operator=">",
            value=1000000
        )
        
        # Filter by array length (count)
        filter_json_array(
            "samples.json",
            "malicious.json",
            field_path="metascan.results",
            operator="count_gte",
            value=4
        )
    """
    input_path = Path(input_file)
    output_path = Path(output_file)
    
    if not input_path.exists():
        raise FileNotFoundError(f"Input file not found: {input_path}")
    
    if value is None:
        raise ValueError("filter requires 'value' parameter")
    
    logger.info(f"Filtering {input_path.name} where {field_path} {operator} {value}")
    
    with open(input_path, 'r') as f:
        data = json.load(f)
    
    if not isinstance(data, list):
        raise ValueError(f"filter requires input to be an array, got {type(data).__name__}")
    
    # Filter array based on condition
    filtered = []
    field_parts = field_path.split('.')
    
    # Check if this is a count operator
    is_count_op = operator.startswith('count_')
    
    for item in data:
        try:
            # Navigate to field value
            val = item
            for part in field_parts:
                if isinstance(val, dict):
                    val = val.get(part)
                else:
                    val = None
                    break
            
            # For count operators, get the length of the field (must be array/list/dict)
            if is_count_op:
                if val is None:
                    count_val = 0
                elif isinstance(val, (list, tuple)):
                    count_val = len(val)
                elif isinstance(val, dict):
                    # Count non-empty values in dict
                    count_val = sum(1 for v in val.values() if v not in (None, '', [], {}))
                else:
                    # Not a countable type, skip this item
                    continue
                    
                # Apply count operator
                if operator == "count_eq" and count_val == value:
                    filtered.append(item)
                elif operator == "count_ne" and count_val != value:
                    filtered.append(item)
                elif operator == "count_gt" and count_val > value:
                    filtered.append(item)
                elif operator == "count_lt" and count_val < value:
                    filtered.append(item)
                elif operator == "count_gte" and count_val >= value:
                    filtered.append(item)
                elif operator == "count_lte" and count_val <= value:
                    filtered.append(item)
            else:
                # Apply standard operator
                if operator == "==" and val == value:
                    filtered.append(item)
                elif operator == "!=" and val != value:
                    filtered.append(item)
                elif operator == ">" and val is not None and val > value:
                    filtered.append(item)
                elif operator == "<" and val is not None and val < value:
                    filtered.append(item)
                elif operator == ">=" and val is not None and val >= value:
                    filtered.append(item)
                elif operator == "<=" and val is not None and val <= value:
                    filtered.append(item)
                
        except (KeyError, TypeError):
            # Skip items where field doesn't exist or comparison fails
            continue
    
    logger.info(f"Filtered {len(data)} items to {len(filtered)} items")
    
    # Save filtered array
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, 'w') as f:
        json.dump(filtered, f, indent=2)
    
    logger.info(f"Saved filtered array to {output_path}")
    
    return filtered


def merge_json_files(
    input_files: List[Union[str, Path]],
    output_file: Union[str, Path],
    labels: List[str] = None,
    merge_mode: str = "labeled_dict"
) -> dict:
    """
    Merge multiple JSON files into a single file.
    
    Args:
        input_files: List of paths to input JSON files
        output_file: Path to output merged JSON file
        labels: Optional list of labels for each input file (must match length of input_files)
        merge_mode: How to merge the files:
            - "labeled_dict": Create dict with labels as keys (default)
              {"clean": [...], "malicious": [...]}
            - "flat_array": Merge all arrays into one flat array
              [...all items...]
            - "labeled_array": Add label field to each item and merge into array
              [{"label": "clean", ...}, {"label": "malicious", ...}]
        
    Returns:
        Merged data structure
        
    Raises:
        FileNotFoundError: If any input file doesn't exist
        ValueError: If parameters are invalid
        
    Examples:
        # Merge with labels as dict keys
        merge_json_files(
            ["clean.json", "malicious.json"],
            "merged.json",
            labels=["clean", "malicious"],
            merge_mode="labeled_dict"
        )
        # Output: {"clean": [...], "malicious": [...]}
        
        # Merge into flat array
        merge_json_files(
            ["clean.json", "malicious.json"],
            "merged.json",
            merge_mode="flat_array"
        )
        # Output: [...all items from both files...]
        
        # Merge with label added to each item
        merge_json_files(
            ["clean.json", "malicious.json"],
            "merged.json",
            labels=["clean", "malicious"],
            merge_mode="labeled_array"
        )
        # Output: [{"label": "clean", ...}, {"label": "malicious", ...}]
    """
    output_path = Path(output_file)
    
    if labels and len(labels) != len(input_files):
        raise ValueError(
            f"labels length ({len(labels)}) must match input_files length ({len(input_files)})"
        )
    
    if merge_mode == "labeled_dict" and not labels:
        raise ValueError("merge_mode='labeled_dict' requires labels to be provided")
    
    if merge_mode == "labeled_array" and not labels:
        raise ValueError("merge_mode='labeled_array' requires labels to be provided")
    
    logger.info(f"Merging {len(input_files)} JSON files in mode '{merge_mode}'")
    
    # Load all input files
    all_data = []
    for idx, input_file in enumerate(input_files):
        input_path = Path(input_file)
        
        if not input_path.exists():
            raise FileNotFoundError(f"Input file not found: {input_path}")
        
        logger.info(f"Loading {input_path.name}...")
        with open(input_path, 'r') as f:
            data = json.load(f)
        
        label = labels[idx] if labels else f"file_{idx}"
        all_data.append((label, data))
        
        # Log data type and size
        if isinstance(data, list):
            logger.info(f"  {label}: array with {len(data)} items")
        elif isinstance(data, dict):
            logger.info(f"  {label}: dict with {len(data)} keys")
        else:
            logger.info(f"  {label}: {type(data).__name__}")
    
    # Merge based on mode
    if merge_mode == "labeled_dict":
        # Create dict with labels as keys
        merged = {label: data for label, data in all_data}
        logger.info(f"Created labeled dict with keys: {list(merged.keys())}")
        
    elif merge_mode == "flat_array":
        # Merge all arrays into one flat array
        merged = []
        for label, data in all_data:
            if isinstance(data, list):
                merged.extend(data)
            else:
                logger.warning(f"Item with label '{label}' is not an array, wrapping in array")
                merged.append(data)
        logger.info(f"Created flat array with {len(merged)} items")
        
    elif merge_mode == "labeled_array":
        # Add label field to each item and merge
        merged = []
        for label, data in all_data:
            if isinstance(data, list):
                for item in data:
                    if isinstance(item, dict):
                        merged.append({"label": label, **item})
                    else:
                        merged.append({"label": label, "value": item})
            elif isinstance(data, dict):
                merged.append({"label": label, **data})
            else:
                merged.append({"label": label, "value": data})
        logger.info(f"Created labeled array with {len(merged)} items")
        
    else:
        raise ValueError(f"Unknown merge_mode: {merge_mode}")
    
    # Save merged data
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, 'w') as f:
        json.dump(merged, f, indent=2)
    
    logger.info(f"Saved merged JSON to {output_path}")
    
    return merged


def sort_json_array(
    input_file: Union[str, Path],
    output_file: Union[str, Path],
    field_path: str = None,
    reverse: bool = False
) -> List[Any]:
    """
    Sort a JSON array by a field or by element value.
    
    Args:
        input_file: Path to input JSON file (must be an array)
        output_file: Path to output JSON file
        field_path: Optional dot-notation path to field to sort by.
                   If None, sorts by element value (for primitive arrays)
        reverse: If True, sort in descending order (default: False)
        
    Returns:
        Sorted array
        
    Raises:
        FileNotFoundError: If input file doesn't exist
        ValueError: If JSON is not an array
        
    Examples:
        # Sort array of objects by a field
        sort_json_array(
            "files.json",
            "sorted_files.json",
            field_path="size",
            reverse=True  # largest first
        )
        
        # Sort primitive array
        sort_json_array(
            "numbers.json",
            "sorted.json",
            reverse=False
        )
    """
    input_path = Path(input_file)
    output_path = Path(output_file)
    
    if not input_path.exists():
        raise FileNotFoundError(f"Input file not found: {input_path}")
    
    logger.info(f"Sorting {input_path.name}" + (f" by {field_path}" if field_path else ""))
    
    with open(input_path, 'r') as f:
        data = json.load(f)
    
    if not isinstance(data, list):
        raise ValueError(f"sort requires input to be an array, got {type(data).__name__}")
    
    # Sort the array
    if field_path:
        # Sort by field
        field_parts = field_path.split('.')
        
        def get_sort_key(item):
            try:
                val = item
                for part in field_parts:
                    if isinstance(val, dict):
                        val = val.get(part)
                    else:
                        return None  # Field doesn't exist, sort to end
                # Handle None values - sort them to the end
                return (val is None, val)
            except (KeyError, TypeError):
                return (True, None)  # Sort items without field to end
        
        sorted_data = sorted(data, key=get_sort_key, reverse=reverse)
    else:
        # Sort by element value (for primitive arrays)
        try:
            sorted_data = sorted(data, reverse=reverse)
        except TypeError as e:
            logger.error(f"Cannot sort array: {e}")
            raise ValueError(f"Array contains unsortable elements: {e}")
    
    logger.info(f"Sorted {len(data)} items" + (" (descending)" if reverse else " (ascending)"))
    
    # Save sorted array
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, 'w') as f:
        json.dump(sorted_data, f, indent=2)
    
    logger.info(f"Saved sorted array to {output_path}")
    
    return sorted_data


def limit_json_array(
    input_file: Union[str, Path],
    output_file: Union[str, Path],
    max_items: int
) -> List[Any]:
    """
    Limit the number of elements in a JSON array.
    
    Takes the first N elements and discards the rest.
    
    Args:
        input_file: Path to input JSON file (must be an array)
        output_file: Path to output JSON file
        max_items: Maximum number of items to keep
        
    Returns:
        Limited array
        
    Raises:
        FileNotFoundError: If input file doesn't exist
        ValueError: If JSON is not an array or max_items is invalid
        
    Examples:
        # Keep only first 10 items
        limit_json_array("all_files.json", "top_10.json", max_items=10)
        
        # Combine with sort to get top N
        # 1. Sort descending by size
        # 2. Limit to 100 items
        sort_json_array("files.json", "sorted.json", "size", reverse=True)
        limit_json_array("sorted.json", "top_100.json", max_items=100)
    """
    input_path = Path(input_file)
    output_path = Path(output_file)
    
    if not input_path.exists():
        raise FileNotFoundError(f"Input file not found: {input_path}")
    
    if max_items < 0:
        raise ValueError(f"max_items must be non-negative, got {max_items}")
    
    logger.info(f"Limiting {input_path.name} to {max_items} items")
    
    with open(input_path, 'r') as f:
        data = json.load(f)
    
    if not isinstance(data, list):
        raise ValueError(f"limit requires input to be an array, got {type(data).__name__}")
    
    original_count = len(data)
    limited_data = data[:max_items]
    removed_count = original_count - len(limited_data)
    
    logger.info(f"Limited {original_count} items to {len(limited_data)} items (removed {removed_count})")
    
    # Save limited array
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, 'w') as f:
        json.dump(limited_data, f, indent=2)
    
    logger.info(f"Saved limited array to {output_path}")
    
    return limited_data
