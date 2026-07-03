from typing import Any


def navigate_json(data: Any, path: str) -> Any:
    """
    Navigate through nested JSON using dot-notation path.
    
    Args:
        data: The root JSON object (dict, list, or primitive)
        path: Dot-notation path to the desired value (e.g., "files.shas.sha_list")
              Use empty string "" to return the root data as-is
    
    Returns:
        The value at the specified path
    
    Raises:
        KeyError: If a key in the path doesn't exist
        TypeError: If attempting to access a key on a non-dict object
    
    Example:
        >>> data = {"files": {"shas": {"sha_list": ["hash1", "hash2"]}}}
        >>> navigate_json(data, "files.shas.sha_list")
        ["hash1", "hash2"]
        
        >>> navigate_json(data, "files.shas")
        {"sha_list": ["hash1", "hash2"]}
        
        >>> data = ["hash1", "hash2", "hash3"]
        >>> navigate_json(data, "")
        ["hash1", "hash2", "hash3"]
    """
    # if path is empty, return data as-is
    if not path or path == "":
        return data
    
    parts = path.split('.')
    current = data
    
    for i, part in enumerate(parts):
        if isinstance(current, dict):
            if part not in current:
                raise KeyError(f"Path '{'.'.join(parts[:i+1])}' not found in JSON")
            current = current[part]
        else:
            raise TypeError(
                f"Expected dict at '{'.'.join(parts[:i])}', "
                f"got {type(current).__name__}"
            )
    
    return current
