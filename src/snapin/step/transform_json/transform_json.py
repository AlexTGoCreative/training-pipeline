"""
JSON Transformation Script for SageMaker Pipeline

This script transforms JSON files from S3 based on configuration:
1. Downloads JSON files from S3
2. Applies transformations using common JSON utilities
3. Outputs transformed files

Supported transformations:
- extract_field: Extract a specific field from each element in an array
- filter: Filter array elements based on field conditions
- copy: Copy JSON file with optional reformatting
- merge: Merge multiple JSON files with optional labels
- sort: Sort array elements by field or value
- limit: Limit number of elements in array
- delete: Delete temporary files (cleanup before S3 upload)
"""
from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import List, Dict, Any

from common.s3 import download_from_s3
from step.transform_json.json_transforms import (
    extract_field_to_list,
    copy_json,
    filter_json_array,
    merge_json_files,
    sort_json_array,
    limit_json_array,
)

logger = logging.getLogger(__name__)


def apply_transformation(
    input_file: Path,
    output_file: Path,
    transform_type: str,
    params: Dict[str, Any]
) -> None:
    """Apply a transformation to a JSON file using common utilities."""
    logger.info(f"Applying transformation '{transform_type}' to {input_file.name}")
    
    # dispatch to appropriate utility function
    if transform_type == "extract_field":
        extract_field_to_list(
            input_file=input_file,
            output_file=output_file,
            field_path=params["field_path"]
        )
        
    elif transform_type == "copy":
        copy_json(
            input_file=input_file,
            output_file=output_file,
            indent=params.get("indent", 2)
        )
        
    elif transform_type == "filter":
        filter_json_array(
            input_file=input_file,
            output_file=output_file,
            field_path=params["field_path"],
            operator=params.get("operator", "=="),
            value=params["value"]
        )
        
    elif transform_type == "merge":
        # For merge, input_file is ignored (uses input_files from params)
        # This is handled differently in main()
        raise ValueError("merge transformation should be handled in main(), not here")
        
    elif transform_type == "sort":
        sort_json_array(
            input_file=input_file,
            output_file=output_file,
            field_path=params.get("field_path"),
            reverse=params.get("reverse", False)
        )
        
    elif transform_type == "limit":
        limit_json_array(
            input_file=input_file,
            output_file=output_file,
            max_items=params["max_items"]
        )
        
    elif transform_type == "delete":
        # Delete is handled in main() - files are deleted, not transformed
        raise ValueError("delete transformation should be handled in main(), not here")
        
    else:
        raise ValueError(f"Unknown transformation type: {transform_type}")


def main(config: dict, output_dir: str, logger: logging.Logger) -> None:
    """Main execution function."""
    transformations = config["transformations"]
    
    try:
        logger.info(f"Processing {len(transformations)} transformation(s)")
        
        # create output directory
        out = Path(output_dir)
        out.mkdir(parents=True, exist_ok=True)
        
        # process each transformation
        for idx, transform_config in enumerate(transformations):
            logger.info(f"\n{'='*60}")
            logger.info(f"Transformation {idx + 1}/{len(transformations)}")
            logger.info(f"{'='*60}")
            
            transform_type = transform_config.get("transform")
            
            if not transform_type:
                logger.error(f"Transformation {idx + 1} missing required field 'transform'")
                continue
            
            # Handle delete transformation (cleanup temporary files)
            if transform_type == "delete":
                file_to_delete = transform_config.get("file")
                if not file_to_delete:
                    logger.error(f"Delete transformation requires 'file' field")
                    continue
                
                # Check output directory first
                delete_path = out / file_to_delete
                if not delete_path.exists():
                    # Try temp directory
                    delete_path = Path("/tmp/transform_json") / file_to_delete
                
                if delete_path.exists():
                    delete_path.unlink()
                    logger.info(f"✓ Deleted file: {file_to_delete}")
                else:
                    logger.warning(f"File not found for deletion: {file_to_delete}")
                
                continue
            
            output_filename = transform_config.get("output_file")
            
            if not output_filename:
                logger.error(f"Transformation {idx + 1} missing required field 'output_file'")
                continue
            
            # Handle merge transformation differently (uses multiple input files)
            if transform_type == "merge":
                input_s3_paths = transform_config.get("input_files", [])
                labels = transform_config.get("labels", [])
                merge_mode = transform_config.get("merge_mode", "labeled_dict")
                
                if not input_s3_paths:
                    logger.error(f"Merge transformation requires 'input_files' field")
                    continue
                
                # Download all input files (or reference local files)
                temp_dir = Path("/tmp/transform_json")
                temp_dir.mkdir(parents=True, exist_ok=True)
                
                local_input_paths = []
                for file_path in input_s3_paths:
                    if file_path.startswith("s3://"):
                        # Download from S3
                        logger.info(f"Downloading from S3: {file_path}")
                        
                        # Extract filename from S3 path
                        input_filename = Path(file_path).name
                        local_input_path = temp_dir / input_filename
                        
                        download_from_s3(file_path, str(local_input_path))
                        logger.info(f"Downloaded to: {local_input_path}")
                        local_input_paths.append(local_input_path)
                    else:
                        # Local file reference - check output directory first
                        local_input_path = out / file_path
                        if not local_input_path.exists():
                            # Try temp directory
                            local_input_path = temp_dir / file_path
                            if not local_input_path.exists():
                                logger.error(f"Local file not found: {file_path}")
                                logger.error(f"Checked: {out / file_path}")
                                logger.error(f"Checked: {temp_dir / file_path}")
                                continue
                        logger.info(f"Using local file: {local_input_path}")
                        local_input_paths.append(local_input_path)
                
                # Merge files
                local_output_path = out / output_filename
                merge_json_files(
                    input_files=local_input_paths,
                    output_file=local_output_path,
                    labels=labels if labels else None,
                    merge_mode=merge_mode
                )
                
                logger.info(f"✓ Merge transformation complete: {output_filename}")
                
            else:
                # Handle standard transformations (single input file)
                input_s3_path = transform_config.get("input_file")
                
                if not input_s3_path:
                    logger.error(f"Transformation {idx + 1} missing required field 'input_file'")
                    continue
                
                # Determine if input is S3 path or local file
                if input_s3_path.startswith("s3://"):
                    # Download input file from S3
                    logger.info(f"Downloading from S3: {input_s3_path}")
                    
                    temp_dir = Path("/tmp/transform_json")
                    temp_dir.mkdir(parents=True, exist_ok=True)
                    
                    # Extract filename from S3 path
                    input_filename = Path(input_s3_path).name
                    local_input_path = temp_dir / input_filename
                    
                    download_from_s3(input_s3_path, str(local_input_path))
                    logger.info(f"Downloaded to: {local_input_path}")
                else:
                    # Local file reference - check output directory first (from previous transformation)
                    local_input_path = out / input_s3_path
                    if not local_input_path.exists():
                        # Try temp directory
                        local_input_path = Path("/tmp/transform_json") / input_s3_path
                        if not local_input_path.exists():
                            logger.error(f"Local file not found: {input_s3_path}")
                            logger.error(f"Checked: {out / input_s3_path}")
                            logger.error(f"Checked: {Path('/tmp/transform_json') / input_s3_path}")
                            continue
                    logger.info(f"Using local file: {local_input_path}")
                
                # apply transformation
                local_output_path = out / output_filename
                
                # extract transformation parameters (everything except the standard fields)
                transform_params = {
                    k: v for k, v in transform_config.items()
                    if k not in ["input_file", "output_file", "transform"]
                }
                
                apply_transformation(
                    input_file=local_input_path,
                    output_file=local_output_path,
                    transform_type=transform_type,
                    params=transform_params
                )
                
                logger.info(f"✓ Transformation complete: {output_filename}")
        
        logger.info(f"\n{'='*60}")
        logger.info("All transformations completed successfully")
        logger.info(f"{'='*60}")
        logger.info(f"Output directory: {out}")
        logger.info(f"Files created: {[f.name for f in out.glob('*')]}")
        
    except Exception as e:
        logger.error(f"Error during transformation: {str(e)}", exc_info=True)
        raise
