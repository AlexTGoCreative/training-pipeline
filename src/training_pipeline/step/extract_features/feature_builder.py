"""
CSV Writing Utilities for Feature Extraction

This module provides a DataFrame-based approach for building and exporting CSV data.
"""
import logging
from pathlib import Path
from typing import Dict, List

import numpy as np
import pandas as pd

logger = logging.getLogger(__name__)


class FeatureBuilder:
    """
    Incrementally build a pandas DataFrame and write to file.
    
    Usage:
        builder = FeatureBuilder()
        features = {'feature1': 0.5, 'feature2': 1.2, 'feature3': 0.8}
        builder.add(id='abc123', label=1, features=features)
        builder.add(id='def456', label=0, features={'feature1': 0.3, 'feature2': 0.9, 'feature3': 1.1})
        builder.export('output')
    """
    
    def __init__(self):
        """Initialize an empty DataFrame builder."""
        self.data = []
        
    def add(self, id: str, label: float, features: Dict[str, float]) -> None:
        """Add a row of data to the DataFrame."""
        row = {'id': id, 'label': label, **features}
        self.data.append(row)
    
    def extend(self, other: 'FeatureBuilder') -> None:
        """Combine another FeatureBuilder's data into this one."""
        if not isinstance(other, FeatureBuilder):
            raise TypeError(f"Expected FeatureBuilder, got {type(other).__name__}")
        
        self.data.extend(other.data)
        logger.info(f"Extended builder with {len(other.data)} rows (total: {len(self.data)} rows)")
    
    @staticmethod
    def merge(builders: List['FeatureBuilder']) -> 'FeatureBuilder':
        """Merge multiple FeatureBuilder instances into a single one."""
        if not builders:
            logger.warning("No builders provided to merge")
            return FeatureBuilder()
        
        merged = FeatureBuilder()
        total_rows = 0
        
        for builder in builders:
            if not isinstance(builder, FeatureBuilder):
                raise TypeError(f"Expected FeatureBuilder, got {type(builder).__name__}")
            merged.data.extend(builder.data)
            total_rows += len(builder.data)
        
        logger.info(f"Merged {len(builders)} builders into one ({total_rows} total rows)")
        return merged
        
    def export(self, output_path: str) -> None:
        """Write the DataFrame to file and reset the builder."""
        if not self.data:
            logger.warning("No data to export!")
            return
            
        logger.info(f"Exporting {len(self.data)} rows to {output_path}")
        
        df = pd.DataFrame(self.data)
        
        # prepare dataframe once (sort columns, fill NaN)
        prepared_df = _prepare_dataframe(df)
        
        # export to both formats
        csv_path = str(Path(output_path).with_suffix('.csv'))
        parquet_path = str(Path(output_path).with_suffix('.parquet'))
        
        _export_dataframe_to_csv(prepared_df, csv_path)
        _export_dataframe_to_parquet(prepared_df, parquet_path)
        
        # reset the builder
        self.data = []
        
        logger.info(f"✓ Export complete. Builder reset.")


def _prepare_dataframe(df: pd.DataFrame) -> pd.DataFrame:
    """Prepare DataFrame for export: sort columns, fill NaN, coerce numeric types.

    Numeric feature columns are cast to float64 to avoid PyArrow overflow
    errors when values exceed the signed int64 range (common with 64-bit ELF
    addresses, virtual sizes, and similar fields).
    """
    # sort columns (label first, then id, then features alphabetically)
    column_order = []
    if 'label' in df.columns:
        column_order.append('label')
    if 'id' in df.columns:
        column_order.append('id')
    
    other_cols = sorted([col for col in df.columns if col not in ['label', 'id']])
    column_order.extend(other_cols)
    df = df[column_order]
    
    # fill nan with 0
    df.fillna(0, inplace=True)

    # Cast all numeric columns to float64 so that large unsigned 64-bit
    # integers (addresses, sizes) don't overflow PyArrow's int64 during
    # Parquet serialisation.
    numeric_cols = df.select_dtypes(include=[np.number]).columns
    non_meta = [c for c in numeric_cols if c not in ('label',)]
    if non_meta:
        df[non_meta] = df[non_meta].astype(np.float64)
    
    return df


def _export_dataframe_to_csv(df: pd.DataFrame, output_csv_path: str) -> None:
    """Write a prepared pandas DataFrame to CSV file."""
    # create output directory if needed
    output_path = Path(output_csv_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    
    # write to file
    df.to_csv(output_csv_path, index=False)
    
    logger.info(f"✓ Wrote {len(df)} rows x {len(df.columns)} columns to CSV")
    logger.info(f"  Columns: {', '.join(df.columns[:10])}{'...' if len(df.columns) > 10 else ''}")


def _export_dataframe_to_parquet(df: pd.DataFrame, output_parquet_path: str) -> None:
    """Write a prepared pandas DataFrame to Parquet file."""
    # create output directory if needed
    output_path = Path(output_parquet_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    
    # write to file
    df.to_parquet(output_parquet_path, index=False)
    
    logger.info(f"✓ Wrote {len(df)} rows x {len(df.columns)} columns to Parquet")
    logger.info(f"  Columns: {', '.join(df.columns[:10])}{'...' if len(df.columns) > 10 else ''}")
