import logging
import re
import json
from typing import Any, Dict, List, Optional
from pathlib import Path

from pymongo import MongoClient
import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq


logger = logging.getLogger(__name__)


class FieldAccessor:
    """Handles accessing nested fields in documents using dot notation."""
    
    @staticmethod
    def _count(value: Any) -> int:
        """Count function: counts non-empty values in dict, length of list, or 1/0 for other types."""
        if isinstance(value, dict):
            # count non-empty values in dictionary
            return sum(1 for v in value.values() if v not in (None, '', [], {}))
        elif isinstance(value, (list, tuple)):
            return len(value)
        else:
            return 1 if value else 0
    
    @staticmethod
    def _len(value: Any) -> int:
        """Len function: total number of entries (keys in dict, items in list), including empty."""
        if isinstance(value, (dict, list, tuple)):
            return len(value)
        return 1 if value else 0
    
    # registry of available functions
    _functions: Dict[str, callable] = {
        'count': _count.__func__,
        'len': _len.__func__,
    }
    
    @staticmethod
    def parse_path(field_path: str) -> tuple[str, Optional[str]]:
        """Parse a field path into base path and function name."""
        # check if path ends with function call
        function_pattern = r'\.(\w+)\(\)$'
        match = re.search(function_pattern, field_path)
        
        if match:
            function_name = match.group(1)
            base_path = field_path[:match.start()]
            return base_path, function_name
        
        return field_path, None
    
    @staticmethod
    def get_value(document: Dict[str, Any], field_path: str) -> Any:
        """Get value from document using dot notation path."""
        base_path, function_name = FieldAccessor.parse_path(field_path)
        
        # navigate to base path
        parts = base_path.split('.')
        value = document
        
        for part in parts:
            if isinstance(value, dict):
                value = value.get(part)
                if value is None:
                    return None
            else:
                return None
        
        # apply function if specified
        if function_name:
            if function_name in FieldAccessor._functions:
                return FieldAccessor._functions[function_name](value)
            else:
                logger.warning(f"Unknown function: {function_name}")
                return None
        
        return value


class QueryExecutor:
    """Executes DocumentDB queries with filters and field selections."""
    
    # mapping of operators to mongodb query operators
    _mongo_operators = {
        "==": None,  # direct equality, special case
        "!=": "$ne",
        "in": "$in",
        "not in": "$nin",
        ">": "$gt",
        ">=": "$gte",
        "<": "$lt",
        "<=": "$lte",
    }
    
    # comparison functions for python-based filtering
    @staticmethod
    def _op_eq(actual, expected): return actual == expected
    
    @staticmethod
    def _op_ne(actual, expected): return actual != expected
    
    @staticmethod
    def _op_gt(actual, expected): return actual is not None and actual > expected
    
    @staticmethod
    def _op_gte(actual, expected): return actual is not None and actual >= expected
    
    @staticmethod
    def _op_lt(actual, expected): return actual is not None and actual < expected
    
    @staticmethod
    def _op_lte(actual, expected): return actual is not None and actual <= expected
    
    @staticmethod
    def _op_in(actual, expected): return actual in expected
    
    @staticmethod
    def _op_not_in(actual, expected): return actual not in expected
    
    _comparison_operators = {
        "==": _op_eq.__func__,
        "!=": _op_ne.__func__,
        ">": _op_gt.__func__,
        ">=": _op_gte.__func__,
        "<": _op_lt.__func__,
        "<=": _op_lte.__func__,
        "in": _op_in.__func__,
        "not in": _op_not_in.__func__,
    }
    
    def __init__(self, client: MongoClient, database: str, collection: str):
        """Initialize query executor."""
        self.db = client[database]
        self.collection = self.db[collection]
    
    def build_mongo_query(self, filters: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Build MongoDB query from filter operations."""
        if not filters:
            return {}
        
        query_parts = []
        
        for filter_op in filters:
            field_path = filter_op['field_path']
            operator = filter_op['operator']
            value = filter_op['value']
            
            # parse path to check if it has a function
            base_path, function_name = FieldAccessor.parse_path(field_path)
            
            # for now, we'll handle function-based filters in post-processing
            # mongodb can't directly filter on computed values without aggregation
            if function_name:
                continue
            
            # build mongodb query for simple field access
            mongo_field = base_path
            
            if operator in self._mongo_operators:
                mongo_op = self._mongo_operators[operator]
                if mongo_op is None:  # direct equality
                    query_parts.append({mongo_field: value})
                else:
                    query_parts.append({mongo_field: {mongo_op: value}})
            else:
                logger.warning(f"Unknown operator for MongoDB query: {operator}")
        
        if not query_parts:
            return {}
        elif len(query_parts) == 1:
            return query_parts[0]
        else:
            return {"$and": query_parts}
    
    def apply_python_filters(self, document: Dict[str, Any], filters: List[Dict[str, Any]]) -> bool:
        """Apply filters that require Python evaluation (e.g., function calls)."""
        for filter_op in filters:
            field_path = filter_op['field_path']
            operator = filter_op['operator']
            expected_value = filter_op['value']
            
            # get actual value from document
            actual_value = FieldAccessor.get_value(document, field_path)
            
            # check if it's a function-based filter
            _, function_name = FieldAccessor.parse_path(field_path)
            if not function_name:
                continue  # already handled in mongodb query
            
            # apply comparison using operator map
            if operator in self._comparison_operators:
                if not self._comparison_operators[operator](actual_value, expected_value):
                    return False
            else:
                logger.warning(f"Unknown operator for Python filter: {operator}")
                return False
        
        return True
    
    def execute_query(
        self, 
        query_config: Dict[str, Any], 
        batch_size: int = 1000
    ) -> pd.DataFrame:
        """Execute query and return results as DataFrame."""
        filters = query_config.get('filters', [])
        export_fields = query_config.get('export_fields', [])
        
        # build mongodb query from filters
        mongo_query = self.build_mongo_query(filters)
        
        logger.info(f"MongoDB query: {mongo_query}")
        logger.info(f"Executing query on collection {self.collection.name}")
        
        # execute query
        cursor = self.collection.find(mongo_query).batch_size(batch_size)
        
        # process results
        results = []
        processed_count = 0
        
        # determine if we should export full documents
        export_full_document = len(export_fields) == 0
        
        for document in cursor:
            # apply python-based filters (for function calls)
            if not self.apply_python_filters(document, filters):
                continue
            
            if export_full_document:
                # export entire document
                # convert objectid to string for json serialization
                row = {}
                for key, value in document.items():
                    if hasattr(value, '__str__') and type(value).__name__ == 'ObjectId':
                        row[key] = str(value)
                    else:
                        row[key] = value
            else:
                # extract export fields
                row = {}
                for export_field in export_fields:
                    field_name = export_field['name']
                    source_path = export_field.get('source_path', field_name)
                    condition = export_field.get('condition')
                    
                    # check condition if specified
                    if condition:
                        condition_value = FieldAccessor.get_value(
                            document, 
                            condition['field_path']
                        )
                        
                        # evaluate condition
                        passes_condition = self._evaluate_condition(
                            condition_value,
                            condition['operator'],
                            condition['value']
                        )
                        
                        if passes_condition:
                            row[field_name] = FieldAccessor.get_value(document, source_path)
                        else:
                            row[field_name] = None
                    else:
                        # no condition, just extract value
                        row[field_name] = FieldAccessor.get_value(document, source_path)
            
            results.append(row)
            processed_count += 1
            
            if processed_count % 1_000_000 == 0:
                logger.info(f"Processed {processed_count:,} documents")
        
        logger.info(f"Total documents matched: {processed_count:,}")
        
        return pd.DataFrame(results)
    
    def _evaluate_condition(self, actual_value: Any, operator: str, expected_value: Any) -> bool:
        """Evaluate a condition."""
        if operator in self._comparison_operators:
            return self._comparison_operators[operator](actual_value, expected_value)
        else:
            logger.warning(f"Unknown operator for condition evaluation: {operator}")
            return False
    
    def execute_query_chunked(
        self,
        query_config: Dict[str, Any],
        batch_size: int = 1000,
        chunk_size: int = 50000,
        csv_path: Optional[Path] = None,
        parquet_path: Optional[Path] = None,
        json_path: Optional[Path] = None
    ) -> int:
        """
        Execute query and export results in chunks to avoid memory issues.
        
        Args:
            query_config: Query configuration with filters and export_fields
            batch_size: MongoDB cursor batch size
            chunk_size: Number of records to accumulate before writing to disk
            csv_path: Path to write CSV output
            parquet_path: Path to write Parquet output
            json_path: Path to write JSON output
        
        Returns:
            Total number of documents exported
        """
        filters = query_config.get('filters', [])
        export_fields = query_config.get('export_fields', [])
        
        # build mongodb query from filters
        mongo_query = self.build_mongo_query(filters)
        
        logger.info(f"MongoDB query: {mongo_query}")
        logger.info(f"Executing query on collection {self.collection.name}")
        logger.info(f"Export chunk size: {chunk_size:,} records")
        
        # execute query
        cursor = self.collection.find(mongo_query).batch_size(batch_size)
        
        # determine if we should export full documents
        export_full_document = len(export_fields) == 0
        
        # initialize counters and buffers
        processed_count = 0
        exported_count = 0
        chunk_buffer = []
        
        # flags for file initialization
        csv_initialized = False
        parquet_writer = None
        json_first_chunk = True
        
        # open JSON file for streaming write
        if json_path:
            json_file = open(json_path, 'w')
            json_file.write('[\n')
        
        try:
            for document in cursor:
                # apply python-based filters (for function calls)
                if not self.apply_python_filters(document, filters):
                    continue
                
                if export_full_document:
                    # export entire document
                    # convert objectid to string for json serialization
                    row = {}
                    for key, value in document.items():
                        if hasattr(value, '__str__') and type(value).__name__ == 'ObjectId':
                            row[key] = str(value)
                        else:
                            row[key] = value
                else:
                    # extract export fields
                    row = {}
                    for export_field in export_fields:
                        field_name = export_field['name']
                        source_path = export_field.get('source_path', field_name)
                        condition = export_field.get('condition')
                        
                        # check condition if specified
                        if condition:
                            condition_value = FieldAccessor.get_value(
                                document,
                                condition['field_path']
                            )
                            
                            # evaluate condition
                            passes_condition = self._evaluate_condition(
                                condition_value,
                                condition['operator'],
                                condition['value']
                            )
                            
                            if passes_condition:
                                row[field_name] = FieldAccessor.get_value(document, source_path)
                            else:
                                row[field_name] = None
                        else:
                            # no condition, just extract value
                            row[field_name] = FieldAccessor.get_value(document, source_path)
                
                chunk_buffer.append(row)
                processed_count += 1
                
                # write chunk when buffer is full
                if len(chunk_buffer) >= chunk_size:
                    exported_count += len(chunk_buffer)
                    
                    # convert buffer to DataFrame
                    chunk_df = pd.DataFrame(chunk_buffer)
                    
                    # write to CSV
                    if csv_path:
                        if not csv_initialized:
                            chunk_df.to_csv(csv_path, index=False, mode='w')
                            csv_initialized = True
                        else:
                            chunk_df.to_csv(csv_path, index=False, mode='a', header=False)
                    
                    # write to Parquet with normalized schema
                    # convert nested dicts to JSON strings to avoid schema conflicts
                    if parquet_path:
                        parquet_df = chunk_df.copy()
                        for col in parquet_df.columns:
                            # check if column contains nested objects (dicts)
                            if parquet_df[col].dtype == object and len(parquet_df) > 0:
                                first_val = parquet_df[col].iloc[0]
                                if isinstance(first_val, dict):
                                    # convert dict to JSON string for Parquet
                                    parquet_df[col] = parquet_df[col].apply(
                                        lambda x: json.dumps(x) if isinstance(x, dict) else x
                                    )
                        
                        table = pa.Table.from_pandas(parquet_df)
                        if parquet_writer is None:
                            parquet_writer = pq.ParquetWriter(parquet_path, table.schema)
                        parquet_writer.write_table(table)
                    
                    # write to JSON (streaming)
                    if json_path:
                        for i, row in enumerate(chunk_buffer):
                            if not json_first_chunk or i > 0:
                                json_file.write(',\n')
                            json.dump(row, json_file, indent=2)
                            json_first_chunk = False
                    
                    # log progress
                    logger.info(f"Exported {exported_count:,} documents ({processed_count:,} processed)")
                    
                    # clear buffer
                    chunk_buffer = []
            
            # write final chunk
            if chunk_buffer:
                exported_count += len(chunk_buffer)
                
                # convert buffer to DataFrame
                chunk_df = pd.DataFrame(chunk_buffer)
                
                # write to CSV
                if csv_path:
                    if not csv_initialized:
                        chunk_df.to_csv(csv_path, index=False, mode='w')
                    else:
                        chunk_df.to_csv(csv_path, index=False, mode='a', header=False)
                
                # write to Parquet with normalized schema
                # convert nested dicts to JSON strings to avoid schema conflicts
                if parquet_path:
                    parquet_df = chunk_df.copy()
                    for col in parquet_df.columns:
                        # check if column contains nested objects (dicts)
                        if parquet_df[col].dtype == object and len(parquet_df) > 0:
                            first_val = parquet_df[col].iloc[0]
                            if isinstance(first_val, dict):
                                # convert dict to JSON string for Parquet
                                parquet_df[col] = parquet_df[col].apply(
                                    lambda x: json.dumps(x) if isinstance(x, dict) else x
                                )
                    
                    table = pa.Table.from_pandas(parquet_df)
                    if parquet_writer is None:
                        parquet_writer = pq.ParquetWriter(parquet_path, table.schema)
                    parquet_writer.write_table(table)
                
                # write to JSON (streaming)
                if json_path:
                    for i, row in enumerate(chunk_buffer):
                        if not json_first_chunk or i > 0:
                            json_file.write(',\n')
                        json.dump(row, json_file, indent=2)
                        json_first_chunk = False
            
            logger.info(f"Total documents matched: {processed_count:,}")
            logger.info(f"Total documents exported: {exported_count:,}")
            
        finally:
            # close Parquet writer
            if parquet_writer is not None:
                parquet_writer.close()
            
            # close JSON file
            if json_path:
                json_file.write('\n]')
                json_file.close()
        
        return exported_count
