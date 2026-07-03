"""
DocumentDB Query Execution Script

This script runs in a SageMaker processing job to:
1. Retrieve database credentials from AWS Secrets Manager
2. Connect to DocumentDB
3. Execute queries with filters and field selections
4. Export results to output directory

The query configuration uses a dot accessor notation for field paths and supports
special functions like count().

JSON Output Shape:
The JSON file contains an array of objects where each object's structure matches
the export_fields configuration. For example:
  export_fields: [{"name": "_id"}, {"name": "scan_count", "source_path": "metascan.results.count()"}]
  produces: [{"_id": "abc123", "scan_count": 5}, {"_id": "def456", "scan_count": 3}, ...]
"""
from __future__ import annotations

import json
import logging
from pathlib import Path

from step.query_documentdb.documentdb_query import QueryExecutor
from step.query_documentdb.documentdb_utils import connect_to_documentdb


def main(config: dict, output_dir: str, logger: logging.Logger) -> None:
    """Main execution function."""
    mongo_url = config["mongo_url"]
    pem_file_path = config["pem_file_path"]
    database = config["database"]
    collection = config["collection"]
    query_config = config["query"]
    batch_size = config.get("batch_size", 1000)
    export_chunk_size = config.get("export_chunk_size", 50000)
    
    try:
        # query is already a dict from config
        logger.info(f"Query configuration: {json.dumps(query_config, indent=2)}")
        
        # connect to documentdb
        logger.info(f"Connecting to DocumentDB with PEM file: {pem_file_path}")
        client = connect_to_documentdb(
            mongo_url=mongo_url,
            pem_file_path=pem_file_path
        )
        
        # execute query with chunked export
        executor = QueryExecutor(client, database, collection)
        
        # save results
        out = Path(output_dir)
        out.mkdir(parents=True, exist_ok=True)
        logger.info(f"Output directory: {out}")
        
        # export in chunks to avoid memory issues
        csv_path = out / "query_results.csv"
        parquet_path = out / "query_results.parquet"
        json_path = out / "query_results.json"
        
        total_exported = executor.execute_query_chunked(
            query_config=query_config,
            batch_size=batch_size,
            chunk_size=export_chunk_size,
            csv_path=csv_path,
            parquet_path=parquet_path,
            json_path=json_path
        )
        
        logger.info(f"Exported {total_exported:,} total results")
        logger.info(f"  CSV: {csv_path}")
        logger.info(f"  Parquet: {parquet_path}")
        logger.info(f"  JSON: {json_path}")
        
        # export query configuration for reference
        config_path = out / "query_config.json"
        with open(config_path, 'w') as f:
            json.dump(query_config, f, indent=2)
        logger.info(f"Saved query configuration to {config_path}")
        
        # close connection
        client.close()
        logger.info("Query execution completed successfully")
        
    except Exception as e:
        logger.error(f"Error during query execution: {str(e)}", exc_info=True)
        raise
