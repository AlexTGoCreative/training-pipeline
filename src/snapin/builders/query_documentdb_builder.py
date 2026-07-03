"""
Query DocumentDB Builder

Fluent builder for the ``query_documentdb.py`` processing script config.

Usage::

    config = (
        QueryDocumentDbBuilder()
        .mongo_url("mongodb://...")
        .pem_file_path("/path/to/rds-combined-ca-bundle.pem")
        .database("mydb")
        .collection("samples")
        .filter("file_info.file_type_extension", "in", ["exe", "pdf"])
        .filter("metascan.results.count()", ">", 4)
        .export_field("_id")
        .export_field("scan_count", "metascan.results.count()")
        .build()
    )

    step = QueryDocumentDbStep(name="QueryClean", config=config)
"""
from __future__ import annotations

from typing import Any, List, Dict
from dataclasses import dataclass

from .base import SnapinBuilder


@dataclass
class FilterOperation:
    """A single filter operation on a field."""
    field_path: str
    operator: str
    value: Any

    def to_dict(self) -> Dict[str, Any]:
        return {
            "field_path": self.field_path,
            "operator": self.operator,
            "value": self.value,
        }


@dataclass
class ExportField:
    """A field to export with optional condition."""
    name: str
    source_path: str = None
    condition: FilterOperation = None

    def to_dict(self) -> Dict[str, Any]:
        result: Dict[str, Any] = {"name": self.name}
        if self.source_path:
            result["source_path"] = self.source_path
        if self.condition:
            result["condition"] = self.condition.to_dict()
        return result


class QueryDocumentDbBuilder(SnapinBuilder):
    """Builder for ``query_documentdb.py`` script configuration.

    Combines connection parameters, query filters, and export field
    definitions into a single config dict.
    """

    def __init__(self) -> None:
        self._mongo_url: str = ""
        self._pem_file_path: str = ""
        self._database: str = ""
        self._collection: str = ""
        self._batch_size: int = 1000
        self._export_chunk_size: int = 50000
        self._filters: List[FilterOperation] = []
        self._export_fields: List[ExportField] = []

    # ------------------------------------------------------------------
    # Connection
    # ------------------------------------------------------------------

    def mongo_url(self, url: str) -> QueryDocumentDbBuilder:
        """MongoDB / DocumentDB connection string."""
        self._mongo_url = url
        return self

    def pem_file_path(self, path: str) -> QueryDocumentDbBuilder:
        """Path to PEM file for SSL/TLS connection."""
        self._pem_file_path = path
        return self

    def database(self, name: str) -> QueryDocumentDbBuilder:
        """DocumentDB database name."""
        self._database = name
        return self

    def collection(self, name: str) -> QueryDocumentDbBuilder:
        """DocumentDB collection name."""
        self._collection = name
        return self

    # ------------------------------------------------------------------
    # Performance
    # ------------------------------------------------------------------

    def batch_size(self, value: int) -> QueryDocumentDbBuilder:
        """Documents to process per batch (default 1000)."""
        self._batch_size = value
        return self

    def export_chunk_size(self, value: int) -> QueryDocumentDbBuilder:
        """Records to accumulate before writing to disk (default 50000)."""
        self._export_chunk_size = value
        return self

    # ------------------------------------------------------------------
    # Query filters
    # ------------------------------------------------------------------

    def filter(self, field_path: str, operator: str, value: Any) -> QueryDocumentDbBuilder:
        """Add a filter operation to the query.

        Args:
            field_path: Dot-separated path (e.g. ``"file_info.file_type_extension"``).
            operator: ``"=="``, ``"!="``, ``">"``, ``"<"``, ``">="``, ``"<="``,
                      ``"in"``, ``"not in"``.
            value: Value to compare against.
        """
        self._filters.append(FilterOperation(field_path, operator, value))
        return self

    # ------------------------------------------------------------------
    # Export fields
    # ------------------------------------------------------------------

    def export_field(
        self,
        name: str,
        source_path: str = None,
        condition_field: str = None,
        condition_operator: str = None,
        condition_value: Any = None,
    ) -> QueryDocumentDbBuilder:
        """Add a field to export in the output.

        Args:
            name: Output field name.
            source_path: Source field path (defaults to *name*).
            condition_field: Optional field for conditional export.
            condition_operator: Optional operator for condition.
            condition_value: Optional value for condition.
        """
        condition = None
        if condition_field is not None and condition_operator is not None and condition_value is not None:
            condition = FilterOperation(condition_field, condition_operator, condition_value)

        self._export_fields.append(ExportField(
            name=name,
            source_path=source_path or name,
            condition=condition,
        ))
        return self

    # ------------------------------------------------------------------
    # Build
    # ------------------------------------------------------------------

    def build(self) -> Dict[str, Any]:
        """Return the complete config dict for ``query_documentdb.py``."""
        return {
            "mongo_url": self._mongo_url,
            "pem_file_path": self._pem_file_path,
            "database": self._database,
            "collection": self._collection,
            "query": {
                "filters": [f.to_dict() for f in self._filters],
                "export_fields": [e.to_dict() for e in self._export_fields],
            },
            "batch_size": self._batch_size,
            "export_chunk_size": self._export_chunk_size,
        }

    # ------------------------------------------------------------------
    # Utilities
    # ------------------------------------------------------------------

    @staticmethod
    def from_dict(config: Dict[str, Any]) -> QueryDocumentDbBuilder:
        """Reconstruct a builder from a config dictionary."""
        builder = QueryDocumentDbBuilder()
        builder._mongo_url = config.get("mongo_url", "")
        builder._pem_file_path = config.get("pem_file_path", "")
        builder._database = config.get("database", "")
        builder._collection = config.get("collection", "")
        builder._batch_size = config.get("batch_size", 1000)
        builder._export_chunk_size = config.get("export_chunk_size", 50000)

        query = config.get("query", {})
        for f in query.get("filters", []):
            builder.filter(f["field_path"], f["operator"], f["value"])
        for e in query.get("export_fields", []):
            if "condition" in e:
                c = e["condition"]
                builder.export_field(
                    e["name"], e.get("source_path", e["name"]),
                    c["field_path"], c["operator"], c["value"],
                )
            else:
                builder.export_field(e["name"], e.get("source_path"))
        return builder


