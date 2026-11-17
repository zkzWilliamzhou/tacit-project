"""One policy object owns every bound. Exceeding a bound fails closed.

Design rule from the security gate: a global "max resources" knob is not
sufficient, because an attacker can shift cost from one dimension to another.
"""

from __future__ import annotations

from .errors import ResourceError

MAX_FILE_SIZE = 8 * 1024 * 1024          # per regular file
MAX_TOTAL_BYTES = 64 * 1024 * 1024      # per whole scan
MAX_MANIFEST_SIZE = 2 * 1024 * 1024
MAX_STATE_SIZE = 16 * 1024 * 1024
MAX_REPORT_SIZE = 16 * 1024 * 1024
MAX_FILES = 20_000
MAX_DEPTH = 32
MAX_PATH_LENGTH = 1024
MAX_LINE_LENGTH = 64 * 1024
MAX_REGEX_INPUT = 256 * 1024
MAX_REGEX_PATTERN = 512
MAX_YAML_DEPTH = 32
MAX_JSON_DEPTH = 32
MAX_EVIDENCE_ITEMS = 20_000
MAX_EVENTS_PER_ASSUMPTION = 100
MAX_RUNS_IN_STATE = 100

READ_CHUNK = 64 * 1024


class LimitPolicy:
    """Mutable-by-construction limits, but only one instance is used per run."""

    def __init__(self) -> None:
        self.max_file_size = MAX_FILE_SIZE
        self.max_total_bytes = MAX_TOTAL_BYTES
        self.max_manifest_size = MAX_MANIFEST_SIZE
        self.max_state_size = MAX_STATE_SIZE
        self.max_report_size = MAX_REPORT_SIZE
        self.max_files = MAX_FILES
        self.max_depth = MAX_DEPTH
        self.max_path_length = MAX_PATH_LENGTH
        self.max_line_length = MAX_LINE_LENGTH
        self.max_regex_input = MAX_REGEX_INPUT
        self.max_regex_pattern = MAX_REGEX_PATTERN
        self.max_yaml_depth = MAX_YAML_DEPTH
        self.max_json_depth = MAX_JSON_DEPTH
        self.max_evidence_items = MAX_EVIDENCE_ITEMS
        self.total_bytes = 0
        self.file_count = 0
        self.redaction_count = 0

    def check_file(self, size: int, logical: str) -> None:
        if size > self.max_file_size:
            raise ResourceError(
                "file exceeds size limit",
                detail=f"path={logical} size={size} limit={self.max_file_size}",
            )
        if self.file_count + 1 > self.max_files:
            raise ResourceError(
                "file count limit exceeded", detail=f"limit={self.max_files}"
            )
        if self.total_bytes + size > self.max_total_bytes:
            raise ResourceError(
                "total byte limit exceeded", detail=f"limit={self.max_total_bytes}"
            )
        self.file_count += 1
        self.total_bytes += size

    def check_line(self, line: str, logical: str) -> None:
        if len(line) > self.max_line_length:
            raise ResourceError(
                "line exceeds length limit",
                detail=f"path={logical} line={len(line)} limit={self.max_line_length}",
            )

    def check_depth(self, depth: int) -> None:
        if depth > self.max_depth:
            raise ResourceError(
                "directory depth limit exceeded", detail=f"depth={depth} limit={self.max_depth}"
            )

    def check_regex_input(self, length: int) -> None:
        if length > self.max_regex_input:
            raise ResourceError(
                "regex input exceeds limit",
                detail=f"length={length} limit={self.max_regex_input}",
            )

    def check_evidence(self, count: int) -> None:
        if count >= self.max_evidence_items:
            raise ResourceError(
                "evidence item limit exceeded", detail=f"limit={self.max_evidence_items}"
            )

    def as_dict(self) -> dict:
        return {
            "max_file_size": self.max_file_size,
            "max_total_bytes": self.max_total_bytes,
            "max_manifest_size": self.max_manifest_size,
            "max_state_size": self.max_state_size,
            "max_files": self.max_files,
            "max_depth": self.max_depth,
            "max_path_length": self.max_path_length,
            "max_line_length": self.max_line_length,
            "max_regex_input": self.max_regex_input,
            "max_regex_pattern": self.max_regex_pattern,
            "max_yaml_depth": self.max_yaml_depth,
            "max_json_depth": self.max_json_depth,
            "max_evidence_items": self.max_evidence_items,
        }
