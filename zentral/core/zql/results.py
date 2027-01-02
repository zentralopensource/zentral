from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True, slots=True)
class CostEntry:
    used: int
    # None: measured, and not limited
    limit: int | None = None


@dataclass(frozen=True, slots=True)
class Cost:
    elapsed_ms: CostEntry
    # what else the store measures, by name, for example "rows_scanned": what it does not measure is absent
    others: Mapping[str, CostEntry] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class ZQLResult:
    # the values of each row, by the names of the columns of the checked query
    rows: tuple[Mapping[str, Any], ...]
    cost: Cost
