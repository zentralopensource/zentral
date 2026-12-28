from collections.abc import Mapping
from dataclasses import dataclass
import threading

from .registry import Capability, Type


@dataclass(frozen=True, slots=True)
class Scalar:
    type: Type
    # the values that the field can have, when the source can list them without reading a row
    values: frozenset[str] | None = None
    # the entity type whose id is the value of the field
    entity_type: str | None = None


@dataclass(frozen=True, slots=True)
class Array:
    element: Field


@dataclass(frozen=True, slots=True)
class Object:
    fields: Mapping[str, Field]
    # what a key that is not in fields is. None: the object has no other key.
    extra: Field | None = None


@dataclass(frozen=True, slots=True)
class Dynamic:
    pass


# a value that the source does not declare: any key and any index can be read in it, and nothing says its type
DYNAMIC = Dynamic()

Field = Scalar | Array | Object | Dynamic


@dataclass(frozen=True, slots=True)
class RowType:
    # the top-level keys of a row, in the order of a result
    fields: Mapping[str, Field]
    capabilities: frozenset[Capability] = frozenset()


@dataclass(frozen=True, slots=True)
class Source:
    name: str
    row_type: RowType
    # the entity types that linked() can name on this source
    entity_types: frozenset[str] = frozenset()


class Sources:
    # A source is registered as a name and a factory, and built at the first query that names it:
    # an app registers its source when it is loaded, before the other apps have registered what the source lists.

    def __init__(self):
        # reentrant: a factory can read the registry, for the fields of another source
        self._lock = threading.RLock()
        self._factories = {}
        self._sources = {}

    def register(self, name, factory):
        with self._lock:
            if name in self._factories:
                raise ValueError(f"two sources with the name {name}")
            self._factories[name] = factory

    def names(self):
        with self._lock:
            return sorted(self._factories)

    def get(self, name):
        with self._lock:
            source = self._sources.get(name)
            if source is None:
                factory = self._factories.get(name)
                if factory is None:
                    return None
                source = self._sources[name] = factory()
            return source


sources = Sources()
