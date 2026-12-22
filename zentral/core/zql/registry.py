from dataclasses import dataclass
from enum import StrEnum
from types import MappingProxyType


class Type(StrEnum):
    BOOL = "bool"
    DATETIME = "datetime"
    DURATION = "duration"
    NUMBER = "number"
    STRING = "string"


class Capability(StrEnum):
    LINKED_OBJECTS = "linked_objects"
    PROBE_MATCHES = "probe_matches"
    TIME = "time"


VALUE_TYPES = frozenset(Type) - {Type.DURATION}
ORDERED_TYPES = frozenset((Type.DATETIME, Type.NUMBER, Type.STRING))


@dataclass(frozen=True, slots=True)
class Parameter:
    name: str
    types: frozenset[Type] = VALUE_TYPES
    # A value without a type, a path that the source does not declare, is read as the parameter needs it.
    # Without this, the query has to say how to read it, with number(), string() or datetime().
    untyped: bool = True


@dataclass(frozen=True, slots=True, kw_only=True)
class Function:
    name: str
    parameters: tuple[Parameter, ...] = ()
    # the last parameter takes one argument or more
    variadic: bool = False
    # None: the type of its arguments
    returns: Type | None
    needs: frozenset[Capability] = frozenset()
    aggregate: bool = False
    # its values can be listed without reading a row
    enumerable: bool = False


def by_name(*functions):
    functions_by_name = {}
    for function in functions:
        if function.name in functions_by_name:
            raise ValueError(f"two functions with the name {function.name}")
        functions_by_name[function.name] = function
    return MappingProxyType(functions_by_name)


FUNCTIONS = by_name(
    Function(name="number", parameters=(Parameter("x"),), returns=Type.NUMBER),
    Function(name="string", parameters=(Parameter("x"),), returns=Type.STRING),
    Function(name="datetime", parameters=(Parameter("x"),), returns=Type.DATETIME),
    Function(name="coalesce", parameters=(Parameter("a"), Parameter("b")), variadic=True, returns=None),
    Function(
        name="dateTrunc",
        parameters=(
            Parameter("t", frozenset((Type.DATETIME,)), untyped=False),
            Parameter("unit", frozenset((Type.DURATION,)), untyped=False),
        ),
        returns=Type.DATETIME,
        enumerable=True,
    ),
    Function(name="now", returns=Type.DATETIME),
    Function(
        name="probe",
        parameters=(Parameter("id", frozenset((Type.NUMBER,)), untyped=False),),
        returns=Type.BOOL,
        needs=frozenset((Capability.PROBE_MATCHES,)),
    ),
    Function(name="count", returns=Type.NUMBER, aggregate=True),
    Function(name="countDistinct", parameters=(Parameter("x"),), returns=Type.NUMBER, aggregate=True),
    Function(name="min", parameters=(Parameter("x", ORDERED_TYPES, untyped=False),), returns=None, aggregate=True),
    Function(name="max", parameters=(Parameter("x", ORDERED_TYPES, untyped=False),), returns=None, aggregate=True),
    Function(
        name="avg", parameters=(Parameter("x", frozenset((Type.NUMBER,))),), returns=Type.NUMBER, aggregate=True,
    ),
    Function(
        name="sum", parameters=(Parameter("x", frozenset((Type.NUMBER,))),), returns=Type.NUMBER, aggregate=True,
    ),
    Function(
        name="latest",
        parameters=(Parameter("x"),),
        returns=None,
        needs=frozenset((Capability.TIME,)),
        aggregate=True,
    ),
)
