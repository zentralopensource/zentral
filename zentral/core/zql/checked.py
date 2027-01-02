from dataclasses import dataclass
from decimal import Decimal
from enum import StrEnum

from .ast import ComparisonOperator, EntityType, Flatten, Index, Member, Number, String, StringOperator
from .registry import Type
from .sources import Field, Scalar


# The tree that the checker gives, for what compiles a query. It has the shape of the syntax tree, and each name and
# each literal is resolved: a compiler reads this tree and the source, and never the syntax tree.
#
# An expression has a type, and "many" when it can have several values. The type None is a value as the source stores
# it: a compiler reads it as it is, for a test of presence, an aggregate or a group key. Where the query says how to
# read it, it is in a Read.


class Node:
    __slots__ = ()


# columns


class Role(StrEnum):
    FIELD = "field"
    GROUP_KEY = "group_key"
    MEASURE = "measure"


@dataclass(frozen=True, slots=True)
class Column(Node):
    # a column of the result, and in an expression, a column of the stats or the paths before it
    name: str
    role: Role
    # The paths of a row of the source that the column reads, through the stages before it. The test in the brackets
    # of a path reads some too. The test after an aggregate picks rows, and its paths are not here. The census of
    # `paths` reads the whole row, and its columns have none.
    paths: tuple[str, ...] = ()
    # None: a value as the source stores it
    type: Type | None = None
    many: bool = False
    # a group key whose values had no type: each one is a string now, and strings do not have the order of numbers
    stringified: bool = False


# expressions


@dataclass(frozen=True, slots=True)
class Literal(Node):
    type: Type
    # a datetime is the nanoseconds from the epoch, and a duration is seconds
    value: str | int | Decimal | bool

    many = False


@dataclass(frozen=True, slots=True)
class Filter(Node):
    # the root of a path in the test is a key of an element of the array
    test: Expr


Segment = Member | Index | Flatten | Filter


@dataclass(frozen=True, slots=True)
class Path(Node):
    root: str
    segments: tuple[Segment, ...]
    # what the source declares at the end of the path
    field: Field

    @property
    def type(self):
        return self.field.type if isinstance(self.field, Scalar) else None

    @property
    def many(self):
        return any(isinstance(segment, (Flatten, Filter)) for segment in self.segments)


@dataclass(frozen=True, slots=True)
class Read(Node):
    # A value without a type, read as the query says. It is null when the stored value has another type: a number is
    # not read in a string, and a string is not made of a number. A datetime is read as datetime() reads it.
    operand: Path | Column | Call
    type: Type

    @property
    def many(self):
        return self.operand.many


@dataclass(frozen=True, slots=True)
class Call(Node):
    # a function of the registry that is not an aggregate
    name: str
    args: tuple[Expr, ...]
    type: Type | None

    @property
    def many(self):
        return any(arg.many for arg in self.args)


@dataclass(frozen=True, slots=True)
class DatetimeArithmetic(Node):
    left: Expr
    # negative for a "-"
    seconds: int

    type = Type.DATETIME

    @property
    def many(self):
        return self.left.many


class Test(Node):
    # A test has two answers. It holds when it holds for at least one of the values of its operand, and it does not
    # hold when there is none.
    __slots__ = ()
    type = Type.BOOL
    many = False


@dataclass(frozen=True, slots=True)
class Linked(Test):
    target: EntityType | String
    args: tuple[String | Number, ...]


@dataclass(frozen=True, slots=True)
class In(Test):
    left: Expr
    items: tuple[Literal, ...]


@dataclass(frozen=True, slots=True)
class StringTest(Test):
    left: Expr
    operator: StringOperator
    right: Expr


@dataclass(frozen=True, slots=True)
class Comparison(Test):
    # the two sides have the same type
    left: Expr
    operator: ComparisonOperator
    right: Expr


@dataclass(frozen=True, slots=True)
class NullTest(Test):
    operand: Expr


@dataclass(frozen=True, slots=True)
class Not(Test):
    operand: Expr


@dataclass(frozen=True, slots=True)
class And(Test):
    operands: tuple[Expr, ...]


@dataclass(frozen=True, slots=True)
class Or(Test):
    operands: tuple[Expr, ...]


Expr = (Or | And | Not | NullTest | Comparison | StringTest | In
        | DatetimeArithmetic | Linked | Call | Read | Path | Column | Literal)


# stages


@dataclass(frozen=True, slots=True)
class Where(Node):
    test: Expr


@dataclass(frozen=True, slots=True)
class Aggregation(Node):
    column: Column
    # the name of an aggregate of the registry
    function: str
    args: tuple[Expr, ...]
    test: Expr | None = None


@dataclass(frozen=True, slots=True)
class GroupKey(Node):
    # When the column is stringified, the expression has no type and becomes a string, or it has the strings of an
    # earlier column that is stringified.
    column: Column
    expr: Expr


@dataclass(frozen=True, slots=True)
class Stats(Node):
    aggregations: tuple[Aggregation, ...]
    by: tuple[GroupKey, ...] = ()

    @property
    def columns(self):
        return tuple(item.column for item in (*self.by, *self.aggregations))


@dataclass(frozen=True, slots=True)
class SortKey(Node):
    expr: Expr
    descending: bool = False


@dataclass(frozen=True, slots=True)
class Sort(Node):
    keys: tuple[SortKey, ...]


@dataclass(frozen=True, slots=True)
class Limit(Node):
    count: int


@dataclass(frozen=True, slots=True)
class Keep(Node):
    # the keys that the rows still have, each one once, in the order of a row
    keys: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class Paths(Node):
    by: tuple[GroupKey, ...]
    # the path, the kinds of its values, the number of rows that have it, and the part of the rows that this is
    census: tuple[Column, ...]

    @property
    def columns(self):
        return (*(key.column for key in self.by), *self.census)


Stage = Where | Stats | Sort | Limit | Keep | Paths
