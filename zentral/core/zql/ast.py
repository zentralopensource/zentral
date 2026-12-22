from dataclasses import dataclass
from decimal import Decimal
from enum import StrEnum


class ComparisonOperator(StrEnum):
    EQ = "=="
    LT = "<"
    LE = "<="
    GT = ">"
    GE = ">="


class StringOperator(StrEnum):
    CONTAINS = "contains"
    STARTSWITH = "startswith"
    ENDSWITH = "endswith"


class ArithmeticOperator(StrEnum):
    PLUS = "+"
    MINUS = "-"


class DurationUnit(StrEnum):
    SECOND = "s"
    MINUTE = "m"
    HOUR = "h"
    DAY = "d"
    WEEK = "w"

    @property
    def seconds(self):
        return DURATION_UNIT_SECONDS[self]


DURATION_UNIT_SECONDS = {
    DurationUnit.SECOND: 1,
    DurationUnit.MINUTE: 60,
    DurationUnit.HOUR: 3600,
    DurationUnit.DAY: 86400,
    DurationUnit.WEEK: 604800,
}


class Node:
    __slots__ = ()


# literals


@dataclass(frozen=True, slots=True)
class String(Node):
    value: str


@dataclass(frozen=True, slots=True)
class Number(Node):
    # an int for a literal without a fraction, the exact decimal for the others
    value: int | Decimal


@dataclass(frozen=True, slots=True)
class Boolean(Node):
    value: bool


@dataclass(frozen=True, slots=True)
class Duration(Node):
    amount: int
    unit: DurationUnit

    @property
    def seconds(self):
        return self.amount * self.unit.seconds


Literal = String | Number | Boolean | Duration


# paths


@dataclass(frozen=True, slots=True)
class Member(Node):
    key: str


@dataclass(frozen=True, slots=True)
class Index(Node):
    index: int


@dataclass(frozen=True, slots=True)
class Flatten(Node):
    pass


@dataclass(frozen=True, slots=True)
class Filter(Node):
    # the names in the test are the keys of an element of the array
    test: Expr


Segment = Member | Index | Flatten | Filter


@dataclass(frozen=True, slots=True)
class Path(Node):
    # the keys are decoded: the key in backticks `a\`b` is "a`b"
    root: str
    segments: tuple[Segment, ...] = ()


# expressions


@dataclass(frozen=True, slots=True)
class Call(Node):
    name: str
    args: tuple[Expr, ...] = ()


@dataclass(frozen=True, slots=True)
class EntityType(Node):
    name: str


@dataclass(frozen=True, slots=True)
class Linked(Node):
    target: EntityType | String
    args: tuple[String | Number, ...]


@dataclass(frozen=True, slots=True)
class DatetimeArithmetic(Node):
    left: Expr
    operator: ArithmeticOperator
    duration: Duration


# A negated operator is a Not in front of its test: "a != b" is Not(Comparison(a, ==, b)), and the same for
# "not in", "not contains", "not startswith", "not endswith" and "is not null". No test has a negated form,
# so a walk of the tree has one place where it reads a negation.


@dataclass(frozen=True, slots=True)
class In(Node):
    left: Expr
    items: tuple[Literal, ...]


@dataclass(frozen=True, slots=True)
class StringTest(Node):
    left: Expr
    operator: StringOperator
    right: Expr


@dataclass(frozen=True, slots=True)
class Comparison(Node):
    left: Expr
    operator: ComparisonOperator
    right: Expr


@dataclass(frozen=True, slots=True)
class NullTest(Node):
    operand: Expr


@dataclass(frozen=True, slots=True)
class Not(Node):
    operand: Expr


# "a and b and c" is one And with three operands, and "a and (b and c)" is the same node:
# an And has two operands or more, in the order of the query, and none of them is an And


@dataclass(frozen=True, slots=True)
class And(Node):
    operands: tuple[Expr, ...]


@dataclass(frozen=True, slots=True)
class Or(Node):
    operands: tuple[Expr, ...]


Expr = (Or | And | Not | NullTest | Comparison | StringTest | In
        | DatetimeArithmetic | Linked | Call | Path | String | Number | Boolean | Duration)


# stages


@dataclass(frozen=True, slots=True)
class Where(Node):
    test: Expr


@dataclass(frozen=True, slots=True)
class Aggregation(Node):
    call: Call
    test: Expr | None = None
    alias: str | None = None


@dataclass(frozen=True, slots=True)
class GroupKey(Node):
    expr: Expr
    alias: str | None = None


@dataclass(frozen=True, slots=True)
class Stats(Node):
    aggregations: tuple[Aggregation, ...]
    by: tuple[GroupKey, ...] = ()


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
    keys: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class Paths(Node):
    by: tuple[GroupKey, ...] = ()


Stage = Where | Stats | Sort | Limit | Keep | Paths


@dataclass(frozen=True, slots=True)
class Query(Node):
    source: str
    stages: tuple[Stage, ...] = ()
