from collections.abc import Mapping
from dataclasses import dataclass
from difflib import get_close_matches
from enum import StrEnum
from itertools import chain
import json
from types import MappingProxyType

from . import ast
from .datetimes import DATETIME_EXAMPLES, read_datetime
from .errors import ZQLCheckError
from .parser import MAX_INT64, encode_key
from .registry import FUNCTIONS, ORDERED_TYPES, Capability, Type
from .sources import Array, Dynamic, Field, Object, Scalar, Source, sources as registered_sources


class RowKind(StrEnum):
    RECORD = "record"
    AGGREGATE = "aggregate"


class Role(StrEnum):
    FIELD = "field"
    GROUP_KEY = "group_key"
    MEASURE = "measure"


@dataclass(frozen=True, slots=True)
class Column:
    name: str
    role: Role
    # the paths of a row of the source that the column reads, through the stages before it
    paths: tuple[str, ...] = ()
    # None: a value as the source stores it
    type: Type | None = None
    many: bool = False
    enumerable: bool = False
    # the paths that the column gives away when it is a column of the result
    discloses: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class Output:
    kind: RowKind
    # a record with all its keys: no keep stage has pruned it
    complete: bool
    columns: tuple[Column, ...]


@dataclass(frozen=True, slots=True)
class LinkedObject:
    type: str
    args: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class CheckedQuery:
    query: ast.Query
    source: Source
    output: Output
    discloses_paths: tuple[str, ...]
    reads_paths: tuple[str, ...]
    has_relative_time: bool
    # for each field whose values the source lists, the values of the rows that the query reads
    field_values: Mapping[str, frozenset[str]]
    # Each row that the query reads is linked to one object or more of each set. No set: the query names none.
    linked_objects: tuple[frozenset[LinkedObject], ...]
    # what the query probably gets wrong, and still runs
    warnings: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class Value:
    # None: a value as the source stores it, or a declared array or object
    type: Type | None = None
    structure: Array | Object | None = None
    many: bool = False
    literal: bool = False
    test: bool = False
    enumerable: bool = False
    # the values of a field whose values the source lists
    values: frozenset[str] | None = None
    paths: tuple[str, ...] = ()
    discloses: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class Row:
    kind: RowKind
    columns: tuple[Column, ...]
    complete: bool = False
    # the stage that gave an aggregate row
    stage: str = ""


@dataclass(frozen=True, slots=True)
class RecordScope:
    fields: Mapping[str, Field]
    extra: Field | None
    capabilities: frozenset[Capability]
    rows: str
    prefix: str = ""


@dataclass(frozen=True, slots=True)
class AggregateScope:
    columns: Mapping[str, Column]
    rows: str
    capabilities: frozenset[Capability] = frozenset()


READERS = MappingProxyType({Type.DATETIME: "datetime()", Type.NUMBER: "number()", Type.STRING: "string()"})
NEEDS = MappingProxyType({
    Capability.LINKED_OBJECTS: "linked objects",
    Capability.PROBE_MATCHES: "probe matches",
    Capability.TIME: "a time",
})
LINKED_NEEDS = frozenset((Capability.LINKED_OBJECTS,))
# the aggregates that give away nothing of what they read
COUNTS = frozenset(("count", "countDistinct"))
DURATION_ONLY = frozenset((Type.DURATION,))
PATHS_COLUMNS = ("path", "kinds", "events", "coverage")
STRING_TESTS = MappingProxyType({
    ast.StringOperator.CONTAINS: str.__contains__,
    ast.StringOperator.STARTSWITH: str.startswith,
    ast.StringOperator.ENDSWITH: str.endswith,
})
# past this number of sets, the linked objects of an "or" are not worked out, and the query names none
MAX_LINKED_OBJECT_SETS = 16


def merge(*sequences):
    return tuple(dict.fromkeys(chain.from_iterable(sequences)))


def join_words(words, last="or"):
    words = list(words)
    if len(words) < 2:
        return "".join(words)
    return f"{', '.join(words[:-1])} {last} {words[-1]}"


def did_you_mean(name, candidates, prefix=None):
    # prefix: the candidates are keys, written as a path writes them after the prefix
    # a name is case-sensitive, and the hint is what forgives the case
    lowered = {candidate.lower(): candidate for candidate in sorted(candidates, reverse=True)}
    matches = get_close_matches(name.lower(), lowered, n=1)
    if not matches:
        return ""
    match = lowered[matches[0]]
    if prefix is not None:
        match = prefix + encode_key(match, first=not prefix)
    return f', did you mean "{match}"?'


def type_words(types, last="or"):
    return join_words((f"a {type}" for type in sorted(types)), last)


def readers(types=READERS):
    names = [READERS[type] for type in sorted(types) if type in READERS]
    return f"{join_words(names)} say{'s' if len(names) == 1 else ''} how to read it"


def spell(path, filters="[]"):
    parts = [encode_key(path.root)]
    for segment in path.segments:
        match segment:
            case ast.Member(key=key):
                parts.append("." + encode_key(key, first=False))
            case ast.Index(index=index):
                parts.append(f"[{index}]")
            case ast.Flatten():
                parts.append("[]")
            case _:
                parts.append(filters)
    return "".join(parts)


def describe(node):
    match node:
        case ast.Path():
            return f"`{spell(node, '[where …]')}`"
        case ast.Call(name=name):
            return f"`{name}()`"
        case ast.Linked():
            return "`linked()`"
        case ast.String(value=value):
            return json.dumps(value, ensure_ascii=False)
        case ast.Number(value=value):
            return str(value)
        case ast.Boolean(value=value):
            return "true" if value else "false"
        case ast.Duration(amount=amount, unit=unit):
            return f"{amount}{unit}"
        case ast.DatetimeArithmetic(operator=operator):
            return f"the result of `{operator}`"
    return "a test"


def is_field(node, name):
    return isinstance(node, ast.Path) and node.root == name and not node.segments


def narrow_values(test, name, values):
    # The values of the field that a row can have when the test holds, and whether the test holds for every row
    # that has one of them. Without the second, the values that a "not" leaves are not known.
    match test:
        case ast.And(operands=operands) | ast.Or(operands=operands):
            results = [narrow_values(operand, name, values) for operand in operands]
            combine = frozenset.intersection if isinstance(test, ast.And) else frozenset.union
            return combine(*(subset for subset, _ in results)), all(exact for _, exact in results)
        case ast.Not(operand=operand):
            subset, exact = narrow_values(operand, name, values)
            return (values - subset, True) if exact else (values, False)
        case ast.Comparison(left=left, operator=ast.ComparisonOperator.EQ, right=right):
            for path, literal in ((left, right), (right, left)):
                if is_field(path, name) and isinstance(literal, ast.String):
                    return values & {literal.value}, True
        case ast.StringTest(left=left, operator=operator, right=ast.String(value=literal)) if is_field(left, name):
            return frozenset(value for value in values if STRING_TESTS[operator](value, literal)), True
        case ast.In(left=left, items=items) if is_field(left, name):
            return values & {item.value for item in items if isinstance(item, ast.String)}, True
    return values, False


def get_entity_type(node, fields):
    if isinstance(node, ast.Path) and not node.segments:
        field = fields.get(node.root)
        if isinstance(field, Scalar):
            return field.entity_type
    return None


def get_linked_object_sets(test, fields):
    match test:
        case ast.And(operands=operands):
            return merge(*(get_linked_object_sets(operand, fields) for operand in operands))
        case ast.Or(operands=operands):
            sets = None
            for operand in operands:
                operand_sets = get_linked_object_sets(operand, fields)
                if not operand_sets:
                    return ()
                if sets is None:
                    sets = operand_sets
                    continue
                sets = merge(a | b for a in sets for b in operand_sets)
                if len(sets) > MAX_LINKED_OBJECT_SETS:
                    return ()
            return sets
        case ast.Linked(target=ast.EntityType(name=name), args=args):
            return (frozenset((LinkedObject(name, tuple(str(arg.value) for arg in args)),)),)
        case ast.Comparison(left=left, operator=ast.ComparisonOperator.EQ, right=right):
            for path, literal in ((left, right), (right, left)):
                entity_type = get_entity_type(path, fields)
                if entity_type and isinstance(literal, ast.String):
                    return (frozenset((LinkedObject(entity_type, (literal.value,)),)),)
        case ast.In(left=left, items=items):
            entity_type = get_entity_type(left, fields)
            if entity_type and all(isinstance(item, ast.String) for item in items):
                return (frozenset(LinkedObject(entity_type, (item.value,)) for item in items),)
    return ()


class Checker:
    def __init__(self, source):
        self.source = source
        self.reads = {}
        self.relative = False
        self.warnings = {}

    def read(self, paths):
        for path in paths:
            self.reads.setdefault(path)

    # scopes

    def get_scope(self, row):
        if row.kind is RowKind.RECORD:
            fields = self.source.row_type.fields
            return RecordScope(
                {column.name: fields[column.name] for column in row.columns},
                None,
                self.source.row_type.capabilities,
                f"the rows of `{self.source.name}`",
            )
        return AggregateScope({column.name: column for column in row.columns}, f"the rows after `{row.stage}`")

    def get_element_scope(self, element, spelling):
        # the names in the test of [where …] are the keys of an element of the array
        match element:
            case Object(fields=fields, extra=extra):
                return RecordScope(fields, extra, frozenset(), "the elements of an array", f"{spelling}.")
            case Dynamic():
                return RecordScope({}, element, frozenset(), "the elements of an array", f"{spelling}.")
        raise ZQLCheckError(
            f"the elements of `{spelling[:-2]}` have no key, and `[where …]` tests the keys of an element"
        )

    def check_needs(self, needs, what, scope):
        for capability in sorted(needs - scope.capabilities):
            raise ZQLCheckError(f"{what} needs {NEEDS[capability]}, and {scope.rows} have none")

    # paths

    def check_column(self, node, scope):
        name = None if any(isinstance(segment, ast.Filter) for segment in node.segments) else spell(node)
        column = scope.columns.get(name)
        if column is None:
            name = spell(node, "[where …]")
            hint = did_you_mean(name, scope.columns) or f": {scope.rows} have {join_words(scope.columns, 'and')}"
            raise ZQLCheckError(f'unknown column "{name}"{hint}')
        return Value(
            type=column.type,
            many=column.many,
            enumerable=column.enumerable,
            paths=column.paths,
            discloses=column.discloses,
        )

    def check_path(self, node, scope):
        if isinstance(scope, AggregateScope):
            return self.check_column(node, scope)
        field = scope.fields.get(node.root, scope.extra)
        spelling = scope.prefix + encode_key(node.root, first=not scope.prefix)
        if field is None:
            raise ZQLCheckError(f'unknown field "{spelling}"{did_you_mean(node.root, scope.fields, scope.prefix)}')
        many = False
        for segment in node.segments:
            if isinstance(segment, ast.Member):
                key_spelling = f"{spelling}.{encode_key(segment.key, first=False)}"
                match field:
                    case Object(fields=fields, extra=extra):
                        field = fields.get(segment.key, extra)
                        if field is None:
                            hint = did_you_mean(segment.key, fields, f"{spelling}.")
                            raise ZQLCheckError(f'unknown field "{key_spelling}"{hint}')
                    case Array():
                        raise ZQLCheckError(f"`{spelling}` is an array: `{spelling}[]` selects its elements")
                    case Scalar():
                        raise ZQLCheckError(f"`{spelling}` is a {field.type}: it has no key")
                spelling = key_spelling
                continue
            match field:
                case Array(element=element):
                    field = element
                case Object():
                    raise ZQLCheckError(f"`{spelling}` is an object, not an array")
                case Scalar():
                    raise ZQLCheckError(f"`{spelling}` is a {field.type}, not an array")
            if isinstance(segment, ast.Index):
                spelling = f"{spelling}[{segment.index}]"
                continue
            spelling = f"{spelling}[]"
            many = True
            if isinstance(segment, ast.Filter):
                self.check_test(segment.test, self.get_element_scope(field, spelling))
        paths = (spelling,)
        self.read(paths)
        match field:
            case Scalar():
                return Value(
                    type=field.type,
                    many=many,
                    enumerable=field.values is not None or field.type is Type.BOOL,
                    values=field.values,
                    paths=paths,
                    discloses=paths,
                )
            case Dynamic():
                return Value(many=many, paths=paths, discloses=paths)
        return Value(structure=field, many=many, paths=paths, discloses=paths)

    # expressions

    def check_operand(self, node, scope):
        value = self.check_value(node, scope)
        if isinstance(value.structure, Array):
            raise ZQLCheckError(f"{describe(node)} is an array: `{spell(node, '[where …]')}[]` selects its elements")
        if value.structure is not None:
            raise ZQLCheckError(f"{describe(node)} is an object: a longer path selects one of its values")
        return value

    def check_test(self, node, scope):
        value = self.check_operand(node, scope)
        if value.literal:
            raise ZQLCheckError(f"{describe(node)} is a literal, not a test")
        if value.type is None:
            raise ZQLCheckError(f"{describe(node)} has no type, so it is not a test: a comparison is one")
        if value.type is not Type.BOOL:
            raise ZQLCheckError(f"{describe(node)} is a {value.type}, not a test")
        return value

    def check_datetime_literal(self, node):
        if read_datetime(node.value) is None:
            raise ZQLCheckError(
                f"{describe(node)} is not a datetime: a datetime is written {DATETIME_EXAMPLES}, from 1900 to 2262"
            )

    def check_listed_value(self, node, value, literal):
        # a field with a value that the source does not list has it in an old row, or the query has a typo
        if value.values is not None and isinstance(literal, ast.String) and literal.value not in value.values:
            hint = did_you_mean(literal.value, value.values)
            self.warnings.setdefault(f"{describe(literal)} is not a known value of {describe(node)}{hint}")

    def check_pair(self, left_node, right_node, scope, exact=False, ordered=True):
        left = self.check_operand(left_node, scope)
        right = self.check_operand(right_node, scope)
        if left.literal and right.literal:
            raise ZQLCheckError(
                f"{describe(left_node)} and {describe(right_node)} are two literals: "
                "a test reads a path, a column or a function"
            )
        if exact:
            self.check_listed_value(left_node, left, right_node)
            self.check_listed_value(right_node, right, left_node)
        if left.many and right.many:
            raise ZQLCheckError(
                f"{describe(left_node)} and {describe(right_node)} both select several values: "
                "a test compares the values of one path"
            )
        value = Value(
            type=Type.BOOL,
            test=True,
            enumerable=True,
            paths=merge(left.paths, right.paths),
            discloses=merge(left.discloses, right.discloses),
        )
        for node, operand, other in ((left_node, left, right), (right_node, right, left)):
            if operand.type is None:
                # a value without a type is read as the literal that it is compared to
                if not other.literal:
                    raise ZQLCheckError(f"{describe(node)} has no type: {readers()}")
                return other.type, value
        if left.type is right.type:
            return left.type, value
        for operand, other, other_node in ((left, right, right_node), (right, left, left_node)):
            if operand.type is Type.DATETIME and other.type is Type.STRING and other.literal:
                if ordered:
                    self.check_datetime_literal(other_node)
                return Type.DATETIME, value
        raise ZQLCheckError(
            f"{describe(left_node)} is a {left.type} and {describe(right_node)} is a {right.type}"
        )

    def check_in(self, node, scope):
        left = self.check_operand(node.left, scope)
        if left.literal:
            raise ZQLCheckError(f"{describe(node.left)} is a literal: `in` tests a path, a column or a function")
        types = set()
        for item in node.items:
            types.add(self.check_value(item, scope).type)
        if len(types) > 1:
            raise ZQLCheckError(f"the values of a list have one type, and not {type_words(types, 'and')}")
        item_type = types.pop()
        if (left.type, item_type) == (Type.DATETIME, Type.STRING):
            for item in node.items:
                self.check_datetime_literal(item)
        elif left.type not in (None, item_type):
            raise ZQLCheckError(f"{describe(node.left)} is a {left.type} and the list has {item_type}s")
        for item in node.items:
            self.check_listed_value(node.left, left, item)
        return Value(type=Type.BOOL, test=True, enumerable=True, paths=left.paths, discloses=left.discloses)

    def check_linked(self, node, scope):
        self.check_needs(LINKED_NEEDS, "`linked()`", scope)
        match node.target:
            case ast.EntityType(name=name):
                if name not in self.source.entity_types:
                    raise ZQLCheckError(
                        f'unknown entity type "{name}"{did_you_mean(name, self.source.entity_types)}'
                    )
            case ast.String(value=""):
                raise ZQLCheckError("`linked()` takes an entity type or the key of an object, and \"\" is no key")
        return Value(type=Type.BOOL, test=True, enumerable=True)

    def get_function(self, name):
        function = FUNCTIONS.get(name)
        if function is None:
            raise ZQLCheckError(f'unknown function "{name}"{did_you_mean(name, FUNCTIONS)}')
        return function

    def check_call(self, function, node, scope):
        name = f"`{function.name}()`"
        self.check_needs(function.needs, name, scope)
        parameters = function.parameters
        if len(node.args) < len(parameters) or (len(node.args) > len(parameters) and not function.variadic):
            if function.variadic:
                expected = f"{len(parameters)} arguments or more"
            elif len(parameters) == 1:
                expected = "1 argument"
            else:
                expected = f"{len(parameters) or 'no'} arguments"
            raise ZQLCheckError(f"{name} takes {expected}, and not {len(node.args)}")
        values = []
        for index, arg in enumerate(node.args):
            parameter = parameters[min(index, len(parameters) - 1)]
            if parameter.types == DURATION_ONLY:
                # a bucket of a multiple of a unit starts at no boundary that a reader can predict
                if not (isinstance(arg, ast.Duration) and arg.amount == 1
                        and arg.unit is not ast.DurationUnit.SECOND):
                    raise ZQLCheckError(f"the unit of {name} is 1m, 1h, 1d or 1w, and not {describe(arg)}")
                continue
            value = self.check_operand(arg, scope)
            if value.type is None:
                if not parameter.untyped:
                    raise ZQLCheckError(
                        f"{name} takes {type_words(parameter.types)}, and {describe(arg)} has no type: "
                        f"{readers(parameter.types)}"
                    )
            elif value.type not in parameter.types:
                raise ZQLCheckError(
                    f"{name} takes {type_words(parameter.types)}, and {describe(arg)} is a {value.type}"
                )
            values.append(value)
        if function.name == "probe":
            arg = node.args[0]
            if not (isinstance(arg, ast.Number) and isinstance(arg.value, int) and 0 <= arg.value <= MAX_INT64):
                raise ZQLCheckError(f"{name} takes the id of a probe, an integer without a sign")
        if function.name == "coalesce":
            for arg, value in zip(node.args, values):
                if value.many:
                    raise ZQLCheckError(
                        f"{name} takes one value for each argument, and {describe(arg)} selects several"
                    )
        if function.name == "now":
            self.relative = True
        value_type = function.returns
        if value_type is None:
            types = {value.type for value in values if value.type is not None}
            if types == {Type.DATETIME, Type.STRING}:
                # a string literal is a datetime beside a datetime, as it is in a comparison
                strings = [(arg, value) for arg, value in zip(node.args, values) if value.type is Type.STRING]
                if all(value.literal for _, value in strings):
                    for arg, _ in strings:
                        self.check_datetime_literal(arg)
                    types = {Type.DATETIME}
            if len(types) > 1:
                raise ZQLCheckError(f"the arguments of {name} have one type, and not {type_words(types, 'and')}")
            value_type = types.pop() if types else None
        return Value(
            type=value_type,
            many=any(value.many for value in values),
            test=function.returns is Type.BOOL,
            enumerable=function.enumerable or value_type is Type.BOOL,
            paths=merge(*(value.paths for value in values)),
            discloses=merge(*(value.discloses for value in values)),
        )

    def check_value(self, node, scope):
        match node:
            case ast.String():
                return Value(type=Type.STRING, literal=True)
            case ast.Number():
                return Value(type=Type.NUMBER, literal=True)
            case ast.Boolean():
                return Value(type=Type.BOOL, literal=True, enumerable=True)
            case ast.Duration():
                raise ZQLCheckError(
                    f"{describe(node)} is a duration: it comes after `+` or `-`, or is the unit of `dateTrunc()`"
                )
            case ast.Path():
                return self.check_path(node, scope)
            case ast.Call(name=name):
                function = self.get_function(name)
                if function.aggregate:
                    raise ZQLCheckError(f"`{name}()` is an aggregate: a `stats` stage calls it, and nothing else does")
                return self.check_call(function, node, scope)
            case ast.Linked():
                return self.check_linked(node, scope)
            case ast.DatetimeArithmetic(left=left, operator=operator):
                value = self.check_operand(left, scope)
                if value.type is None:
                    raise ZQLCheckError(
                        f"`{operator}` takes a datetime, and {describe(left)} has no type: "
                        f"{readers((Type.DATETIME,))}"
                    )
                if value.type is not Type.DATETIME:
                    raise ZQLCheckError(f"`{operator}` takes a datetime, and {describe(left)} is a {value.type}")
                return Value(type=Type.DATETIME, many=value.many, paths=value.paths, discloses=value.discloses)
            case ast.Comparison(left=left, operator=operator, right=right):
                value_type, value = self.check_pair(left, right, scope, exact=operator is ast.ComparisonOperator.EQ)
                if operator is not ast.ComparisonOperator.EQ and value_type not in ORDERED_TYPES:
                    raise ZQLCheckError(
                        f"`{operator}` orders datetimes, numbers and strings, and not {value_type}s"
                    )
                return value
            case ast.StringTest(left=left, operator=operator, right=right):
                value_type, value = self.check_pair(left, right, scope, ordered=False)
                if value_type is not Type.STRING:
                    raise ZQLCheckError(f"`{operator}` takes two strings, and not a {value_type}")
                return value
            case ast.In():
                return self.check_in(node, scope)
            case ast.NullTest(operand=operand):
                value = self.check_value(operand, scope)
                if value.literal or value.test:
                    raise ZQLCheckError(
                        f"{describe(operand)} always has a value: `is null` is for a path, a column or a function"
                    )
                return Value(
                    type=Type.BOOL, test=True, enumerable=True, paths=value.paths, discloses=value.discloses,
                )
            case ast.Not(operand=operand):
                value = self.check_test(operand, scope)
                return Value(
                    type=Type.BOOL, test=True, enumerable=True, paths=value.paths, discloses=value.discloses,
                )
            case ast.And(operands=operands) | ast.Or(operands=operands):
                values = [self.check_test(operand, scope) for operand in operands]
                return Value(
                    type=Type.BOOL,
                    test=True,
                    enumerable=True,
                    paths=merge(*(value.paths for value in values)),
                    discloses=merge(*(value.discloses for value in values)),
                )
        raise TypeError(f"not an expression: {node!r}")

    # stages

    def check_sort_key(self, key, scope):
        value = self.check_operand(key.expr, scope)
        if value.many:
            raise ZQLCheckError(f"a `sort` key has one value for each row, and {describe(key.expr)} selects several")
        if value.type is None:
            raise ZQLCheckError(
                f"`sort` orders datetimes, numbers and strings, and {describe(key.expr)} has no type: "
                f"{readers(ORDERED_TYPES)}"
            )
        if value.type not in ORDERED_TYPES:
            raise ZQLCheckError(
                f"`sort` orders datetimes, numbers and strings, and {describe(key.expr)} is a {value.type}"
            )

    def check_keep(self, keys, row):
        if row.kind is not RowKind.RECORD:
            raise ZQLCheckError(
                f"`keep` prunes a record, and the rows after `{row.stage}` are columns: "
                f"`{row.stage}` gives the columns that it names"
            )
        names = [column.name for column in row.columns]
        for key in keys:
            if key not in names:
                raise ZQLCheckError(f'unknown key "{key}"{did_you_mean(key, names, "")}')
        self.read(keys)
        return Row(RowKind.RECORD, tuple(column for column in row.columns if column.name in keys))

    def check_group_key(self, key, scope):
        value = self.check_operand(key.expr, scope)
        name = key.alias
        if name is None:
            # a path has a name of its own, and everything computed takes "as"
            if not isinstance(key.expr, ast.Path):
                raise ZQLCheckError("a group key that is not a path needs a name: `… as <name>`")
            if any(isinstance(segment, ast.Filter) for segment in key.expr.segments):
                raise ZQLCheckError(f"the group key {describe(key.expr)} needs a name: `… as <name>`")
            name = spell(key.expr)
        return Column(
            name=name,
            role=Role.GROUP_KEY,
            paths=value.paths,
            # a value without a type is grouped as a string
            type=value.type or Type.STRING,
            enumerable=value.enumerable,
            discloses=() if value.enumerable else value.discloses,
        )

    def check_aggregation(self, aggregation, scope):
        call = aggregation.call
        function = self.get_function(call.name)
        if not function.aggregate:
            aggregates = join_words(f"{f.name}()" for f in FUNCTIONS.values() if f.aggregate)
            raise ZQLCheckError(f"`{call.name}()` is not an aggregate: a `stats` stage calls {aggregates}")
        value = self.check_call(function, call, scope)
        if aggregation.test is not None:
            self.check_test(aggregation.test, scope)
        name = aggregation.alias
        if name is None:
            if call.name != "count":
                raise ZQLCheckError(f"`{call.name}()` needs a name: `{call.name}(…) as <name>`")
            name = call.name
        return Column(
            name=name,
            role=Role.MEASURE,
            paths=value.paths,
            type=value.type,
            # the most recent values of a path with [] are several, and every other aggregate gives one value
            many=call.name == "latest" and value.many,
            enumerable=value.type is Type.BOOL,
            discloses=() if call.name in COUNTS else value.discloses,
        )

    def get_aggregate_row(self, columns, stage):
        names = set()
        for column in columns:
            if column.name in names:
                raise ZQLCheckError(
                    f'two columns of `{stage}` have the name "{column.name}": `as` gives a column another name'
                )
            names.add(column.name)
        return Row(RowKind.AGGREGATE, tuple(columns), stage=stage)

    def check_stats(self, stage, scope):
        measures = [self.check_aggregation(aggregation, scope) for aggregation in stage.aggregations]
        keys = [self.check_group_key(key, scope) for key in stage.by]
        return self.get_aggregate_row((*keys, *measures), "stats")

    def check_paths(self, stage, scope, row):
        keys = [self.check_group_key(key, scope) for key in stage.by]
        # a key can be data, so a census gives away what a whole row does
        record = tuple(column.name for column in row.columns)
        path, kinds, events, coverage = PATHS_COLUMNS
        return self.get_aggregate_row(
            (
                *keys,
                Column(path, Role.GROUP_KEY, record, Type.STRING, discloses=record),
                Column(kinds, Role.MEASURE, record, Type.STRING, many=True, discloses=record),
                Column(events, Role.MEASURE, (), Type.NUMBER),
                Column(coverage, Role.MEASURE, (), Type.NUMBER),
            ),
            "paths",
        )

    def check(self, query):
        fields = self.source.row_type.fields
        row = Row(
            RowKind.RECORD,
            tuple(
                Column(name, Role.FIELD, (name,), field.type if isinstance(field, Scalar) else None, discloses=(name,))
                for name, field in fields.items()
            ),
            complete=True,
        )
        # the tests that narrow the rows that the query reads. A test after a limit or a stats narrows the
        # result, and the result still depends on the rows that the test refuses.
        tests = []
        only_where = True
        narrowing = True
        sorted_rows = False
        unsorted_limit = False
        for stage in query.stages:
            scope = self.get_scope(row)
            match stage:
                case ast.Where(test=test):
                    self.check_test(test, scope)
                    if narrowing:
                        tests.append(test)
                case ast.Sort(keys=keys):
                    for key in keys:
                        self.check_sort_key(key, scope)
                    sorted_rows = True
                case ast.Limit():
                    unsorted_limit = unsorted_limit or not sorted_rows
                    narrowing = False
                case ast.Keep(keys=keys):
                    row = self.check_keep(keys, row)
                case ast.Stats():
                    if unsorted_limit:
                        # the first rows of no order are not the top rows, and the result does not show it
                        raise ZQLCheckError(
                            "a `limit` ahead of a `stats` takes the first rows of an order: a `sort` comes before it"
                        )
                    row = self.check_stats(stage, scope)
                    narrowing = False
                    sorted_rows = False
                case ast.Paths():
                    if not only_where:
                        raise ZQLCheckError("only `where` stages come before `paths`")
                    row = self.check_paths(stage, scope, row)
                    narrowing = False
                    sorted_rows = False
                case _:
                    raise TypeError(f"not a stage: {stage!r}")
            only_where = only_where and isinstance(stage, ast.Where)
        discloses_paths = merge(*(column.discloses for column in row.columns))
        self.read(discloses_paths)
        field_values = {}
        for name, field in fields.items():
            if isinstance(field, Scalar) and field.values is not None:
                values = field.values
                for test in tests:
                    values &= narrow_values(test, name, field.values)[0]
                field_values[name] = values
        return CheckedQuery(
            query=query,
            source=self.source,
            output=Output(row.kind, row.complete, row.columns),
            discloses_paths=discloses_paths,
            reads_paths=tuple(self.reads),
            has_relative_time=self.relative,
            field_values=MappingProxyType(field_values),
            linked_objects=merge(*(get_linked_object_sets(test, fields) for test in tests)),
            warnings=tuple(self.warnings),
        )


def check(query, sources=registered_sources):
    source = sources.get(query.source)
    if source is None:
        raise ZQLCheckError(f'unknown source "{query.source}"{did_you_mean(query.source, sources.names())}')
    return Checker(source).check(query)
