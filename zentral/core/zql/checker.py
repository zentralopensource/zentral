from collections.abc import Mapping
from dataclasses import dataclass
from difflib import get_close_matches
from enum import StrEnum
from itertools import chain
import json
from types import MappingProxyType

from . import ast, checked
from .checked import Column, Role
from .datetimes import DATETIME_EXAMPLES, read_datetime
from .errors import ZQLCheckError
from .parser import MAX_INT64, encode_key
from .registry import CAPABILITY_NAMES, FUNCTIONS, LINKED, ORDERED_TYPES, Capability, Type
from .sources import Array, Dynamic, Field, Object, Scalar, Source, sources as registered_sources


class RowKind(StrEnum):
    RECORD = "record"
    AGGREGATE = "aggregate"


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
    # the stages of the query, with each name and each literal resolved: what a compiler reads
    stages: tuple[checked.Stage, ...]
    output: Output
    has_relative_time: bool
    # For each field whose values the source lists, the values of the rows that the query reads: the listed ones,
    # and the ones that a test names and that the source does not list, which an old row can have. A row can have
    # another value that is not listed, so an empty set does not say that the query reads no row.
    field_values: Mapping[str, frozenset[str]]
    # Each row that the query reads is linked to one object or more of each set. No set: the query names none.
    linked_objects: tuple[frozenset[LinkedObject], ...]
    # what the query probably gets wrong, and still runs
    warnings: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class Value:
    # the expression in the tree that the checker gives
    node: checked.Expr
    # None: a value as the source stores it, or a declared array or object
    type: Type | None = None
    structure: Array | Object | None = None
    many: bool = False
    stringified: bool = False
    literal: bool = False
    test: bool = False
    # the values of a field whose values the source lists
    values: frozenset[str] | None = None
    paths: tuple[str, ...] = ()


def build_test(node, paths=()):
    return Value(node, type=Type.BOOL, test=True, paths=paths)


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


READERS = MappingProxyType({
    Type.BOOL: "bool", Type.DATETIME: "datetime", Type.NUMBER: "number", Type.STRING: "string"
})
DURATION_ONLY = frozenset((Type.DURATION,))
PATHS_COLUMNS = ("path", "kinds", "events", "coverage")
STRING_TESTS = MappingProxyType({
    ast.StringOperator.CONTAINS: str.__contains__,
    ast.StringOperator.STARTSWITH: str.startswith,
    ast.StringOperator.ENDSWITH: str.endswith,
})
# past this number of sets, or of objects in them, the linked objects of an "or" are not worked out, and the query
# names none
MAX_LINKED_OBJECT_SETS = 16
MAX_LINKED_OBJECTS = 1000
# the nearest name takes a comparison with each known value, and a query can list thousands of unknown ones
MAX_WARNINGS = 10
# past this number of values that the source does not list, the string tests on the field are not worked out: each one
# is tried on each value
MAX_UNKNOWN_VALUES = 100
# Each path in the brackets of a [where …] has the spelling of the path before them, and each column has the paths of
# the columns that it reads. Without these limits, the paths of a query take the square of its length.
MAX_FILTERED_PATH_LENGTH = 500
MAX_COLUMN_PATHS = 100
# the spelling of a path is built again at each of its keys and brackets, which takes the square of their number
MAX_PATH_PARTS = 32


def merge(*sequences):
    return tuple(dict.fromkeys(chain.from_iterable(sequences)))


def merge_paths(*paths):
    # most expressions read the paths of one operand, and they share its tuple
    paths = [operand_paths for operand_paths in paths if operand_paths]
    return paths[0] if len(paths) == 1 else merge(*paths)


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
    return f' Did you mean "{match}"?'


def type_words(types, last="or"):
    return join_words((f"a {type}" for type in sorted(types)), last)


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
            return "`true`" if value else "`false`"
        case ast.Duration(amount=amount, unit=unit):
            return f"{amount}{unit}"
        case ast.DatetimeArithmetic(operator=operator):
            return f"the result of `{operator}`"
    return "a test"


def start(text):
    # str.capitalize() makes the rest of the text lowercase
    return text[:1].upper() + text[1:]


def spell_operand(node):
    return spell(node, "[where …]") if isinstance(node, ast.Path) else f"{node.name}(…)"


def how_to_read(node, types):
    operand = spell_operand(node)
    return f"Write {join_words(f'`{READERS[type]}({operand})`' for type in sorted(types))}."


def describe_unread(node, value, types):
    if not value.stringified:
        return f"{describe(node)} has no type. {how_to_read(node, types)}"
    # A reading function comes too late here: the value is a string already. A column with another name than its group
    # key does not say what the key is.
    key = spell(node) if isinstance(node, ast.Path) and node.segments else "…"
    keys = join_words(f"`by {READERS[type]}({key}) as <name>`" for type in sorted(types))
    if Type.STRING in types:
        return f"The order of {describe(node)} is not known, because its group key has no type. Write {keys}."
    return f"{describe(node)} is a string here, because its group key has no type. Write {keys}."


def is_field(node, name):
    return isinstance(node, ast.Path) and node.root == name and not node.segments


def get_named_values(test, name):
    # the values that the test compares the field to: a row can have one that the source does not list
    match test:
        case ast.And(operands=operands) | ast.Or(operands=operands):
            return frozenset().union(*(get_named_values(operand, name) for operand in operands))
        case ast.Not(operand=operand):
            return get_named_values(operand, name)
        case ast.Comparison(left=left, operator=ast.ComparisonOperator.EQ, right=right):
            for path, literal in ((left, right), (right, left)):
                if is_field(path, name) and isinstance(literal, ast.String):
                    return frozenset((literal.value,))
        case ast.In(left=left, items=items) if is_field(left, name):
            return frozenset(item.value for item in items if isinstance(item, ast.String))
    return frozenset()


@dataclass(frozen=True, slots=True)
class Narrowed:
    # The values that a row can have when a test holds: the ones of the set, or all the values but the ones of the
    # set. A query can have thousands of "!=", and a copy of all the values for each one does not fit in memory.
    values: frozenset[str]
    excluded: bool = False
    # The test holds for every row that has one of the values. If not, the values that a "not" leaves are not known.
    exact: bool = True


ANY_VALUE = Narrowed(frozenset(), excluded=True, exact=False)


def narrow_values(test, name, values):
    # values: the ones that a string test is tried on. None: too many of them, and a string test says nothing.
    match test:
        case ast.And(operands=operands) | ast.Or(operands=operands):
            # an "and" keeps what each operand keeps, and an "or" leaves out what each operand leaves out
            union = isinstance(test, ast.Or)
            kept = None
            left_out = set()
            exact = True
            for operand in operands:
                narrowed = narrow_values(operand, name, values)
                exact = exact and narrowed.exact
                if narrowed.excluded is not union:
                    left_out |= narrowed.values
                else:
                    kept = narrowed.values if kept is None else kept & narrowed.values
            if kept is None:
                return Narrowed(frozenset(left_out), not union, exact)
            return Narrowed(kept - left_out, union, exact)
        case ast.Not(operand=operand):
            narrowed = narrow_values(operand, name, values)
            return Narrowed(narrowed.values, not narrowed.excluded) if narrowed.exact else ANY_VALUE
        case ast.Comparison(left=left, operator=ast.ComparisonOperator.EQ, right=right):
            for path, literal in ((left, right), (right, left)):
                if is_field(path, name) and isinstance(literal, ast.String):
                    return Narrowed(frozenset((literal.value,)))
        case ast.StringTest(left=left, operator=operator, right=ast.String(value=literal)) if is_field(left, name):
            if values is not None:
                return Narrowed(frozenset(value for value in values if STRING_TESTS[operator](value, literal)))
        case ast.In(left=left, items=items) if is_field(left, name):
            return Narrowed(frozenset(item.value for item in items if isinstance(item, ast.String)))
    return ANY_VALUE


def get_field_values(tests, name, listed):
    # the tests of the stages hold together
    test = ast.And(tuple(tests))
    values = listed | get_named_values(test, name)
    narrowed = narrow_values(test, name, values if len(values) <= len(listed) + MAX_UNKNOWN_VALUES else None)
    return values - narrowed.values if narrowed.excluded else values & narrowed.values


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
            operands_sets = [get_linked_object_sets(operand, fields) for operand in operands]
            # the limit is on each operand too: the product of two long ones does not fit in memory
            if not all(0 < len(operand_sets) <= MAX_LINKED_OBJECT_SETS for operand_sets in operands_sets):
                return ()
            # The objects of the operands with one set are in each set of the result. They are joined once, and not
            # copied for each operand: an "or" can have thousands of operands.
            common = frozenset().union(*(operand_sets[0] for operand_sets in operands_sets if len(operand_sets) == 1))
            sets = (frozenset(),)
            for operand_sets in operands_sets:
                if len(operand_sets) == 1:
                    continue
                sets = merge(a | (b - common) for a in sets for b in operand_sets)
                if len(sets) > MAX_LINKED_OBJECT_SETS or sum(map(len, sets)) > MAX_LINKED_OBJECTS:
                    return ()
            return tuple(a | common for a in sets)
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
        self.relative = False
        # the hint of each warning
        self.warnings = {}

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
            f"`[where …]` tests the keys of an element. The elements of `{spelling[:-2]}` have no keys. "
            f"Compare `{spelling}` with a value."
        )

    def check_needs(self, needs, what, scope):
        for capability in sorted(needs - scope.capabilities):
            raise ZQLCheckError(f"{what} needs {CAPABILITY_NAMES[capability]}. {start(scope.rows)} have none.")

    # paths

    def check_column(self, node, scope):
        name = None if any(isinstance(segment, ast.Filter) for segment in node.segments) else spell(node)
        column = scope.columns.get(name)
        if column is None:
            name = spell(node, "[where …]")
            hint = did_you_mean(name, scope.columns)
            if not hint:
                hint = f" {start(scope.rows)} have these columns: {join_words(scope.columns, 'and')}."
            raise ZQLCheckError(f'Unknown column "{name}".{hint}')
        return Value(
            column, type=column.type, many=column.many, stringified=column.stringified, paths=column.paths
        )

    def check_path(self, node, scope):
        if len(node.segments) >= MAX_PATH_PARTS:
            first_keys = spell(ast.Path(node.root, node.segments[:2]), "[where …]")
            raise ZQLCheckError(
                f"The path that starts with `{first_keys}` has more than {MAX_PATH_PARTS} keys and brackets."
            )
        if isinstance(scope, AggregateScope):
            return self.check_column(node, scope)
        field = scope.fields.get(node.root, scope.extra)
        spelling = scope.prefix + encode_key(node.root, first=not scope.prefix)
        if field is None:
            raise ZQLCheckError(f'Unknown field "{spelling}".{did_you_mean(node.root, scope.fields, scope.prefix)}')
        many = False
        segments = []
        filter_paths = []
        for segment in node.segments:
            if isinstance(segment, ast.Member):
                key_spelling = f"{spelling}.{encode_key(segment.key, first=False)}"
                match field:
                    case Object(fields=fields, extra=extra):
                        field = fields.get(segment.key, extra)
                        if field is None:
                            hint = did_you_mean(segment.key, fields, f"{spelling}.")
                            raise ZQLCheckError(f'Unknown field "{key_spelling}".{hint}')
                    case Array():
                        raise ZQLCheckError(f"`{spelling}` is an array. Write `{spelling}[]` to select its elements.")
                    case Scalar():
                        raise ZQLCheckError(f"`{spelling}` is a {field.type}. It has no keys.")
                spelling = key_spelling
                segments.append(segment)
                continue
            match field:
                case Array(element=element):
                    field = element
                case Object():
                    raise ZQLCheckError(f"`{spelling}` is an object, not an array.")
                case Scalar():
                    raise ZQLCheckError(f"`{spelling}` is a {field.type}, not an array.")
            if isinstance(segment, ast.Index):
                spelling = f"{spelling}[{segment.index}]"
                segments.append(segment)
                continue
            if isinstance(segment, ast.Filter) and len(spelling) > MAX_FILTERED_PATH_LENGTH:
                raise ZQLCheckError(
                    f"The path before a `[where …]` is longer than {MAX_FILTERED_PATH_LENGTH} characters."
                )
            spelling = f"{spelling}[]"
            many = True
            if isinstance(segment, ast.Filter):
                test = self.check_test(segment.test, self.get_element_scope(field, spelling))
                filter_paths.append(test.paths)
                segment = checked.Filter(test.node)
            segments.append(segment)
        checked_node = checked.Path(node.root, tuple(segments), field)
        paths = merge((spelling,), *filter_paths)
        match field:
            case Scalar():
                return Value(checked_node, type=field.type, many=many, values=field.values, paths=paths)
            case Dynamic():
                return Value(checked_node, many=many, paths=paths)
        return Value(checked_node, structure=field, many=many, paths=paths)

    # expressions

    def check_operand(self, node, scope):
        value = self.check_value(node, scope)
        if isinstance(value.structure, Array):
            raise ZQLCheckError(
                f"{describe(node)} is an array. Write `{spell(node, '[where …]')}[]` to select its elements."
            )
        if value.structure is not None:
            raise ZQLCheckError(f"{describe(node)} is an object. Write a longer path to select one of its values.")
        return value

    def check_test(self, node, scope):
        value = self.check_operand(node, scope)
        if value.literal:
            raise ZQLCheckError(f"{describe(node)} is a literal, not a test.")
        if value.type is None:
            raise ZQLCheckError(
                f"{describe(node)} is not a test. "
                f"Compare it with a value, for example `{spell_operand(node)} == true`."
            )
        if value.type is not Type.BOOL:
            raise ZQLCheckError(
                f"{start(describe(node))} is a {value.type}, not a test. Compare it with a value."
            )
        return value

    def check_datetime_literal(self, node):
        nanoseconds = read_datetime(node.value)
        if nanoseconds is None:
            raise ZQLCheckError(
                f"{describe(node)} is not a datetime. Write a datetime as {DATETIME_EXAMPLES}. "
                "Use a year from 1900 to 2262."
            )
        return checked.Literal(Type.DATETIME, nanoseconds)

    def check_listed_value(self, node, value, literal):
        # a field with a value that the source does not list has it in an old row, or the query has a typo
        if value.values is None or not isinstance(literal, ast.String) or literal.value in value.values:
            return
        warning = f"{describe(literal)} is not a known value of {describe(node)}."
        if warning in self.warnings:
            return
        if len(self.warnings) < MAX_WARNINGS:
            self.warnings[warning] = did_you_mean(literal.value, value.values)
        else:
            self.warnings["The query has other values that are not known."] = ""

    def check_pair(self, left_node, right_node, scope, exact=False, ordered=True):
        # the type of the two sides, the two sides, and their paths
        left = self.check_operand(left_node, scope)
        right = self.check_operand(right_node, scope)
        if left.literal and right.literal:
            raise ZQLCheckError(
                f"{describe(left_node)} and {describe(right_node)} are two literals. "
                "A test must read a path, a column or a function."
            )
        if exact:
            self.check_listed_value(left_node, left, right_node)
            self.check_listed_value(right_node, right, left_node)
        if left.many and right.many:
            raise ZQLCheckError(
                f"{describe(left_node)} and {describe(right_node)} both select several values. "
                "Only one side of a test can select several values."
            )
        paths = merge_paths(left.paths, right.paths)
        sides = [left.node, right.node]
        if ordered and not exact and Type.BOOL in (left.type, right.type):
            # no order, whatever the other side is: the operator refuses the type
            return Type.BOOL, sides, paths
        for index, (node, operand, other) in enumerate(((left_node, left, right), (right_node, right, left))):
            if not ordered:
                types = (Type.STRING,)
            elif other.type is None or other.stringified:
                types = tuple(READERS) if exact else tuple(ORDERED_TYPES)
            else:
                types = (other.type,)
            if operand.type is None:
                # a value without a type is read as the literal that it is compared to
                if not other.literal:
                    raise ZQLCheckError(describe_unread(node, operand, types))
                sides[index] = checked.Read(operand.node, other.type)
                return other.type, sides, paths
            if operand.stringified and ordered and not exact and not other.literal:
                raise ZQLCheckError(describe_unread(node, operand, types))
        if left.type is right.type:
            return left.type, sides, paths
        for index, (operand, other, other_node) in enumerate(((right, left, left_node), (left, right, right_node))):
            if operand.type is Type.DATETIME and other.type is Type.STRING and other.literal:
                if ordered:
                    sides[index] = self.check_datetime_literal(other_node)
                return Type.DATETIME, sides, paths
            if ordered and other.stringified and operand.type in READERS:
                raise ZQLCheckError(describe_unread(other_node, other, (operand.type,)))
        raise ZQLCheckError(
            f"{start(describe(left_node))} is a {left.type}, and {describe(right_node)} is a {right.type}. "
            "They must have the same type."
        )

    def check_in(self, node, scope):
        left = self.check_operand(node.left, scope)
        if left.literal:
            raise ZQLCheckError(f"{describe(node.left)} is a literal. `in` must test a path, a column or a function.")
        left_node = left.node
        items = tuple(self.check_value(item, scope).node for item in node.items)
        types = {item.type for item in items}
        if len(types) > 1:
            raise ZQLCheckError(
                f"The values of a list must have the same type. This list has {type_words(types, 'and')}."
            )
        item_type = types.pop()
        if (left.type, item_type) == (Type.DATETIME, Type.STRING):
            items = tuple(self.check_datetime_literal(item) for item in node.items)
        elif left.type is None:
            left_node = checked.Read(left_node, item_type)
        elif left.type is not item_type:
            if left.stringified and item_type in READERS:
                raise ZQLCheckError(describe_unread(node.left, left, (item_type,)))
            raise ZQLCheckError(
                f"{start(describe(node.left))} is a {left.type}, and the list has {item_type}s. "
                "They must have the same type."
            )
        for item in node.items:
            self.check_listed_value(node.left, left, item)
        return build_test(checked.In(left_node, items), left.paths)

    def check_linked(self, node, scope):
        self.check_needs(LINKED.needs, "`linked()`", scope)
        match node.target:
            case ast.EntityType(name=name):
                if name not in self.source.entity_types:
                    raise ZQLCheckError(
                        f'Unknown entity type "{name}".{did_you_mean(name, self.source.entity_types)}'
                    )
            case ast.String(value=""):
                raise ZQLCheckError("`linked()` needs an entity type or the key of an object. \"\" is not a key.")
        return build_test(checked.Linked(node.target, node.args))

    def get_function(self, name):
        function = FUNCTIONS.get(name)
        if function is None:
            raise ZQLCheckError(f'Unknown function "{name}".{did_you_mean(name, (*FUNCTIONS, LINKED.name))}')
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
            raise ZQLCheckError(f"{name} takes {expected}. The query gives {len(node.args)}.")
        if function.name == "probe":
            # before the type of the argument: no reading function makes a path the id of a probe
            arg = node.args[0]
            if not (isinstance(arg, ast.Number) and isinstance(arg.value, int) and 0 <= arg.value <= MAX_INT64):
                raise ZQLCheckError(
                    f"{name} needs the ID of a probe. Write an integer without a sign, for example `probe(12)`."
                )
        values = []
        args = []
        for index, arg in enumerate(node.args):
            parameter = parameters[min(index, len(parameters) - 1)]
            if parameter.types == DURATION_ONLY:
                # a bucket of a multiple of a unit starts at no boundary that a reader can predict
                if not (isinstance(arg, ast.Duration) and arg.amount == 1
                        and arg.unit is not ast.DurationUnit.SECOND):
                    raise ZQLCheckError(
                        f"The unit of {name} must be 1m, 1h, 1d or 1w. {start(describe(arg))} is not one of them."
                    )
                args.append(checked.Literal(Type.DURATION, arg.seconds))
                continue
            value = self.check_operand(arg, scope)
            if function.aggregate and value.literal:
                raise ZQLCheckError(f"{describe(arg)} is a literal. {name} must read a path, a column or a function.")
            unread = value.type is None or value.stringified
            if not unread and value.type not in parameter.types:
                raise ZQLCheckError(
                    f"{name} needs {type_words(parameter.types)}. {start(describe(arg))} is a {value.type}."
                )
            if (unread and not parameter.untyped) or (value.stringified and value.type not in parameter.types):
                raise ZQLCheckError(
                    f"{name} needs {type_words(parameter.types)}. {describe_unread(arg, value, parameter.types)}"
                )
            values.append(value)
            if value.type is None and len(parameter.types) == 1:
                args.append(checked.Read(value.node, *parameter.types))
            else:
                args.append(value.node)
        if function.name == "datetime":
            if values[0].stringified:
                # the key is a string by now, and no string says that it was a number
                raise ZQLCheckError(
                    f"{name} cannot read this group key. "
                    f"{describe_unread(node.args[0], values[0], (Type.DATETIME,))}"
                )
            if isinstance(node.args[0], ast.String):
                args = [self.check_datetime_literal(node.args[0])]
        if function.name == "coalesce":
            for index, (arg, value) in enumerate(zip(node.args, values)):
                if value.test and index < len(values) - 1:
                    raise ZQLCheckError(
                        f"{start(describe(arg))} always has a value. {name} never reads the values after it. "
                        "For a default, read the value with `bool()`, for example `coalesce(bool(<path>), true)`."
                    )
                if value.many:
                    raise ZQLCheckError(
                        f"{name} needs one value for each argument. {describe(arg)} selects several values."
                    )
        if function.name == "now":
            self.relative = True
        value_type = function.returns
        if value_type is None:
            types = {value.type for value in values if value.type is not None}
            if types == {Type.DATETIME, Type.STRING}:
                # a string literal is a datetime beside a datetime, as it is in a comparison
                strings = [index for index, value in enumerate(values) if value.type is Type.STRING]
                if all(values[index].literal for index in strings):
                    for index in strings:
                        args[index] = self.check_datetime_literal(node.args[index])
                    types = {Type.DATETIME}
            if len(types) > 1:
                raise ZQLCheckError(
                    f"The values in {name} must have the same type. The query gives {type_words(types, 'and')}."
                )
            value_type = types.pop() if types else None
        if function.name == "coalesce" and value_type is not None:
            # nothing would say if a value of another type than the others is a value or is missing
            for arg, value in zip(node.args, values):
                if value.type is None:
                    raise ZQLCheckError(
                        f"The values in {name} must have the same type. {describe(arg)} has no type, and another "
                        f"value is a {value_type}. {how_to_read(arg, (value_type,))}"
                    )
        return Value(
            checked.Call(function.name, tuple(args), value_type),
            type=value_type,
            many=any(value.many for value in values),
            stringified=function.returns is None and value_type is not None and all(
                value.stringified for value in values
            ),
            # bool() is null when it cannot read its value, and a test always has a value
            test=function.name == "probe" or (function.name == "bool" and values[0].test),
            paths=merge_paths(*(value.paths for value in values)),
        )

    def check_value(self, node, scope):
        match node:
            case ast.String(value=value):
                return Value(checked.Literal(Type.STRING, value), type=Type.STRING, literal=True)
            case ast.Number(value=value):
                return Value(checked.Literal(Type.NUMBER, value), type=Type.NUMBER, literal=True)
            case ast.Boolean(value=value):
                return Value(checked.Literal(Type.BOOL, value), type=Type.BOOL, literal=True)
            case ast.Duration():
                raise ZQLCheckError(
                    f"{describe(node)} is a duration. Write it after `+` or `-`, or as the unit of `dateTrunc()`."
                )
            case ast.Path():
                return self.check_path(node, scope)
            case ast.Call(name=name):
                function = self.get_function(name)
                if function.aggregate:
                    raise ZQLCheckError(f"`{name}()` is an aggregate. Only a `stats` stage can call it.")
                return self.check_call(function, node, scope)
            case ast.Linked():
                return self.check_linked(node, scope)
            case ast.DatetimeArithmetic(left=left, operator=operator, duration=duration):
                value = self.check_operand(left, scope)
                if value.type is None or value.stringified:
                    raise ZQLCheckError(
                        f"`{operator}` needs a datetime. {describe_unread(left, value, (Type.DATETIME,))}"
                    )
                if value.type is not Type.DATETIME:
                    raise ZQLCheckError(
                        f"`{operator}` needs a datetime. {start(describe(left))} is a {value.type}."
                    )
                seconds = duration.seconds if operator is ast.ArithmeticOperator.PLUS else -duration.seconds
                return Value(
                    checked.DatetimeArithmetic(value.node, seconds),
                    type=Type.DATETIME, many=value.many, paths=value.paths
                )
            case ast.Comparison(left=left, operator=operator, right=right):
                value_type, sides, paths = self.check_pair(
                    left, right, scope, exact=operator is ast.ComparisonOperator.EQ
                )
                if operator is not ast.ComparisonOperator.EQ and value_type not in ORDERED_TYPES:
                    raise ZQLCheckError(
                        f"`{operator}` orders datetimes, numbers and strings. It does not order {value_type}s."
                    )
                return build_test(checked.Comparison(sides[0], operator, sides[1]), paths)
            case ast.StringTest(left=left, operator=operator, right=right):
                value_type, sides, paths = self.check_pair(left, right, scope, ordered=False)
                if value_type is not Type.STRING:
                    raise ZQLCheckError(f"`{operator}` needs two strings. The query gives a {value_type}.")
                return build_test(checked.StringTest(sides[0], operator, sides[1]), paths)
            case ast.In():
                return self.check_in(node, scope)
            case ast.NullTest(operand=operand):
                value = self.check_value(operand, scope)
                if value.literal or value.test:
                    raise ZQLCheckError(
                        f"{start(describe(operand))} always has a value. "
                        "Use `is null` with a value that can be missing."
                    )
                return build_test(checked.NullTest(value.node), value.paths)
            case ast.Not(operand=operand):
                value = self.check_test(operand, scope)
                return build_test(checked.Not(value.node), value.paths)
            case ast.And(operands=operands) | ast.Or(operands=operands):
                values = [self.check_test(operand, scope) for operand in operands]
                checked_class = checked.And if isinstance(node, ast.And) else checked.Or
                return build_test(
                    checked_class(tuple(value.node for value in values)),
                    merge_paths(*(value.paths for value in values)),
                )
        raise TypeError(f"not an expression: {node!r}")

    # stages

    def check_sort_key(self, key, scope):
        value = self.check_operand(key.expr, scope)
        if value.literal:
            raise ZQLCheckError(
                f"{describe(key.expr)} is a literal. `sort` must order by a path, a column or a function."
            )
        if value.many:
            raise ZQLCheckError(
                f"A `sort` key must have one value for each row. {describe(key.expr)} selects several values."
            )
        if value.type is None or value.stringified:
            raise ZQLCheckError(
                f"`sort` orders datetimes, numbers and strings. {describe_unread(key.expr, value, ORDERED_TYPES)}"
            )
        if value.type not in ORDERED_TYPES:
            raise ZQLCheckError(
                f"`sort` orders datetimes, numbers and strings. {start(describe(key.expr))} is a {value.type}."
            )
        return checked.SortKey(value.node, key.descending)

    def check_keep(self, keys, row):
        if row.kind is not RowKind.RECORD:
            raise ZQLCheckError(
                f"`keep` selects the keys of a record. The rows after `{row.stage}` are not records. "
                f"They have only the columns that `{row.stage}` gives."
            )
        names = [column.name for column in row.columns]
        for key in keys:
            if key not in names:
                raise ZQLCheckError(f'Unknown key "{key}".{did_you_mean(key, names, "")}')
        return Row(RowKind.RECORD, tuple(column for column in row.columns if column.name in keys))

    def check_column_paths(self, name, value):
        if len(value.paths) > MAX_COLUMN_PATHS:
            raise ZQLCheckError(f'The column "{name}" reads more than {MAX_COLUMN_PATHS} paths.')
        return value.paths

    def check_group_key(self, key, scope):
        value = self.check_operand(key.expr, scope)
        if value.literal:
            raise ZQLCheckError(
                f"{describe(key.expr)} is a literal. A group key must be a path, a column or a function."
            )
        name = key.alias
        if name is None:
            # a path has a name of its own, and everything computed takes "as"
            if not isinstance(key.expr, ast.Path):
                raise ZQLCheckError("A group key that is not a path needs a name. Write `… as <name>`.")
            if any(isinstance(segment, ast.Filter) for segment in key.expr.segments):
                raise ZQLCheckError(f"The group key {describe(key.expr)} needs a name. Write `… as <name>`.")
            name = spell(key.expr)
        column = Column(
            name=name,
            role=Role.GROUP_KEY,
            paths=self.check_column_paths(name, value),
            # a value without a type is grouped as a string
            type=value.type or Type.STRING,
            stringified=value.type is None or value.stringified,
        )
        return checked.GroupKey(column, value.node)

    def check_aggregation(self, aggregation, scope):
        call = aggregation.call
        function = self.get_function(call.name)
        if not function.aggregate:
            aggregates = join_words(f"{f.name}()" for f in FUNCTIONS.values() if f.aggregate)
            raise ZQLCheckError(f"`{call.name}()` is not an aggregate. A `stats` stage can only call {aggregates}.")
        value = self.check_call(function, call, scope)
        test = None
        if aggregation.test is not None:
            test = self.check_test(aggregation.test, scope).node
        name = aggregation.alias
        if name is None:
            if call.name != "count":
                raise ZQLCheckError(f"`{call.name}()` needs a name. Write `{call.name}(…) as <name>`.")
            name = call.name
        column = Column(
            name=name,
            role=Role.MEASURE,
            paths=self.check_column_paths(name, value),
            type=value.type,
            # the most recent values of a path with [] are several, and every other aggregate gives one value
            many=call.name == "latest" and value.many,
        )
        return checked.Aggregation(column, call.name, value.node.args, test)

    def get_aggregate_row(self, columns, stage):
        names = set()
        for column in columns:
            if column.name in names:
                raise ZQLCheckError(
                    f'Two columns of `{stage}` have the name "{column.name}". '
                    "Use `as` to give one of them another name."
                )
            names.add(column.name)
        return Row(RowKind.AGGREGATE, columns, stage=stage)

    def check_stats(self, stage, scope):
        aggregations = tuple(self.check_aggregation(aggregation, scope) for aggregation in stage.aggregations)
        return checked.Stats(aggregations, tuple(self.check_group_key(key, scope) for key in stage.by))

    def check_paths(self, stage, scope):
        path, kinds, events, coverage = PATHS_COLUMNS
        return checked.Paths(
            tuple(self.check_group_key(key, scope) for key in stage.by),
            (
                Column(path, Role.GROUP_KEY, (), Type.STRING),
                Column(kinds, Role.MEASURE, (), Type.STRING, many=True),
                Column(events, Role.MEASURE, (), Type.NUMBER),
                Column(coverage, Role.MEASURE, (), Type.NUMBER),
            ),
        )

    def check(self, query):
        fields = self.source.row_type.fields
        row = Row(
            RowKind.RECORD,
            tuple(
                Column(name, Role.FIELD, (name,), field.type if isinstance(field, Scalar) else None)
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
        stages = []
        scope = self.get_scope(row)
        for stage in query.stages:
            match stage:
                case ast.Where(test=test):
                    stages.append(checked.Where(self.check_test(test, scope).node))
                    if narrowing:
                        tests.append(test)
                case ast.Sort(keys=keys):
                    stages.append(checked.Sort(tuple(self.check_sort_key(key, scope) for key in keys)))
                    sorted_rows = True
                case ast.Limit(count=count):
                    stages.append(checked.Limit(count))
                    unsorted_limit = unsorted_limit or not sorted_rows
                    narrowing = False
                case ast.Keep(keys=keys):
                    row = self.check_keep(keys, row)
                    stages.append(checked.Keep(tuple(column.name for column in row.columns)))
                    scope = self.get_scope(row)
                case ast.Stats():
                    if unsorted_limit:
                        # the first rows of no order are not the top rows, and the result does not show it
                        raise ZQLCheckError(
                            "A `limit` before a `stats` needs an order. Write a `sort` before the `limit`."
                        )
                    stages.append(self.check_stats(stage, scope))
                    row = self.get_aggregate_row(stages[-1].columns, "stats")
                    scope = self.get_scope(row)
                    narrowing = False
                    sorted_rows = False
                case ast.Paths():
                    if not only_where:
                        raise ZQLCheckError("Only `where` stages can come before `paths`.")
                    stages.append(self.check_paths(stage, scope))
                    row = self.get_aggregate_row(stages[-1].columns, "paths")
                    scope = self.get_scope(row)
                    narrowing = False
                    sorted_rows = False
                case _:
                    raise TypeError(f"not a stage: {stage!r}")
            only_where = only_where and isinstance(stage, ast.Where)
        field_values = {}
        for name, field in fields.items():
            if isinstance(field, Scalar) and field.values is not None:
                field_values[name] = get_field_values(tests, name, field.values)
        return CheckedQuery(
            query=query,
            source=self.source,
            stages=tuple(stages),
            output=Output(row.kind, row.complete, row.columns),
            has_relative_time=self.relative,
            field_values=MappingProxyType(field_values),
            linked_objects=merge(*(get_linked_object_sets(test, fields) for test in tests)),
            warnings=tuple(warning + hint for warning, hint in self.warnings.items()),
        )


def check(query, sources=registered_sources):
    source = sources.get(query.source)
    if source is None:
        raise ZQLCheckError(f'Unknown source "{query.source}".{did_you_mean(query.source, sources.names())}')
    return Checker(source).check(query)
