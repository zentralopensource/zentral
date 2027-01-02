import copy
from dataclasses import fields, is_dataclass
from decimal import Decimal
import pickle
from typing import get_args
from django.test import SimpleTestCase
from zentral.core.zql import ast
from zentral.core.zql.checked import (Aggregation, And, Call, Column, Comparison, DatetimeArithmetic, Expr, Filter,
                                      GroupKey, In, Keep, Limit, Linked, Literal, Not, NullTest, Or, Path, Paths, Read,
                                      Role, Sort, SortKey, Stage, Stats, StringTest, Test, Where)
from zentral.core.zql.checker import check
from zentral.core.zql.parser import parse
from zentral.core.zql.registry import Type, get_entries
from zentral.core.zql.sources import DYNAMIC, Scalar
from .test_checker import AGGREGATES, RECORDS
from .utils import EVENTS, SOURCES, check_text


BOOL, DATETIME, DURATION, NUMBER, STRING = Type.BOOL, Type.DATETIME, Type.DURATION, Type.NUMBER, Type.STRING
EQ, GE, GT, LE = (ast.ComparisonOperator(operator) for operator in ("==", ">=", ">", "<="))
FIELDS = EVENTS.row_type.fields

CREATED_AT = Path("created_at", (), FIELDS["created_at"])
TYPE = Path("type", (), FIELDS["type"])
NOW = Call("now", (), DATETIME)
DAY = 86400
# 2026-12-01
DECEMBER = 1796083200 * 10**9

MACHINE_TAG = FIELDS["machine"].fields["tags"].element


def member(root, *keys, field=DYNAMIC):
    return Path(root, tuple(ast.Member(key) for key in keys), field)


def payload(*keys):
    return member("payload", *keys)


def string(value):
    return Literal(STRING, value)


def number(value):
    return Literal(NUMBER, value)


# the test of a where stage, and its node
TESTS = (
    # a declared field has its type, and nothing says how to read it
    ('type == "a"', Comparison(TYPE, EQ, string("a"))),
    ('"a" == type', Comparison(string("a"), EQ, TYPE)),
    ('request.user.is_superuser', member("request", "user", "is_superuser", field=Scalar(BOOL))),
    # a value without a type is read as the literal
    ('payload.a == "b"', Comparison(Read(payload("a"), STRING), EQ, string("b"))),
    ('0.5 <= payload.a.b', Comparison(number(Decimal("0.5")), LE, Read(payload("a", "b"), NUMBER))),
    ('payload.a == true', Comparison(Read(payload("a"), BOOL), EQ, Literal(BOOL, True))),
    ('payload.a contains "b"', StringTest(Read(payload("a"), STRING), ast.StringOperator.CONTAINS, string("b"))),
    ('payload.a in (1, 2)', In(Read(payload("a"), NUMBER), (number(1), number(2)))),
    # and as the function that reads numbers. The others take a value of any type.
    ('number(payload.a) > index',
     Comparison(Call("number", (Read(payload("a"), NUMBER),), NUMBER), GT, Path("index", (), FIELDS["index"]))),
    ('number(index) > 1', Comparison(Call("number", (Path("index", (), FIELDS["index"]),), NUMBER), GT, number(1))),
    ('string(payload.a) == "b"', Comparison(Call("string", (payload("a"),), STRING), EQ, string("b"))),
    ('datetime(payload.a) > now()', Comparison(Call("datetime", (payload("a"),), DATETIME), GT, NOW)),
    # a test of presence reads the value as it is
    ('payload.a is null', NullTest(payload("a"))),
    ('machine is not null', Not(NullTest(Path("machine", (), FIELDS["machine"])))),
    ('coalesce(payload.a, payload.b) is null', NullTest(Call("coalesce", (payload("a"), payload("b")), None))),
    # a string is a datetime beside a datetime only
    ('created_at >= "2026-12-01"', Comparison(CREATED_AT, GE, Literal(DATETIME, DECEMBER))),
    ('"2026-12-01T00:00:00.000000001Z" <= created_at',
     Comparison(Literal(DATETIME, DECEMBER + 1), LE, CREATED_AT)),
    ('created_at in ("2026-12-01", "2026-12-02")',
     In(CREATED_AT, (Literal(DATETIME, DECEMBER), Literal(DATETIME, DECEMBER + DAY * 10**9)))),
    ('datetime("2026-12-01") < created_at',
     Comparison(Call("datetime", (Literal(DATETIME, DECEMBER),), DATETIME), ast.ComparisonOperator.LT, CREATED_AT)),
    ('payload.a == "2026-12-01"', Comparison(Read(payload("a"), STRING), EQ, string("2026-12-01"))),
    # a duration is seconds
    ('created_at > now() - 7d', Comparison(CREATED_AT, GT, DatetimeArithmetic(NOW, -7 * DAY))),
    ('created_at + 1h > now()', Comparison(DatetimeArithmetic(CREATED_AT, 3600), GT, NOW)),
    ('dateTrunc(created_at, 1w) == now()',
     Comparison(Call("dateTrunc", (CREATED_AT, Literal(DURATION, 7 * DAY)), DATETIME), EQ, NOW)),
    # without a type, the first value that is not null, and then the reading
    ('coalesce(payload.a, payload.b) == 4',
     Comparison(Read(Call("coalesce", (payload("a"), payload("b")), None), NUMBER), EQ, number(4))),
    # with a type, each value is read, and then the first one that is not null
    ('coalesce(type, namespace) == "a"',
     Comparison(Call("coalesce", (TYPE, Path("namespace", (), FIELDS["namespace"])), STRING), EQ, string("a"))),
    ('coalesce(number(payload.a), 1) == 4',
     Comparison(Call("coalesce", (Call("number", (Read(payload("a"), NUMBER),), NUMBER), number(1)), NUMBER),
                EQ, number(4))),
    ('coalesce(string(payload.a), "b") == type',
     Comparison(Call("coalesce", (Call("string", (payload("a"),), STRING), string("b")), STRING), EQ, TYPE)),
    ('coalesce("2026-12-01", created_at) == now()',
     Comparison(Call("coalesce", (Literal(DATETIME, DECEMBER), CREATED_AT), DATETIME), EQ, NOW)),
    ('coalesce(datetime(payload.a), created_at, "2026-12-01") == now()',
     Comparison(Call("coalesce", (Call("datetime", (payload("a"),), DATETIME), CREATED_AT,
                                  Literal(DATETIME, DECEMBER)), DATETIME),
                EQ, NOW)),
    ('coalesce(bool(payload.a), true)',
     Call("coalesce", (Call("bool", (Read(payload("a"), BOOL),), BOOL), Literal(BOOL, True)), BOOL)),
    ('coalesce(request.user.is_superuser, payload.a == true)',
     Call("coalesce", (member("request", "user", "is_superuser", field=Scalar(BOOL)),
                       Comparison(Read(payload("a"), BOOL), EQ, Literal(BOOL, True))), BOOL)),
    ('coalesce(coalesce(payload.a, payload.b), payload.c) == 2',
     Comparison(Read(Call("coalesce", (Call("coalesce", (payload("a"), payload("b")), None), payload("c")), None),
                     NUMBER),
                EQ, number(2))),
    # the parts of a path
    ('tags[] == "a"', Comparison(Path("tags", (ast.Flatten(),), Scalar(STRING)), EQ, string("a"))),
    ('payload.a[0].`b c`[] in (1)',
     In(Read(Path("payload", (ast.Member("a"), ast.Index(0), ast.Member("b c"), ast.Flatten()), DYNAMIC), NUMBER),
        (number(1),))),
    # the names in the brackets of a path are the keys of an element
    ('id == "a" and machine.tags[where id == 5].name == "b"',
     And((Comparison(Path("id", (), FIELDS["id"]), EQ, string("a")),
          Comparison(Path("machine",
                          (ast.Member("tags"),
                           Filter(Comparison(Path("id", (), Scalar(NUMBER)), EQ, number(5))),
                           ast.Member("name")),
                          Scalar(STRING)),
                     EQ, string("b"))))),
    ('payload.a[where b > 1 and c[where d == "e"] is not null] is null',
     NullTest(Path("payload",
                   (ast.Member("a"),
                    Filter(And((Comparison(Read(Path("b", (), DYNAMIC), NUMBER), GT, number(1)),
                                Not(NullTest(Path("c", (Filter(
                                    Comparison(Read(Path("d", (), DYNAMIC), STRING), EQ, string("e"))
                                ),), DYNAMIC))))))),
                   DYNAMIC))),
    # the operators
    ('type != "a"', Not(Comparison(TYPE, EQ, string("a")))),
    ('probe(12) or linked(Santa::Configuration, 18) or linked("file", "sha256", "a")',
     Or((Call("probe", (number(12),), BOOL),
         Linked(ast.EntityType("Santa::Configuration"), (ast.Number(18),)),
         Linked(ast.String("file"), (ast.String("sha256"), ast.String("a")))))),
)


def walk(node):
    # the expressions and the stages of a tree, and the parts of the paths. The declared fields are not in the tree.
    yield node
    for field in fields(node):
        value = getattr(node, field.name)
        for child in value if isinstance(value, tuple) else (value,):
            if is_dataclass(child) and not isinstance(child, get_args(FIELD_TYPES)):
                yield from walk(child)


FIELD_TYPES = type(DYNAMIC) | Scalar | type(FIELDS["tags"]) | type(FIELDS["machine"])


class ZQLCheckedTreeTestCase(SimpleTestCase):
    maxDiff = None

    def get_corpus(self):
        yield from RECORDS
        yield from (text for text, _ in AGGREGATES)
        yield from (example.query for entry in get_entries() for example in entry.examples)
        yield from (f"events | where {text}" for text, _ in TESTS)
        yield "events | keep type | keep type"

    # expressions

    def test_tests(self):
        for text, test in TESTS:
            with self.subTest(test=text):
                self.assertEqual(check_text(f"events | where {text}").stages, (Where(test),))

    def test_type_and_many(self):
        for text, expected_type, many in (
            ('payload.a is null', None, False),
            ('type is null', STRING, False),
            ('machine is null', None, False),
            ('machine.tags[0].name is null', STRING, False),
            ('machine.tags[].name is null', STRING, True),
            ('machine.tags[where id == 1].name is null', STRING, True),
            ('machine.tags[] is null', None, True),
            ('number(payload.a) is null', NUMBER, False),
            ('number(payload.a[]) is null', NUMBER, True),
            ('datetime(payload.a[]) + 1d is null', DATETIME, True),
            ('created_at + 1d is null', DATETIME, False),
            ('coalesce(payload.a, payload.b) is null', None, False),
            ('coalesce(number(payload.a), 1) is null', NUMBER, False),
            ('coalesce(type, namespace) is null', STRING, False),
        ):
            with self.subTest(test=text):
                where, = check_text(f"events | where {text}").stages
                self.assertIs(where.test.operand.type, expected_type)
                self.assertIs(where.test.operand.many, many)
                self.assertIs(where.test.type, BOOL)
                self.assertIs(where.test.many, False)
        self.assertIs(string("a").many, False)

    # stages

    def test_record_stages(self):
        self.assertEqual(check_text("events").stages, ())
        self.assertEqual(
            check_text('events | sort created_at desc, number(payload.n) | limit 5 | keep payload, type, payload'
                       ' | keep type').stages,
            (Sort((SortKey(CREATED_AT, True),
                   SortKey(Call("number", (Read(payload("n"), NUMBER),), NUMBER), False))),
             Limit(5),
             Keep(("type", "payload")),
             Keep(("type",))),
        )

    def test_stats(self):
        reason = Column("payload.reason", Role.GROUP_KEY, ("payload.reason",), STRING, stringified=True)
        failed = Column("failed", Role.GROUP_KEY, ("payload.status",), BOOL)
        count = Column("count", Role.MEASURE, (), NUMBER)
        total = Column("total", Role.MEASURE, ("payload.n",), NUMBER)
        value = Column("value", Role.MEASURE, ("payload.v",))
        tags = Column("tags", Role.MEASURE, ("tags[]",), STRING, many=True)
        failure = Comparison(Read(payload("status"), STRING), EQ, string("failure"))
        checked = check_text(
            'events | stats count(), sum(payload.n) where payload.status == "failure" as total,'
            ' latest(payload.v) as value, latest(tags[]) as tags'
            ' by payload.reason, (payload.status == "failure") as failed'
        )
        stats, = checked.stages
        self.assertEqual(
            stats,
            Stats((Aggregation(count, "count", ()),
                   Aggregation(total, "sum", (Read(payload("n"), NUMBER),), failure),
                   Aggregation(value, "latest", (payload("v"),)),
                   Aggregation(tags, "latest", (Path("tags", (ast.Flatten(),), Scalar(STRING)),))),
                  (GroupKey(reason, payload("reason")), GroupKey(failed, failure))),
        )
        self.assertEqual(stats.columns, (reason, failed, count, total, value, tags))
        self.assertEqual(checked.output.columns, stats.columns)

    def test_columns_of_an_earlier_stage(self):
        # the same name is a path before the stats, and a column with another type after it
        checked = check_text(
            'events | where type == "a"'
            ' | stats max(created_at) as type, latest(payload.v) as value, latest(tags[]) as tags by payload.n'
            ' | where type > "2026-12-01" and value == 4 and tags == "b" and payload.n == "5"'
            ' | sort type'
        )
        where, stats, having, sort = checked.stages
        payload_n, type_, value, tags = stats.columns
        self.assertEqual(where, Where(Comparison(TYPE, EQ, string("a"))))
        self.assertEqual(
            having,
            Where(And((
                Comparison(type_, GT, Literal(DATETIME, DECEMBER)),
                Comparison(Read(value, NUMBER), EQ, number(4)),
                Comparison(tags, EQ, string("b")),
                Comparison(payload_n, EQ, string("5")),
            ))),
        )
        self.assertEqual(sort, Sort((SortKey(type_),)))
        self.assertIs(having.test.operands[2].left.many, True)

    def test_paths(self):
        checked = check_text('events | paths by type | where kinds == "string"')
        paths, where = checked.stages
        type_ = Column("type", Role.GROUP_KEY, ("type",), STRING)
        self.assertEqual(paths.by, (GroupKey(type_, TYPE),))
        self.assertEqual([column.name for column in paths.census], ["path", "kinds", "events", "coverage"])
        self.assertEqual(paths.columns, (type_, *paths.census))
        self.assertEqual(checked.output.columns, paths.columns)
        self.assertEqual(where, Where(Comparison(paths.census[1], EQ, string("string"))))

    # the whole tree

    def test_same_query_same_tree(self):
        for text in self.get_corpus():
            with self.subTest(query=text):
                self.assertEqual(check_text(text), check_text(text))

    def test_syntax_tree_is_not_changed(self):
        for text in self.get_corpus():
            with self.subTest(query=text):
                query = parse(text)
                self.assertIs(check(query, SOURCES).query, query)
                self.assertEqual(query, parse(text))

    def test_where_ahead_of_the_checked_stages(self):
        # a filter that is checked alone can go ahead of the stages of a query
        where = 'where serial_number == "a" or linked(Santa::Configuration, 18)'
        for text in self.get_corpus():
            with self.subTest(query=text):
                _, separator, stages = text.partition("|")
                self.assertEqual(
                    (*check_text(f"events | {where}").stages, *check_text(text).stages),
                    check_text(f"events | {where} {separator}{stages}").stages,
                )

    def test_one_syntax_node_in_two_places(self):
        # the parser gives a node to each name, and a query built in Python can use one again
        node = ast.Path("type")
        checked = check(ast.Query("events", (
            ast.Where(ast.Comparison(node, EQ, ast.String("a"))),
            ast.Stats((ast.Aggregation(ast.Call("max", (ast.Path("created_at"),)), alias="type"),)),
            ast.Sort((ast.SortKey(node),)),
        )), SOURCES)
        where, _, sort = checked.stages
        self.assertIs(where.test.left.type, STRING)
        self.assertIs(sort.keys[0].expr.type, DATETIME)

    def test_copy_and_pickle(self):
        for text in self.get_corpus():
            with self.subTest(query=text):
                stages = check_text(text).stages
                self.assertEqual(copy.deepcopy(stages), stages)
                self.assertEqual(pickle.loads(pickle.dumps(stages)), stages)

    def test_every_value_is_resolved(self):
        met = set()
        for text in self.get_corpus():
            for stage in check_text(text).stages:
                for node in walk(stage):
                    met.add(type(node))
                    with self.subTest(query=text, node=node):
                        match node:
                            case Comparison(left=left, right=right) | StringTest(left=left, right=right):
                                self.assertIsNotNone(left.type)
                                self.assertIs(left.type, right.type)
                            case In(left=left, items=items):
                                self.assertEqual({left.type}, {item.type for item in items})
                            case Read(operand=operand):
                                self.assertIsNone(operand.type)
                            case Call(name="coalesce", args=args, type=type_):
                                self.assertEqual({arg.type for arg in args}, {type_})
                            case SortKey(expr=expr):
                                self.assertIsNotNone(expr.type)
                            case GroupKey(column=column, expr=expr):
                                self.assertIs(column.type, expr.type or STRING)
                            case Where(test=test) | Not(operand=test) | Filter(test=test):
                                self.assertIs(test.type, BOOL)
        # no node of the corpus is one that no compiler expects, and no node is missing in the corpus
        parts = {Aggregation, GroupKey, SortKey, Filter, ast.Member, ast.Index, ast.Flatten,
                 ast.EntityType, ast.String, ast.Number}
        self.assertEqual(met, {*get_args(Expr), *get_args(Stage), *parts})

    def test_syntax_tree_and_checked_tree_have_the_same_constructs(self):
        def get_names(union):
            return {cls.__name__ for cls in get_args(union)}

        self.assertEqual(get_names(Stage), get_names(ast.Stage))
        self.assertEqual(get_names(Expr) - {"Read", "Column", "Literal"},
                         get_names(ast.Expr) - get_names(ast.Literal))
        for cls in get_args(Expr):
            with self.subTest(node=cls.__name__):
                self.assertIs(issubclass(cls, Test),
                              cls.__name__ in {"Or", "And", "Not", "NullTest", "Comparison", "StringTest", "In",
                                               "Linked"})
        self.assertIn(Paths, get_args(Stage))
