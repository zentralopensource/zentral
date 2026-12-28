from dataclasses import FrozenInstanceError, fields
from decimal import Decimal
import random
import re
from unittest.mock import patch
from django.test import SimpleTestCase
from zentral.core.zql import ast
from zentral.core.zql.errors import ZQLError, ZQLSyntaxError
from zentral.core.zql.parser import GRAMMAR_PATH, MAX_DEPTH, MAX_LENGTH, encode_key, encode_path, parse
from .test_grammar import ACCEPTED_QUERIES, REJECTED_QUERIES


VALUE_TYPES = (str, int, bool, Decimal, type(None), tuple,
               ast.ComparisonOperator, ast.StringOperator, ast.ArithmeticOperator, ast.DurationUnit)


def iter_values(value):
    yield value
    if isinstance(value, ast.Node):
        for field in fields(value):
            yield from iter_values(getattr(value, field.name))
    elif isinstance(value, tuple):
        for item in value:
            yield from iter_values(item)


def node_depth(value):
    if isinstance(value, ast.Node):
        return 1 + max((node_depth(getattr(value, field.name)) for field in fields(value)), default=0)
    if isinstance(value, tuple):
        return max((node_depth(item) for item in value), default=0)
    return 0


def path(root, *segments):
    return ast.Path(root, segments)


def member(key):
    return ast.Member(key)


def and_(*operands):
    return ast.And(operands)


def or_(*operands):
    return ast.Or(operands)


def compare(left, operator, right):
    return ast.Comparison(left, ast.ComparisonOperator(operator), right)


def count(test=None, alias=None):
    return ast.Aggregation(ast.Call("count"), test, alias)


class ZQLParserTestCase(SimpleTestCase):
    maxDiff = None

    def parse_where(self, expr):
        query = parse(f"events | where {expr}")
        self.assertEqual(query.source, "events")
        self.assertEqual(len(query.stages), 1)
        where = query.stages[0]
        self.assertIsInstance(where, ast.Where)
        return where.test

    def assert_syntax_error(self, query, message, line, column, offset):
        with self.assertRaises(ZQLSyntaxError) as cm:
            parse(query)
        error = cm.exception
        self.assertEqual((error.message, error.line, error.column, error.offset), (message, line, column, offset))
        self.assertEqual(str(error), f"{message} at line {line}, column {column}")
        self.assertIsNone(error.__context__)

    # the corpus of the grammar

    def test_accepted_queries(self):
        for query in ACCEPTED_QUERIES:
            with self.subTest(query=query):
                tree = parse(query)
                self.assertIsInstance(tree, ast.Query)
                self.assertEqual(tree.source, "events")
                for value in iter_values(tree):
                    # a lark Token is a str, and it must not be in the AST
                    if not isinstance(value, ast.Node):
                        self.assertIn(type(value), VALUE_TYPES)
                self.assertEqual(tree, parse(query))
                self.assertEqual(hash(tree), hash(parse(query)))
                self.assertLess(node_depth(tree), MAX_DEPTH // 2)

    def test_rejected_queries(self):
        for query in REJECTED_QUERIES:
            with self.subTest(query=query):
                with self.assertRaises(ZQLSyntaxError) as cm:
                    parse(query)
                error = cm.exception
                self.assertIsInstance(error, ZQLError)
                self.assertIsNone(error.__context__)
                self.assertGreaterEqual(error.offset, 0)
                self.assertLessEqual(error.offset, len(query))
                lines = query.split("\n")
                self.assertGreaterEqual(error.line, 1)
                self.assertLessEqual(error.line, len(lines))
                self.assertGreaterEqual(error.column, 1)
                self.assertLessEqual(error.column, len(lines[error.line - 1]) + 1)
                # the three positions are the same place
                line_offset = sum(len(line) + 1 for line in lines[:error.line - 1])
                self.assertEqual(line_offset + error.column - 1, error.offset)

    # syntax errors

    def test_unexpected_character(self):
        self.assert_syntax_error('events | where type = "santa_event"', "unexpected '='", 1, 21, 20)
        self.assert_syntax_error("events | where type == 'a'", 'unexpected "\'"', 1, 24, 23)

    def test_unexpected_token(self):
        self.assert_syntax_error("events | where a < b < c", "unexpected '<'", 1, 22, 21)
        self.assert_syntax_error('events | where type not "a"', """unexpected '"a"'""", 1, 25, 24)
        self.assert_syntax_error("| where a == 1", "unexpected '|'", 1, 1, 0)

    def test_unexpected_token_on_another_line(self):
        self.assert_syntax_error("events\n| where a == 1\n| limit 007", "unexpected '0'", 3, 10, 31)

    def test_space_in_a_path(self):
        self.assert_syntax_error('events | where machine .platform == "MACOS"', "unexpected '.'", 1, 24, 23)
        self.assert_syntax_error('events | where machine\u00a0.platform == "MACOS"', "unexpected '.'", 1, 24, 23)
        self.assert_syntax_error('events | where machine. platform == "MACOS"', "unexpected 'platform'", 1, 25, 24)
        self.assert_syntax_error('events | where machine.tags [0] == 1', "unexpected '['", 1, 29, 28)

    def test_unexpected_end_of_query(self):
        self.assert_syntax_error("", "unexpected end of query", 1, 1, 0)
        self.assert_syntax_error("events |", "unexpected end of query", 1, 9, 8)
        self.assert_syntax_error("events | where machine.", "unexpected end of query", 1, 24, 23)
        self.assert_syntax_error("events\n| where a ==", "unexpected end of query", 2, 13, 19)
        self.assert_syntax_error("events\n| where a ==\n", "unexpected end of query", 3, 1, 20)

    def test_surrogate_without_its_pair(self):
        # the error of any string or key that the grammar refuses, at its first character
        self.assert_syntax_error(r'events | where a == "\ud83d"', """unexpected '"'""", 1, 21, 20)
        self.assert_syntax_error(r'events | where a == "\ude00\ud83d"', """unexpected '"'""", 1, 21, 20)
        self.assert_syntax_error('events | where a == "a\ud83db"', """unexpected '"'""", 1, 21, 20)
        self.assert_syntax_error('events\n| where payload.`\\udc00` == 1', "unexpected '`'", 2, 17, 23)
        self.assert_syntax_error(r'events | keep `\ud83d`', "unexpected '`'", 1, 15, 14)

    def test_surrogate_with_its_pair(self):
        for text in (r'"\ud83d\ude00"', r'"\uD83D\uDE00"', '"\U0001f600"'):
            with self.subTest(text=text):
                self.assertEqual(self.parse_where(f"a == {text}").right, ast.String("\U0001f600"))
        self.assertEqual(self.parse_where(r"payload.`\ud83d\ude00`").segments, (ast.Member("\U0001f600"),))
        self.assertEqual(self.parse_where(r'a == "\ud7ff\ue000"').right, ast.String("\ud7ff\ue000"))

    def test_every_string_is_text(self):
        # no string and no key of the tree has a surrogate without its pair
        for query in ACCEPTED_QUERIES:
            for value in iter_values(parse(query)):
                if isinstance(value, str):
                    value.encode("utf-8")

    # the ranges of the literals

    def test_integer_range(self):
        for text, value in (("18446744073709551615", 2**64 - 1),
                            ("9223372036854775808", 2**63),
                            ("-9223372036854775808", -2**63)):
            with self.subTest(text=text):
                self.assertEqual(self.parse_where(f"a == {text}").right, ast.Number(value))
        larger = "integer larger than 18446744073709551615"
        smaller = "integer smaller than -9223372036854775808"
        self.assert_syntax_error("events | where a == 18446744073709551616", larger, 1, 21, 20)
        self.assert_syntax_error("events | where a == 99999999999999999999", larger, 1, 21, 20)
        self.assert_syntax_error("events | where a == 100000000000000000000", larger, 1, 21, 20)
        self.assert_syntax_error("events | where a == -9223372036854775809", smaller, 1, 21, 20)
        self.assert_syntax_error("events | where a == -99999999999999999999", smaller, 1, 21, 20)
        self.assert_syntax_error("events\n| where a in (1, 18446744073709551616)", larger, 2, 18, 24)
        self.assert_syntax_error("events | stats count() where a > 18446744073709551616", larger, 1, 34, 33)

    def test_decimal_range(self):
        for text in ("9" * 308 + ".5", "-" + "9" * 308 + ".5", "0." + "1" * 5000, "0." + "0" * 400 + "1"):
            with self.subTest(text=text):
                number = self.parse_where(f"a == {text}").right
                self.assertEqual(number, ast.Number(Decimal(text)))
                self.assertEqual(format(number.value, "f"), text)
        # a decimal too small for a float is 0 as a float, and it is in range
        self.assertEqual(float(self.parse_where("a == 0." + "0" * 400 + "1").right.value), 0.0)
        message = "number out of the range of a 64-bit float"
        self.assert_syntax_error("events | where a == " + "9" * 309 + ".5", message, 1, 21, 20)
        self.assert_syntax_error("events | where a == -" + "9" * 309 + ".5", message, 1, 21, 20)
        self.assert_syntax_error("events | where a == 1" + "0" * 400 + ".0", message, 1, 21, 20)
        self.assert_syntax_error("events | where a in (0.5, " + "9" * 309 + ".5)", message, 1, 27, 26)

    def test_a_whole_number_with_a_fraction_is_a_decimal(self):
        # so it has the range of a float, not the range of an integer
        number = self.parse_where("a == 18446744073709551616.0").right
        self.assertEqual(number, ast.Number(Decimal("18446744073709551616.0")))
        self.assertIs(type(number.value), Decimal)

    def test_limit_range(self):
        self.assert_syntax_error("events | limit 0", "limit under 1", 1, 16, 15)
        self.assert_syntax_error("events\n| where a\n| limit 0", "limit under 1", 3, 9, 25)
        self.assert_syntax_error("events | limit 0 | limit 1", "limit under 1", 1, 16, 15)
        larger = "integer larger than 9223372036854775807"
        self.assert_syntax_error("events | limit 9223372036854775808", larger, 1, 16, 15)
        self.assert_syntax_error("events | limit 18446744073709551615", larger, 1, 16, 15)

    def test_index_range(self):
        self.assertEqual(self.parse_where("a[0]").segments, (ast.Index(0),))
        self.assertEqual(self.parse_where("a[9223372036854775807]").segments, (ast.Index(2**63 - 1),))
        larger = "integer larger than 9223372036854775807"
        self.assert_syntax_error("events | where a[9223372036854775808] == 1", larger, 1, 18, 17)
        self.assert_syntax_error("events | where a.b[1][99999999999999999999]", larger, 1, 23, 22)

    def test_linked_integer_range(self):
        self.assertEqual(
            self.parse_where("linked(Santa::Configuration, 0, 9223372036854775807)").args,
            (ast.Number(0), ast.Number(2**63 - 1))
        )
        larger = "integer larger than 9223372036854775807"
        self.assert_syntax_error("events | where linked(Santa::Configuration, 9223372036854775808)", larger, 1, 45, 44)
        self.assert_syntax_error('events | where linked("a", "b", 18446744073709551615)', larger, 1, 33, 32)

    def test_duration_range(self):
        message = "duration longer than 9223372036 seconds"
        for unit, largest in (("s", 9223372036), ("m", 153722867), ("h", 2562047), ("d", 106751), ("w", 15250)):
            with self.subTest(unit=unit):
                duration = self.parse_where(f"created_at > now() - {largest}{unit}").right.duration
                self.assertEqual(duration, ast.Duration(largest, ast.DurationUnit(unit)))
                # a datetime of an event store counts the nanoseconds in a signed 64-bit integer
                self.assertLess(duration.seconds * 10**9, 2**63)
                self.assertGreaterEqual((largest + 1) * duration.unit.seconds * 10**9, 2**63)
                self.assert_syntax_error(f"events | where a > now() - {largest + 1}{unit}", message, 1, 28, 27)
        self.assert_syntax_error("events | where a == 99999999999999999999999d", message, 1, 21, 20)
        self.assert_syntax_error("events | where a in (1d, 106752d)", message, 1, 26, 25)
        self.assert_syntax_error("events | where now() - 1d - 15251w > a", message, 1, 29, 28)

    def test_duration_seconds(self):
        for text, seconds in (("0s", 0), ("30s", 30), ("5m", 300), ("2h", 7200), ("7d", 604800), ("2w", 1209600)):
            with self.subTest(text=text):
                self.assertEqual(self.parse_where(f"a == {text}").right.seconds, seconds)
        self.assertEqual([unit.seconds for unit in ast.DurationUnit], [1, 60, 3600, 86400, 604800])

    def test_more_digits_than_python_converts(self):
        # int() raises a ValueError for more than 4300 digits
        digits = "9" * 5000
        for query, message, column in (
            (f"events | where a == {digits}", "integer larger than 18446744073709551615", 21),
            (f"events | where a == -{digits}", "integer smaller than -9223372036854775808", 21),
            (f"events | limit {digits}", "integer larger than 9223372036854775807", 16),
            (f"events | where a[{digits}]", "integer larger than 9223372036854775807", 18),
            (f"events | where linked(A::B, {digits})", "integer larger than 9223372036854775807", 29),
            (f"events | where a == {digits}d", "duration longer than 9223372036 seconds", 21),
            (f"events | where a == {digits}.5", "number out of the range of a 64-bit float", 21),
        ):
            with self.subTest(query=query[:40]):
                self.assert_syntax_error(query, message, 1, column, column - 1)

    # the length of a query

    def test_max_length(self):
        self.assertEqual(MAX_LENGTH, 65536)
        query = 'events | where serial_number == "é"'
        # everything counts, a space and a comment included, and a character is one, whatever its bytes
        for name, build_query in (
            ("string", lambda n: query.replace("é", "é" * (n + 1))),
            ("spaces", lambda n: query + " " * n),
            ("comment", lambda n: query + "//" + "a" * (n - 2)),
        ):
            with self.subTest(name=name):
                longest = build_query(MAX_LENGTH - len(query))
                self.assertEqual(len(longest), MAX_LENGTH)
                self.assertIsInstance(parse(longest), ast.Query)
                self.assert_syntax_error(build_query(MAX_LENGTH - len(query) + 1),
                                         "longer than 65536 characters", 1, MAX_LENGTH + 1, MAX_LENGTH)

    def test_max_length_error(self):
        # the place is the first character past the limit
        self.assert_syntax_error("events\n| where a == 1\n" + " " * MAX_LENGTH + "\n| limit 1",
                                 "longer than 65536 characters", 3, MAX_LENGTH - 22 + 1, MAX_LENGTH)
        self.assert_syntax_error("\n" * (MAX_LENGTH + 10),
                                 "longer than 65536 characters", MAX_LENGTH + 1, 1, MAX_LENGTH)

    def test_max_length_comes_before_the_grammar(self):
        with patch("zentral.core.zql.parser.get_lark_parser") as get_lark_parser:
            self.assert_syntax_error("|" * (MAX_LENGTH + 1),
                                     "longer than 65536 characters", 1, MAX_LENGTH + 1, MAX_LENGTH)
        get_lark_parser.assert_not_called()

    def test_a_list_of_thousands_of_serial_numbers(self):
        serial_numbers = tuple(f"C02{i:09d}" for i in range(4000))
        test = self.parse_where("serial_number in ({})".format(", ".join(f'"{s}"' for s in serial_numbers)))
        self.assertEqual(tuple(item.value for item in test.items), serial_numbers)

    # the depth of a query

    def test_depth_is_the_depth_of_the_ast(self):
        for query, depth in (("events", 1),
                             ("events | limit 1", 2),
                             ("events | where a", 3),
                             ("events | where a.b", 4),
                             ("events | where not a", 4),
                             ("events | where a == 1", 4),
                             ("events | where a != 1", 5),
                             ("events | where a in (1)", 4),
                             ("events | where a not in (1)", 5),
                             ("events | where a is null", 4),
                             ("events | where a is not null", 5),
                             ('events | where a not contains "x"', 5),
                             ("events | where a[where b].c == 1", 6),
                             ("events | stats count()", 4),
                             ("events | stats count() where a by b", 4)):
            with self.subTest(query=query):
                self.assertEqual(node_depth(parse(query)), depth)

    def test_depth_of_the_corpus(self):
        # the parser counts the levels in the parse tree, before it builds the AST
        for query in ACCEPTED_QUERIES:
            with self.subTest(query=query):
                depth = node_depth(parse(query))
                with patch("zentral.core.zql.parser.MAX_DEPTH", depth):
                    parse(query)
                with patch("zentral.core.zql.parser.MAX_DEPTH", depth - 1):
                    with self.assertRaises(ZQLSyntaxError) as cm:
                        parse(query)
                self.assertEqual(cm.exception.message, f"nested deeper than {depth - 1} levels")

    def test_max_depth(self):
        self.assertEqual(MAX_DEPTH, 32)
        where = "events | where "
        # the largest count that parses, and the text at the place of the error with one more
        for name, build_query, count, found in (
            ("not", lambda n: where + "not " * n + "a", 29, "a"),
            ("not, a literal", lambda n: where + "not " * n + '"x"', 29, '"x"'),
            ("calls", lambda n: where + "f(" * n + "a" + ")" * n, 29, "a)"),
            ("element tests", lambda n: where + "t[where " * n + "a" + "]" * n + " is null", 14, "[where a]"),
            ("datetime arithmetic", lambda n: where + "now()" + " - 1d" * n + " > a", 28, "now() - 1d"),
            ("flatten", lambda n: where + "not " * n + "a[]", 28, "[]"),
            ("linked", lambda n: where + "not " * n + "linked(A::B, 1)", 28, "A::B"),
            ("list", lambda n: where + "not " * n + 'a in ("x")', 28, "a in"),
            ("not equal", lambda n: where + "not " * n + "a != 1", 27, "a != 1"),
            ("not in", lambda n: where + "not " * n + 'a not in ("x")', 27, "a not in"),
            ("not startswith", lambda n: where + "not " * n + 'a not startswith "x"', 27, "a not startswith"),
            ("is not null", lambda n: where + "not " * n + "a is not null", 27, "a is not null"),
            ("chain", lambda n: where + "not " * n + "(b or c or d)", 28, "b or c or d"),
            ("test of an aggregate", lambda n: "events | stats count() where " + "not " * n + "a", 28, "a"),
            ("group key", lambda n: "events | stats count() by " + "not " * n + "a", 28, "a"),
            ("sort key", lambda n: "events | sort " + "not " * n + "a desc", 28, "a desc"),
            ("paths", lambda n: "events | paths by " + "not " * n + "a as b", 28, "a as b"),
        ):
            with self.subTest(name=name):
                self.assertEqual(node_depth(parse(build_query(count))), MAX_DEPTH)
                query = build_query(count + 1)
                with self.assertRaises(ZQLSyntaxError) as cm:
                    parse(query)
                error = cm.exception
                self.assertEqual(error.message, "nested deeper than 32 levels")
                self.assertEqual(error.line, 1)
                self.assertEqual(error.column, error.offset + 1)
                self.assertTrue(query[error.offset:].startswith(found), query[error.offset:])

    def test_max_depth_error(self):
        self.assert_syntax_error(
            "events\n| where a\n| where " + "not " * 30 + "a\n| limit 1",
            "nested deeper than 32 levels", 3, 129, 145
        )
        # the first place in the text
        self.assert_syntax_error(
            "events | where " + "not " * 30 + "a and " + "not " * 40 + "b",
            "nested deeper than 32 levels", 1, 132, 131
        )

    def test_a_chain_is_one_level(self):
        tests = " or ".join("a" for _ in range(5000))
        self.assertEqual(node_depth(parse(f"events | where {tests}")), 4)
        tree = parse("events | where " + "not " * 28 + f"({tests})")
        self.assertEqual(node_depth(tree), MAX_DEPTH)

    def test_parentheses_are_no_level(self):
        self.assertEqual(node_depth(parse("events | where " + "(" * 500 + "a" + ")" * 500)), 3)
        self.assertEqual(node_depth(parse("events | where a or (b)")), 4)

    def test_stages_are_no_level(self):
        tree = parse("events" + " | where not not a" * 500)
        self.assertEqual(len(tree.stages), 500)
        self.assertEqual(node_depth(tree), 5)

    # precedence and associativity

    def test_and_binds_tighter_than_or(self):
        self.assertEqual(
            self.parse_where("a or b and c"),
            or_(path("a"), and_(path("b"), path("c")))
        )
        self.assertEqual(
            self.parse_where("a and b or c"),
            or_(and_(path("a"), path("b")), path("c"))
        )

    def test_parentheses_group(self):
        self.assertEqual(
            self.parse_where("(a or b) and c"),
            and_(or_(path("a"), path("b")), path("c"))
        )
        self.assertEqual(self.parse_where("((a))"), path("a"))

    def test_a_chain_is_one_node(self):
        self.assertEqual(self.parse_where("a and b and c"), and_(path("a"), path("b"), path("c")))
        self.assertEqual(self.parse_where("a or b or c"), or_(path("a"), path("b"), path("c")))
        self.assertEqual(
            self.parse_where("a or b and c and d or e"),
            or_(path("a"), and_(path("b"), path("c"), path("d")), path("e"))
        )
        self.assertEqual(self.parse_where("a and b").operands, (path("a"), path("b")))
        self.assertIs(type(self.parse_where("a and b").operands), tuple)

    def test_parentheses_do_not_split_a_chain(self):
        for expr in ("(a and b) and c", "a and (b and c)", "((a and b) and c)", "(a) and ((b) and c)"):
            with self.subTest(expr=expr):
                self.assertEqual(self.parse_where(expr), and_(path("a"), path("b"), path("c")))
        self.assertEqual(
            self.parse_where("(a or b) or (c or d)"),
            or_(path("a"), path("b"), path("c"), path("d"))
        )
        self.assertEqual(
            self.parse_where("a or (b or (c or (d and (e and f))))"),
            or_(path("a"), path("b"), path("c"), and_(path("d"), path("e"), path("f")))
        )

    def test_a_chain_stops_at_another_operator(self):
        self.assertEqual(
            self.parse_where("a and (b or c) and d"),
            and_(path("a"), or_(path("b"), path("c")), path("d"))
        )
        self.assertEqual(
            self.parse_where("a or not (b or c)"),
            or_(path("a"), ast.Not(or_(path("b"), path("c"))))
        )
        self.assertEqual(
            self.parse_where("a and (b and c) is null"),
            and_(path("a"), ast.NullTest(and_(path("b"), path("c"))))
        )
        self.assertEqual(
            self.parse_where("a or f(b or c) or t[where d or e] is null"),
            or_(
                path("a"),
                ast.Call("f", (or_(path("b"), path("c")),)),
                ast.NullTest(path("t", ast.Filter(or_(path("d"), path("e")))))
            )
        )

    def test_the_operands_keep_the_order_of_the_query(self):
        self.assertNotEqual(self.parse_where("a or b"), self.parse_where("b or a"))
        self.assertEqual(
            self.parse_where("c and (a and b) and (b and a)"),
            and_(path("c"), path("a"), path("b"), path("b"), path("a"))
        )

    def test_long_chains(self):
        for operator, node_type in (("or", ast.Or), ("and", ast.And)):
            with self.subTest(operator=operator):
                tests = (f"linked(Santa::Configuration, {i})" for i in range(1500))
                test = self.parse_where(f" {operator} ".join(tests))
                self.assertIs(type(test), node_type)
                self.assertEqual(
                    test.operands,
                    tuple(ast.Linked(ast.EntityType("Santa::Configuration"), (ast.Number(i),)) for i in range(1500))
                )
                self.assertEqual(hash(test), hash(node_type(test.operands)))

    def test_long_chains_in_parentheses(self):
        test = self.parse_where("a or (" * 3000 + "b" + ")" * 3000)
        self.assertEqual(test, or_(*(path("a") for _ in range(3000)), path("b")))
        test = self.parse_where("(" * 3000 + "b" + " and a)" * 3000)
        self.assertEqual(test, and_(path("b"), *(path("a") for _ in range(3000))))

    def test_not_binds_looser_than_comparison(self):
        self.assertEqual(
            self.parse_where('not a == "x"'),
            ast.Not(compare(path("a"), "==", ast.String("x")))
        )

    def test_not_binds_tighter_than_and(self):
        self.assertEqual(
            self.parse_where("not a and b"),
            and_(ast.Not(path("a")), path("b"))
        )
        self.assertEqual(
            self.parse_where("not not a"),
            ast.Not(ast.Not(path("a")))
        )

    def test_membership_binds_tighter_than_comparison(self):
        self.assertEqual(
            self.parse_where('a in ("x") == true'),
            compare(ast.In(path("a"), (ast.String("x"),)), "==", ast.Boolean(True))
        )
        self.assertEqual(
            self.parse_where('a == b in ("x")'),
            compare(path("a"), "==", ast.In(path("b"), (ast.String("x"),)))
        )

    def test_null_test_binds_looser_than_comparison(self):
        self.assertEqual(
            self.parse_where("a == b is null"),
            ast.NullTest(compare(path("a"), "==", path("b")))
        )
        self.assertEqual(
            self.parse_where('a contains "x" is not null'),
            ast.Not(ast.NullTest(ast.StringTest(path("a"), ast.StringOperator.CONTAINS, ast.String("x"))))
        )
        self.assertEqual(
            self.parse_where("(a is null) == true"),
            compare(ast.NullTest(path("a")), "==", ast.Boolean(True))
        )

    def test_null_test_binds_tighter_than_not(self):
        self.assertEqual(
            self.parse_where("not a is null and b"),
            and_(ast.Not(ast.NullTest(path("a"))), path("b"))
        )

    def test_datetime_arithmetic_binds_tighter_than_comparison(self):
        self.assertEqual(
            self.parse_where("created_at > now() - 7d"),
            compare(
                path("created_at"),
                ">",
                ast.DatetimeArithmetic(
                    ast.Call("now"),
                    ast.ArithmeticOperator.MINUS,
                    ast.Duration(7, ast.DurationUnit.DAY)
                )
            )
        )

    def test_datetime_arithmetic_left_associative(self):
        self.assertEqual(
            self.parse_where("now() - 7d + 1h == created_at"),
            compare(
                ast.DatetimeArithmetic(
                    ast.DatetimeArithmetic(
                        ast.Call("now"),
                        ast.ArithmeticOperator.MINUS,
                        ast.Duration(7, ast.DurationUnit.DAY)
                    ),
                    ast.ArithmeticOperator.PLUS,
                    ast.Duration(1, ast.DurationUnit.HOUR)
                ),
                "==",
                path("created_at")
            )
        )

    def test_datetime_arithmetic_binds_tighter_than_membership(self):
        self.assertEqual(
            self.parse_where("a contains created_at + 1h"),
            ast.StringTest(
                path("a"),
                ast.StringOperator.CONTAINS,
                ast.DatetimeArithmetic(
                    path("created_at"),
                    ast.ArithmeticOperator.PLUS,
                    ast.Duration(1, ast.DurationUnit.HOUR)
                )
            )
        )

    def test_datetime_arithmetic_of_an_expression_in_parentheses(self):
        self.assertEqual(
            self.parse_where("(a or b) + 1w"),
            ast.DatetimeArithmetic(
                or_(path("a"), path("b")),
                ast.ArithmeticOperator.PLUS,
                ast.Duration(1, ast.DurationUnit.WEEK)
            )
        )

    # operators

    def test_comparison_operators(self):
        for operator, member_name in (("==", "EQ"),
                                      ("<", "LT"),
                                      ("<=", "LE"),
                                      (">", "GT"),
                                      (">=", "GE")):
            with self.subTest(operator=operator):
                comparison = self.parse_where(f"a {operator} 1")
                self.assertEqual(
                    comparison,
                    ast.Comparison(path("a"), ast.ComparisonOperator[member_name], ast.Number(1))
                )
                self.assertIs(comparison.operator, ast.ComparisonOperator[member_name])
        self.assertEqual([operator.value for operator in ast.ComparisonOperator], ["==", "<", "<=", ">", ">="])

    def test_string_operators(self):
        for operator in ast.StringOperator:
            with self.subTest(operator=operator):
                string_test = self.parse_where(f'a {operator} "x"')
                self.assertEqual(string_test, ast.StringTest(path("a"), operator, ast.String("x")))
                self.assertIs(string_test.operator, operator)
                self.assertEqual(self.parse_where(f'a not {operator} "x"'), ast.Not(string_test))
        self.assertNotEqual(self.parse_where('a contains "x"'), self.parse_where('a startswith "x"'))

    def test_string_operator_between_two_paths(self):
        self.assertEqual(
            self.parse_where("payload.path startswith payload.prefix"),
            ast.StringTest(
                path("payload", member("path")),
                ast.StringOperator.STARTSWITH,
                path("payload", member("prefix"))
            )
        )

    def test_in(self):
        self.assertEqual(
            self.parse_where('a in ("x", 1, true, 1d, -0.5, false)'),
            ast.In(
                path("a"),
                (ast.String("x"),
                 ast.Number(1),
                 ast.Boolean(True),
                 ast.Duration(1, ast.DurationUnit.DAY),
                 ast.Number(Decimal("-0.5")),
                 ast.Boolean(False))
            )
        )
        self.assertEqual(self.parse_where('a not in ("x")'), ast.Not(ast.In(path("a"), (ast.String("x"),))))

    def test_null_tests(self):
        self.assertEqual(self.parse_where("a is null"), ast.NullTest(path("a")))
        self.assertEqual(self.parse_where("a is not null"), ast.Not(ast.NullTest(path("a"))))

    def test_a_negated_operator_is_not_in_front_of_its_test(self):
        for negated, test in (('a != "x"', 'a == "x"'),
                              ("a.b[].c != d.e", "a.b[].c == d.e"),
                              ('a not in ("x", 1)', 'a in ("x", 1)'),
                              ('a not contains "x"', 'a contains "x"'),
                              ('a not startswith "x"', 'a startswith "x"'),
                              ('a not endswith "x"', 'a endswith "x"'),
                              ("a is not null", "a is null")):
            with self.subTest(negated=negated):
                tree = self.parse_where(negated)
                self.assertEqual(tree, ast.Not(self.parse_where(test)))
                self.assertEqual(tree, self.parse_where(f"not {test}"))
                self.assertEqual(tree, self.parse_where(f"not ({test})"))
        self.assertEqual(
            self.parse_where('a != "x" is not null'),
            ast.Not(ast.NullTest(ast.Not(compare(path("a"), "==", ast.String("x")))))
        )

    def test_a_negated_operator_under_not(self):
        # two Not, and the parser keeps both
        self.assertEqual(
            self.parse_where('not a != "x"'),
            ast.Not(ast.Not(compare(path("a"), "==", ast.String("x"))))
        )
        self.assertEqual(
            self.parse_where('not a not in ("x") == true'),
            ast.Not(compare(ast.Not(ast.In(path("a"), (ast.String("x"),))), "==", ast.Boolean(True)))
        )
        self.assertEqual(self.parse_where("not a is not null"), ast.Not(ast.Not(ast.NullTest(path("a")))))

    def test_no_test_has_a_negated_form(self):
        self.assertNotIn("!=", [operator.value for operator in ast.ComparisonOperator])
        for query in ACCEPTED_QUERIES:
            for value in iter_values(parse(query)):
                self.assertFalse(hasattr(value, "negated"))

    # literals

    def test_strings(self):
        for text, value in ((r'""', ""),
                            (r'"santa_event"', "santa_event"),
                            (r'"a \"quoted\" word, and a \\ backslash"', 'a "quoted" word, and a \\ backslash'),
                            (r'"\/ \b \f \n \r \t"', "/ \b \f \n \r \t"),
                            (r'"\u00e9 \u00E9 \u0000"', "é é \x00"),
                            (r'"\ud83d\ude00 \uD83D\uDE00"', "😀 😀"),
                            ('"é… 😀 a\u00a0b `x`"', "é… 😀 a\u00a0b `x`"),
                            (r'"C:\\Users"', "C:\\Users"),
                            (r'"\\u00e9"', "\\u00e9"),
                            ('"// not a comment"', "// not a comment")):
            with self.subTest(text=text):
                string = self.parse_where(f"a == {text}").right
                self.assertEqual(string, ast.String(value))
                self.assertIs(type(string.value), str)

    def test_nul_character(self):
        # an event store holds one as any other character, in a value and in a key
        self.assertEqual(self.parse_where(r'a == "a\u0000b"').right, ast.String("a\x00b"))
        self.assertEqual(self.parse_where(r"payload.`k\u0000`").segments, (ast.Member("k\x00"),))

    def test_numbers(self):
        for text, value, value_type in (("0", 0, int),
                                        ("10", 10, int),
                                        ("-1", -1, int),
                                        ("-0", 0, int),
                                        ("18446744073709551615", 2**64 - 1, int),
                                        ("-9223372036854775808", -2**63, int),
                                        ("0.5", Decimal("0.5"), Decimal),
                                        ("-2.25", Decimal("-2.25"), Decimal),
                                        ("1.0", Decimal("1.0"), Decimal),
                                        ("0.10000000000000000555", Decimal("0.10000000000000000555"), Decimal)):
            with self.subTest(text=text):
                number = self.parse_where(f"a == {text}").right
                self.assertEqual(number, ast.Number(value))
                self.assertIs(type(number.value), value_type)
        # the digits of a decimal are kept as written
        self.assertEqual(str(self.parse_where("a == 0.10000000000000000555").right.value), "0.10000000000000000555")
        self.assertEqual(str(self.parse_where("a == 1.50").right.value), "1.50")

    def test_booleans(self):
        self.assertEqual(self.parse_where("true"), ast.Boolean(True))
        self.assertEqual(self.parse_where("false"), ast.Boolean(False))
        self.assertIs(self.parse_where("a == true").right.value, True)
        self.assertIs(self.parse_where("a == false").right.value, False)

    def test_durations(self):
        for text, amount, unit in (("30s", 30, ast.DurationUnit.SECOND),
                                   ("5m", 5, ast.DurationUnit.MINUTE),
                                   ("1h", 1, ast.DurationUnit.HOUR),
                                   ("7d", 7, ast.DurationUnit.DAY),
                                   ("2w", 2, ast.DurationUnit.WEEK),
                                   ("0d", 0, ast.DurationUnit.DAY)):
            with self.subTest(text=text):
                duration = self.parse_where(f"created_at > now() - {text}").right.duration
                self.assertEqual(duration, ast.Duration(amount, unit))
                self.assertIs(type(duration.amount), int)
                self.assertIs(duration.unit, unit)
        self.assertEqual(self.parse_where("a == 1d").right, ast.Duration(1, ast.DurationUnit.DAY))

    def test_literal_types_are_different(self):
        self.assertNotEqual(ast.String("1"), ast.Number(1))
        self.assertNotEqual(ast.Number(1), ast.Boolean(True))
        self.assertNotEqual(ast.Number(1), ast.Duration(1, ast.DurationUnit.SECOND))
        self.assertNotEqual(self.parse_where('a == "1"'), self.parse_where("a == 1"))
        self.assertNotEqual(self.parse_where("a == `true`"), self.parse_where("a == true"))

    # paths

    def test_path_segments(self):
        self.assertEqual(self.parse_where("serial_number"), ast.Path("serial_number"))
        self.assertEqual(self.parse_where("serial_number").segments, ())
        self.assertEqual(
            self.parse_where("machine.tags[0].name"),
            path("machine", member("tags"), ast.Index(0), member("name"))
        )
        self.assertEqual(
            self.parse_where("machine.tags[].name"),
            path("machine", member("tags"), ast.Flatten(), member("name"))
        )
        self.assertEqual(
            self.parse_where("a[12][][0].b"),
            path("a", ast.Index(12), ast.Flatten(), ast.Index(0), member("b"))
        )
        self.assertIs(type(self.parse_where("a[12]").segments[0].index), int)

    def test_a_number_after_a_dot_is_a_key(self):
        self.assertEqual(
            self.parse_where("machine.tags.0"),
            path("machine", member("tags"), member("0"))
        )
        self.assertNotEqual(self.parse_where("machine.tags.0"), self.parse_where("machine.tags[0]"))
        self.assertEqual(
            self.parse_where("machine.tags.007.2fa_enabled.1e3"),
            path("machine", member("tags"), member("007"), member("2fa_enabled"), member("1e3"))
        )

    def test_a_keyword_after_a_dot_is_a_key(self):
        self.assertEqual(
            self.parse_where("payload.true == payload.not and payload.linked == payload.null"),
            and_(
                compare(path("payload", member("true")), "==", path("payload", member("not"))),
                compare(path("payload", member("linked")), "==", path("payload", member("null")))
            )
        )

    def test_keywords_as_names(self):
        self.assertEqual(
            self.parse_where('where == "x" and stats.limit == 1 and by == 2'),
            and_(
                compare(path("where"), "==", ast.String("x")),
                compare(path("stats", member("limit")), "==", ast.Number(1)),
                compare(path("by"), "==", ast.Number(2))
            )
        )
        self.assertEqual(self.parse_where("notes"), path("notes"))
        self.assertEqual(self.parse_where("not notes"), ast.Not(path("notes")))

    def test_keys_in_backticks(self):
        for text, key in (("`odd key`", "odd key"),
                          ("`workspace-one`", "workspace-one"),
                          ("`true`", "true"),
                          ("``", ""),
                          (r"`a\`b`", "a`b"),
                          (r"`a\tb`", "a\tb"),
                          (r"`C:\\Users`", "C:\\Users"),
                          (r"`a\\`", "a\\"),
                          (r"`\\\``", "\\`"),
                          ('`say "hi"`', 'say "hi"'),
                          (r'`say \"hi\"`', 'say "hi"'),
                          (r'`\\"`', '\\"'),
                          (r"`\" \/ \b \f \n \r`", '" / \b \f \n \r'),
                          (r"`\u00e9 \u0060 \u0000`", "é ` \x00"),
                          (r"`\ud83d\ude00`", "😀"),
                          ("`é… 😀 a\u00a0b`", "é… 😀 a\u00a0b"),
                          ("`a // b`", "a // b")):
            with self.subTest(text=text):
                self.assertEqual(self.parse_where(f"{text} == 1").left, ast.Path(key))
                self.assertEqual(
                    self.parse_where(f"payload.{text}.x == 1").left,
                    path("payload", member(key), member("x"))
                )
                self.assertEqual(parse(f"events | keep {text}"), ast.Query("events", (ast.Keep((key,)),)))
                self.assertIs(type(self.parse_where(f"payload.{text} == 1").left.segments[0].key), str)

    def test_a_key_in_backticks_is_the_key_without_them(self):
        self.assertEqual(self.parse_where("`a`.`b`[0].`c`"), self.parse_where("a.b[0].c"))
        self.assertEqual(self.parse_where("payload.`0`"), self.parse_where("payload.0"))

    def test_element_test(self):
        self.assertEqual(
            self.parse_where('tags[where name == "x" and id == 5].name[0] == "y"'),
            compare(
                path(
                    "tags",
                    ast.Filter(
                        and_(
                            compare(path("name"), "==", ast.String("x")),
                            compare(path("id"), "==", ast.Number(5))
                        )
                    ),
                    member("name"),
                    ast.Index(0)
                ),
                "==",
                ast.String("y")
            )
        )

    def test_element_test_in_an_element_test(self):
        self.assertEqual(
            self.parse_where("a[where b[where c == 1].d == 2][0].e[where f in (1)][] == 3"),
            compare(
                path(
                    "a",
                    ast.Filter(
                        compare(
                            path("b", ast.Filter(compare(path("c"), "==", ast.Number(1))), member("d")),
                            "==",
                            ast.Number(2)
                        )
                    ),
                    ast.Index(0),
                    member("e"),
                    ast.Filter(ast.In(path("f"), (ast.Number(1),))),
                    ast.Flatten()
                ),
                "==",
                ast.Number(3)
            )
        )

    # the keys, as a query writes them

    def assert_key_round_trip(self, key):
        first, member_key = encode_key(key), encode_key(key, first=False)
        self.assertEqual(parse(f"events | where {first}").stages[0].test, path(key))
        self.assertEqual(parse(f"events | where a.{member_key}").stages[0].test, path("a", member(key)))
        self.assertEqual(parse(f"events | where a == {first} and {first}.{member_key}[0] is null").stages[0].test,
                         and_(compare(path("a"), "==", path(key)),
                              ast.NullTest(path(key, member(key), ast.Index(0)))))
        self.assertEqual(parse(f"events | keep a, {first}").stages[0], ast.Keep(("a", key)))
        self.assertEqual(parse(f"events | sort {first}, {first} desc | stats count() by {first}").stages,
                         (ast.Sort((ast.SortKey(path(key)), ast.SortKey(path(key), descending=True))),
                          ast.Stats((count(),), (ast.GroupKey(path(key)),))))

    def test_encode_key(self):
        for key, first, member_key in (("a", "a", "a"),
                                       ("created_at", "created_at", "created_at"),
                                       ("_a1", "_a1", "_a1"),
                                       ("true", "`true`", "true"),
                                       ("not", "`not`", "not"),
                                       ("nothing", "nothing", "nothing"),
                                       ("007", "`007`", "007"),
                                       ("2fa_enabled", "`2fa_enabled`", "2fa_enabled"),
                                       ("", "``", "``"),
                                       ("workspace-one", "`workspace-one`", "`workspace-one`"),
                                       ("with space", "`with space`", "`with space`"),
                                       ("a`b", "`a\\`b`", "`a\\`b`"),
                                       ('a"b', '`a"b`', '`a"b`'),
                                       ("C:\\Users", "`C:\\\\Users`", "`C:\\\\Users`"),
                                       ('\\"', '`\\\\"`', '`\\\\"`'),
                                       ("a\tb", "`a\\tb`", "`a\\tb`"),
                                       ("a\nb", "`a\\nb`", "`a\\nb`"),
                                       ("a\x00b", "`a\\u0000b`", "`a\\u0000b`"),
                                       ("a\x1fb", "`a\\u001fb`", "`a\\u001fb`"),
                                       ("a/b", "`a/b`", "`a/b`"),
                                       ("é", "`é`", "`é`"),
                                       ("a\u00a0b", "`a\u00a0b`", "`a\u00a0b`"),
                                       ("\U0001f600", "`\U0001f600`", "`\U0001f600`")):
            with self.subTest(key=key):
                self.assertEqual(encode_key(key), first)
                self.assertEqual(encode_key(key, first=False), member_key)
                self.assert_key_round_trip(key)

    def test_encode_key_keywords(self):
        with open(GRAMMAR_PATH) as f:
            keywords = set(re.findall(r'^_?[A-Z_]+: "([a-z]+)"', f.read(), re.MULTILINE))
        self.assertGreaterEqual(keywords, {"where", "stats", "by", "as", "and", "or", "in", "is", "desc", "true"})
        for keyword in sorted(keywords | {"not", "true", "false", "null", "linked", "where"}):
            with self.subTest(keyword=keyword):
                self.assertEqual(encode_key(keyword, first=False), keyword)
                self.assert_key_round_trip(keyword)
                self.assert_key_round_trip(keyword + "s")

    def test_encode_key_round_trip(self):
        generator = random.Random(20261222)
        alphabet = "ab_09 `\"\\/-:[]()|'=!<>\t\n\r\x00\x1f\x7f\u00a0é\u2028\U0001f600"
        for _ in range(2000):
            key = "".join(generator.choice(alphabet) for _ in range(generator.randrange(0, 6)))
            with self.subTest(key=key):
                self.assert_key_round_trip(key)

    def test_encode_key_without_a_spelling(self):
        for key in ("a.b", ".", "a b.c", "\ud83d", "a\udc00"):
            with self.subTest(key=key):
                with self.assertRaises(ValueError):
                    encode_key(key)
                with self.assertRaises(ValueError):
                    encode_key(key, first=False)

    def test_encode_path(self):
        for keys, text in ((("payload",), "payload"),
                           (("machine", "workspace-one", "name"), "machine.`workspace-one`.name"),
                           (("payload", "true", "007"), "payload.true.007"),
                           (("true", "true"), "`true`.true"),
                           (("with space", "", "a`b"), "`with space`.``.`a\\`b`")):
            with self.subTest(keys=keys):
                self.assertEqual(encode_path(keys), text)
                self.assertEqual(
                    parse(f"events | where {text}").stages[0].test,
                    path(keys[0], *(member(key) for key in keys[1:]))
                )
        with self.assertRaises(ValueError):
            encode_path(("payload", "a.b"))

    # calls

    def test_calls(self):
        self.assertEqual(self.parse_where("now()"), ast.Call("now"))
        self.assertEqual(self.parse_where("now()").args, ())
        self.assertEqual(self.parse_where("probe(12)"), ast.Call("probe", (ast.Number(12),)))
        self.assertEqual(
            self.parse_where('coalesce(machine.osquery.name, string(payload.pid), "x")'),
            ast.Call(
                "coalesce",
                (path("machine", member("osquery"), member("name")),
                 ast.Call("string", (path("payload", member("pid")),)),
                 ast.String("x"))
            )
        )
        self.assertEqual(
            self.parse_where("dateTrunc(datetime(payload.execution_time), 1d)"),
            ast.Call(
                "dateTrunc",
                (ast.Call("datetime", (path("payload", member("execution_time")),)),
                 ast.Duration(1, ast.DurationUnit.DAY))
            )
        )
        self.assertEqual(
            self.parse_where("f(a or b, not c)"),
            ast.Call("f", (or_(path("a"), path("b")), ast.Not(path("c"))))
        )
        self.assertIs(type(self.parse_where("now()").name), str)

    def test_linked(self):
        self.assertEqual(
            self.parse_where("linked(Santa::Configuration, 18)"),
            ast.Linked(ast.EntityType("Santa::Configuration"), (ast.Number(18),))
        )
        self.assertEqual(
            self.parse_where('linked(Mdm::Asset, "1234567", "STDQ")'),
            ast.Linked(ast.EntityType("Mdm::Asset"), (ast.String("1234567"), ast.String("STDQ")))
        )
        self.assertEqual(
            self.parse_where('linked("file", "sha256", "3f2a")'),
            ast.Linked(ast.String("file"), (ast.String("sha256"), ast.String("3f2a")))
        )
        self.assertEqual(
            self.parse_where('linked(A::B::C, "\\u00e9", 0)'),
            ast.Linked(ast.EntityType("A::B::C"), (ast.String("é"), ast.Number(0)))
        )
        linked = self.parse_where("linked(Santa::Configuration, 18)")
        self.assertIs(type(linked.target.name), str)
        self.assertIs(type(linked.args[0].value), int)
        self.assertNotEqual(
            self.parse_where('linked(Santa::Configuration, 18)'),
            self.parse_where('linked(Santa::Configuration, "18")')
        )

    # stages

    def test_source_alone(self):
        self.assertEqual(parse("events"), ast.Query("events"))
        self.assertEqual(parse("events").stages, ())
        self.assertEqual(parse("machines"), ast.Query("machines"))
        self.assertIs(type(parse("events").source), str)

    def test_stages(self):
        self.assertEqual(
            parse(
                "events"
                " | where a == 1"
                " | stats count() as n, count() where b == 2 by dateTrunc(created_at, 1d) as day, c"
                " | stats max(n) as m"
                " | sort m desc, day"
                " | limit 10"
            ),
            ast.Query(
                "events",
                (ast.Where(compare(path("a"), "==", ast.Number(1))),
                 ast.Stats(
                     (count(alias="n"),
                      count(test=compare(path("b"), "==", ast.Number(2)))),
                     (ast.GroupKey(
                         ast.Call("dateTrunc", (path("created_at"), ast.Duration(1, ast.DurationUnit.DAY))),
                         "day"
                      ),
                      ast.GroupKey(path("c")))
                 ),
                 ast.Stats((ast.Aggregation(ast.Call("max", (path("n"),)), alias="m"),)),
                 ast.Sort((ast.SortKey(path("m"), descending=True), ast.SortKey(path("day")))),
                 ast.Limit(10))
            )
        )

    def test_where_stages(self):
        self.assertEqual(
            parse("events | where a | where b or c"),
            ast.Query("events", (ast.Where(path("a")), ast.Where(or_(path("b"), path("c")))))
        )

    def test_aggregations(self):
        stats = parse(
            "events | stats count(),"
            " count() as n,"
            " count() where a,"
            " max(a) where b or c as m,"
            " countDistinct(serial_number) where probe(12) as devices"
        ).stages[0]
        self.assertEqual(
            stats,
            ast.Stats(
                (count(),
                 count(alias="n"),
                 count(test=path("a")),
                 ast.Aggregation(ast.Call("max", (path("a"),)), or_(path("b"), path("c")), "m"),
                 ast.Aggregation(
                     ast.Call("countDistinct", (path("serial_number"),)),
                     ast.Call("probe", (ast.Number(12),)),
                     "devices"
                 ))
            )
        )
        self.assertEqual(stats.by, ())
        self.assertIsNone(stats.aggregations[0].test)
        self.assertIsNone(stats.aggregations[0].alias)
        self.assertIsNone(stats.aggregations[1].test)
        self.assertIsNone(stats.aggregations[2].alias)
        self.assertIs(type(stats.aggregations[1].alias), str)

    def test_aggregation_test_and_group_by(self):
        self.assertEqual(
            parse("events | stats max(a) where b or c as m, count() by d").stages[0],
            ast.Stats(
                (ast.Aggregation(ast.Call("max", (path("a"),)), or_(path("b"), path("c")), "m"),
                 count()),
                (ast.GroupKey(path("d")),)
            )
        )

    def test_aggregation_test_stops_at_the_group_by(self):
        self.assertEqual(
            parse('events | stats count() where a == "x" by b').stages[0],
            ast.Stats(
                (count(test=compare(path("a"), "==", ast.String("x"))),),
                (ast.GroupKey(path("b")),)
            )
        )

    def test_group_keys(self):
        stats = parse("events | stats count() by type, a == 1 as one, machine.tags[].name, b as c").stages[0]
        self.assertEqual(
            stats.by,
            (ast.GroupKey(path("type")),
             ast.GroupKey(compare(path("a"), "==", ast.Number(1)), "one"),
             ast.GroupKey(path("machine", member("tags"), ast.Flatten(), member("name"))),
             ast.GroupKey(path("b"), "c"))
        )
        self.assertIsNone(stats.by[0].alias)
        self.assertIs(type(stats.by[1].alias), str)

    def test_keywords_in_stats(self):
        self.assertEqual(
            parse("events | stats count() by by").stages[0],
            ast.Stats((count(),), (ast.GroupKey(path("by")),))
        )
        self.assertEqual(
            parse("events | stats count() where where == 1 as n by where").stages[0],
            ast.Stats(
                (count(test=compare(path("where"), "==", ast.Number(1)), alias="n"),),
                (ast.GroupKey(path("where")),)
            )
        )
        self.assertEqual(
            parse("events | stats count() as as by as").stages[0],
            ast.Stats((count(alias="as"),), (ast.GroupKey(path("as")),))
        )

    def test_sort(self):
        sort = parse("events | sort created_at asc, type, n desc, number(payload.duration) desc").stages[0]
        self.assertEqual(
            sort,
            ast.Sort(
                (ast.SortKey(path("created_at")),
                 ast.SortKey(path("type")),
                 ast.SortKey(path("n"), descending=True),
                 ast.SortKey(ast.Call("number", (path("payload", member("duration")),)), descending=True))
            )
        )
        self.assertEqual([key.descending for key in sort.keys], [False, False, True, True])
        self.assertEqual(
            parse("events | sort desc desc, asc").stages[0],
            ast.Sort((ast.SortKey(path("desc"), descending=True), ast.SortKey(path("asc"))))
        )

    def test_limit(self):
        self.assertEqual(parse("events | limit 20"), ast.Query("events", (ast.Limit(20),)))
        self.assertEqual(parse("events | limit 1").stages[0], ast.Limit(1))
        self.assertEqual(parse("events | limit 9223372036854775807").stages[0], ast.Limit(2**63 - 1))
        self.assertIs(type(parse("events | limit 20").stages[0].count), int)

    def test_keep(self):
        self.assertEqual(
            parse("events | keep created_at, `odd key`, type, true"),
            ast.Query("events", (ast.Keep(("created_at", "odd key", "type", "true")),))
        )
        self.assertEqual(parse("events | keep payload | keep payload").stages, (ast.Keep(("payload",)),) * 2)

    def test_paths(self):
        self.assertEqual(parse("events | paths"), ast.Query("events", (ast.Paths(),)))
        self.assertEqual(parse("events | paths").stages[0].by, ())
        self.assertEqual(
            parse("events | paths by type as t, serial_number"),
            ast.Query("events", (ast.Paths((ast.GroupKey(path("type"), "t"), ast.GroupKey(path("serial_number")))),))
        )
        self.assertEqual(
            parse('events | paths | where path startswith "payload."').stages,
            (ast.Paths(),
             ast.Where(ast.StringTest(path("path"), ast.StringOperator.STARTSWITH, ast.String("payload."))))
        )

    def test_stage_types_are_different(self):
        self.assertNotEqual(ast.Paths(), ast.Stats(()))
        self.assertNotEqual(and_(path("a"), path("b")), or_(path("a"), path("b")))
        self.assertNotEqual(ast.Member("0"), ast.Index(0))
        self.assertNotEqual(ast.Where(path("a")), ast.Filter(path("a")))
        self.assertNotEqual(ast.EntityType("a"), ast.String("a"))

    # the text between the tokens

    def test_spaces_and_comments_are_not_in_the_ast(self):
        tree = parse('events | where type == "a b" and x == 1 | limit 1')
        for query in ('events|where type=="a b"and x==1|limit 1',
                      'events\n|\twhere type == "a b"\r\n  and x == 1\n| limit 1\n',
                      'events\u00a0|\u00a0where\u00a0type\u00a0==\u00a0"a b" and x == 1 | limit 1',
                      '// first\nevents | where type == "a b" // second\n// third\nand x == 1 | limit 1 // last',
                      'events | where ((type == "a b") and (x == 1)) | limit 1'):
            with self.subTest(query=query):
                self.assertEqual(parse(query), tree)

    # nodes

    def test_nodes_are_frozen(self):
        tree = parse("events | where a == 1")
        with self.assertRaises(FrozenInstanceError):
            tree.source = "machines"
        with self.assertRaises(FrozenInstanceError):
            tree.stages[0].test.left.root = "b"

    def test_nodes_are_hashable(self):
        tests = {self.parse_where("a == 1"), self.parse_where("a  ==  1"), self.parse_where("a == 2")}
        self.assertEqual(len(tests), 2)

    def test_nodes_have_no_dict(self):
        for value in iter_values(parse("events | where a[0][].b == 1 | stats count() by c | sort d | limit 1")):
            if isinstance(value, ast.Node):
                with self.subTest(node=type(value).__name__):
                    self.assertFalse(hasattr(value, "__dict__"))
