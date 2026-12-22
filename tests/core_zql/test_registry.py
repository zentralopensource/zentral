import dataclasses
import re
import typing
from django.test import SimpleTestCase
from lark import Token
from zentral.core.zql import ast, registry
from zentral.core.zql.datetimes import read_datetime
from zentral.core.zql.parser import get_lark_parser, parse
from zentral.core.zql.registry import (CAPABILITY_NAMES, FUNCTIONS, LINKED, LITERALS, OPERATORS, ORDERED_TYPES, PATHS,
                                       STAGES, VALUE_TYPES, Capability, Entry, Function, Operator, Parameter, Type,
                                       by_name)
from .utils import check_text


KEYWORD_RE = re.compile(r"([a-z]+)\(\?!\[A-Za-z0-9_\]\)")
# the terminals that are no construct of their own: the punctuation, the parts of a path, and what the lexer drops
PUNCTUATION = frozenset(("VBAR", "COMMA", "LPAR", "RPAR", "WS", "COMMENT"))
FILTERED_PUNCTUATION = frozenset(("_DOT", "_LSQB", "_RSQB", "_ELEMENT_WHERE", "_RSQB_AFTER_EXPR"))
# the rule of the grammar for each level of precedence, the tightest first
PRECEDENCE_RULES = ("datetime", "membership", "comparison", "null_test", "not_expr", "and_expr", "or_expr")
OPERATOR_TERMINALS = ("COMPARISON_OPERATOR", "ARITHMETIC_OPERATOR")
NUMBER_ONLY = frozenset((Type.NUMBER,))


def get_tree_names():
    # the names of the nodes of a parse tree: the rules without "?", and the names of the alternatives
    names = set()
    for rule in get_lark_parser().rules:
        name = str(rule.origin.name)
        if rule.alias:
            names.add(rule.alias)
        elif not rule.options.expand1 and not name.startswith("_"):
            names.add(name)
    return names


def get_terminals():
    return {terminal.name: terminal.pattern.value for terminal in get_lark_parser().terminals}


def get_keywords():
    return {m[1] for m in map(KEYWORD_RE.fullmatch, get_terminals().values()) if m}


def get_operators(terminal):
    # an operator terminal is a choice of strings, and lark makes one pattern of it: (?:==|!=|<=|>=|<|>)
    pattern = get_terminals()[terminal]
    assert pattern.startswith("(?:") and pattern.endswith(")")
    return {re.sub(r"\\(.)", r"\1", operator) for operator in pattern[3:-1].split("|")}


def get_grammar_names_of_query(entry, query):
    # the names of the grammar of the entry that the parse tree of the query has
    tree = get_lark_parser().parse(query)
    tokens = [token for token in tree.scan_values(lambda value: isinstance(value, Token))]
    names = set()
    for name in entry.grammar:
        if name in OPERATOR_TERMINALS:
            found = any(token.type == name and token == entry.name for token in tokens)
        elif name.isupper():
            found = any(token.type == name for token in tokens)
        elif name == "call":
            found = any(subtree.children[0] == entry.name for subtree in tree.find_data(name))
        else:
            found = any(True for _ in tree.find_data(name))
        if found:
            names.add(name)
    return names


def iter_nodes(node, parent=None):
    yield node, parent
    for field in dataclasses.fields(node):
        value = getattr(node, field.name)
        for child in value if isinstance(value, tuple) else (value,):
            if isinstance(child, ast.Node):
                yield from iter_nodes(child, node)


def iter_example_nodes(entry):
    for example in entry.examples:
        yield from iter_nodes(parse(example.query))


def get_entry(entries, name):
    entry, = (entry for entry in entries if entry.name == name)
    return entry


class ZQLRegistryTestCase(SimpleTestCase):
    maxDiff = None

    # entries

    def test_entries(self):
        entries = list(registry.get_entries())
        self.assertEqual(len(entries), len(set(map(id, entries))))
        self.assertEqual(
            len(entries), 3 + len(STAGES) + len(FUNCTIONS) + len(OPERATORS) + len(PATHS) + len(LITERALS)
        )
        for entry in entries:
            self.assertIsInstance(entry, Entry)

    def test_entry_names(self):
        for name, function in FUNCTIONS.items():
            self.assertEqual(name, function.name)
        for entries in (STAGES, OPERATORS, PATHS, LITERALS):
            self.assertEqual(len(entries), len({entry.name for entry in entries}))

    def test_same_name_twice(self):
        with self.assertRaises(ValueError) as cm:
            by_name(FUNCTIONS["now"], FUNCTIONS["now"])
        self.assertEqual(str(cm.exception), "two functions with the name now")

    def test_entries_are_read_only(self):
        with self.assertRaises(TypeError):
            FUNCTIONS["lower"] = FUNCTIONS["string"]
        with self.assertRaises(dataclasses.FrozenInstanceError):
            FUNCTIONS["string"].summary = ""
        for entries in (STAGES, OPERATORS, PATHS, LITERALS):
            self.assertIsInstance(entries, tuple)

    def test_each_entry_has_a_summary_a_syntax_and_an_example(self):
        for entry in registry.get_entries():
            with self.subTest(entry=entry.name):
                self.assertTrue(entry.name)
                self.assertTrue(entry.summary.endswith("."))
                self.assertEqual(entry.summary, entry.summary.strip())
                self.assertNotIn("\n", entry.summary)
                self.assertNotIn("`", entry.summary)
                self.assertTrue(entry.syntax)
                self.assertNotIn("\n", entry.syntax)
                self.assertGreaterEqual(len(entry.examples), 1)
                self.assertEqual(len(entry.examples), len({example.query for example in entry.examples}))
                for example in entry.examples:
                    self.assertTrue(example.description)
                    self.assertFalse(example.description.endswith((".", ":")))
                    self.assertTrue(example.query.startswith("events"))
                self.assertTrue(entry.grammar)

    # examples

    def test_the_checker_accepts_each_example(self):
        for entry in registry.get_entries():
            for example in entry.examples:
                with self.subTest(entry=entry.name, query=example.query):
                    self.assertEqual(check_text(example.query).warnings, ())

    def test_each_example_has_the_construct_of_its_entry(self):
        for entry in registry.get_entries():
            names = set()
            for example in entry.examples:
                with self.subTest(entry=entry.name, query=example.query):
                    query_names = get_grammar_names_of_query(entry, example.query)
                    self.assertTrue(query_names)
                    names.update(query_names)
            with self.subTest(entry=entry.name):
                self.assertEqual(names, set(entry.grammar))

    def test_an_example_of_a_function_calls_it(self):
        for name, function in FUNCTIONS.items():
            with self.subTest(function=name):
                parents = {type(parent) for node, parent in iter_example_nodes(function)
                           if isinstance(node, ast.Call) and node.name == name}
                self.assertTrue(parents)
                self.assertEqual(ast.Aggregation in parents, function.aggregate)
        self.assertIn(ast.Linked, {type(node) for node, _ in iter_example_nodes(LINKED)})

    # the grammar

    def test_each_node_of_a_parse_tree_has_an_entry(self):
        names = {name for entry in registry.get_entries() for name in entry.grammar if not name.isupper()}
        self.assertEqual(names, get_tree_names())

    def test_each_terminal_of_a_parse_tree_has_an_entry(self):
        names = {name for entry in registry.get_entries() for name in entry.grammar if name.isupper()}
        self.assertEqual(
            names,
            {name for name in get_terminals() if not name.startswith("_")} - PUNCTUATION
        )

    def test_each_terminal_that_a_parse_tree_drops_is_a_keyword_or_punctuation(self):
        terminals = get_terminals()
        self.assertEqual(
            {name for name, pattern in terminals.items()
             if name.startswith("_") and not KEYWORD_RE.fullmatch(pattern)},
            FILTERED_PUNCTUATION
        )
        self.assertLessEqual(PUNCTUATION, set(terminals))

    def test_each_keyword_is_in_a_syntax(self):
        keywords = get_keywords()
        self.assertLessEqual({"where", "by", "asc", "not", "null", "linked", "true"}, keywords)
        words = set()
        for entry in registry.get_entries():
            words.update(re.findall(r"[a-z]+", re.sub(r"<[^>]*>", "", entry.syntax)))
        self.assertEqual(keywords - words, set())

    def test_a_function_name_is_not_a_keyword(self):
        # a call is a name and a parenthesis, and "linked" is a keyword with a rule of its own
        self.assertEqual(get_keywords() & set(FUNCTIONS), set())
        self.assertNotIsInstance(LINKED, Function)
        self.assertEqual(LINKED.grammar, ("linked", "ENTITY_TYPE"))

    def test_each_stage_of_the_grammar_has_an_entry(self):
        stages = [str(rule.expansion[0].name) for rule in get_lark_parser().rules if rule.origin.name == "stage"]
        self.assertEqual([entry.name for entry in STAGES], stages)
        self.assertEqual([entry.name for entry in STAGES], ["where", "stats", "sort", "limit", "keep", "paths"])
        self.assertEqual(
            [entry.name for entry in STAGES],
            [stage.__name__.lower() for stage in typing.get_args(ast.Stage)]
        )
        for entry in STAGES:
            self.assertEqual(entry.grammar[0], entry.name)
            self.assertTrue(entry.syntax.startswith(entry.name))

    def test_each_operator_of_the_grammar_has_an_entry(self):
        for terminal, rule in (("COMPARISON_OPERATOR", "compare"), ("ARITHMETIC_OPERATOR", "datetime_arithmetic")):
            with self.subTest(terminal=terminal):
                self.assertEqual(
                    {entry.name for entry in OPERATORS if terminal in entry.grammar},
                    get_operators(terminal)
                )
                self.assertEqual(
                    {entry.name for entry in OPERATORS if rule in entry.grammar},
                    get_operators(terminal)
                )

    def test_the_precedence_of_an_operator_is_the_level_of_its_rule(self):
        origins = {}
        for rule in get_lark_parser().rules:
            if rule.alias:
                origins.setdefault(rule.alias, set()).add(str(rule.origin.name))
        for entry in OPERATORS:
            with self.subTest(operator=entry.name):
                rules = set()
                for tree_name in entry.grammar:
                    if not tree_name.isupper():
                        rules.update(origins[tree_name])
                self.assertEqual(rules, {PRECEDENCE_RULES[entry.precedence - 1]})
        self.assertEqual({entry.precedence for entry in OPERATORS}, set(range(1, len(PRECEDENCE_RULES) + 1)))

    # the AST

    def test_each_operator_of_the_ast_has_an_entry(self):
        for node, operators in (
            (ast.Comparison, ast.ComparisonOperator),
            (ast.StringTest, ast.StringOperator),
            (ast.DatetimeArithmetic, ast.ArithmeticOperator),
        ):
            for operator in operators:
                with self.subTest(operator=operator):
                    entry = get_entry(OPERATORS, operator.value)
                    self.assertIn(operator, {example_node.operator for example_node, _ in iter_example_nodes(entry)
                                             if isinstance(example_node, node)})

    def test_a_negated_operator_is_a_not(self):
        for name, query, test in (
            ("!=", 'events | where payload.decision != "ALLOW"',
             ast.Comparison(ast.Path("payload", (ast.Member("decision"),)), ast.ComparisonOperator.EQ,
                            ast.String("ALLOW"))),
            ("in", 'events | where machine.platform not in ("MACOS", "IOS")',
             ast.In(ast.Path("machine", (ast.Member("platform"),)), (ast.String("MACOS"), ast.String("IOS")))),
            ("contains", 'events | where request.user_agent not contains "santactl"',
             ast.StringTest(ast.Path("request", (ast.Member("user_agent"),)), ast.StringOperator.CONTAINS,
                            ast.String("santactl"))),
            ("is null", 'events | where payload.decision is not null',
             ast.NullTest(ast.Path("payload", (ast.Member("decision"),)))),
        ):
            with self.subTest(operator=name):
                self.assertIn(query, [example.query for example in get_entry(OPERATORS, name).examples])
                self.assertEqual(parse(query), ast.Query("events", (ast.Where(ast.Not(test)),)))

    def test_each_unit_of_a_duration_is_in_the_notes(self):
        self.assertEqual(
            re.findall(r"`([a-z])` for", get_entry(LITERALS, "duration").notes_md),
            [unit.value for unit in ast.DurationUnit]
        )

    # the functions

    def test_functions(self):
        self.assertEqual(
            [function.name for function in FUNCTIONS.values() if function.aggregate],
            ["count", "countDistinct", "min", "max", "avg", "sum", "latest"]
        )
        self.assertEqual(
            [function.name for function in FUNCTIONS.values() if not function.aggregate],
            ["number", "string", "datetime", "coalesce", "dateTrunc", "now", "probe"]
        )
        for name, function in FUNCTIONS.items():
            with self.subTest(function=name):
                self.assertIsInstance(function, Function)
                self.assertRegex(name, r"\A[a-z]+(?:[A-Z][a-z]+)*\Z")
                self.assertEqual(function.grammar, ("call",))

    def test_function_syntax(self):
        for name, function in FUNCTIONS.items():
            with self.subTest(function=name):
                arguments = ", ".join(f"<{parameter.name}>" for parameter in function.parameters)
                if function.variadic:
                    arguments += " [, ...]"
                self.assertEqual(function.syntax, f"{name}({arguments})")

    def test_types(self):
        self.assertEqual(VALUE_TYPES, {Type.BOOL, Type.DATETIME, Type.NUMBER, Type.STRING})
        self.assertEqual(ORDERED_TYPES, {Type.DATETIME, Type.NUMBER, Type.STRING})

    def test_parameter_defaults(self):
        parameter = Parameter("x")
        self.assertEqual(parameter.types, VALUE_TYPES)
        self.assertTrue(parameter.untyped)

    def test_function_types(self):
        for name, parameters, returns in (
            ("count", [], Type.NUMBER),
            ("countDistinct", [(VALUE_TYPES, True)], Type.NUMBER),
            ("min", [(ORDERED_TYPES, False)], None),
            ("max", [(ORDERED_TYPES, False)], None),
            ("avg", [(NUMBER_ONLY, True)], Type.NUMBER),
            ("sum", [(NUMBER_ONLY, True)], Type.NUMBER),
            ("latest", [(VALUE_TYPES, True)], None),
            ("number", [(VALUE_TYPES, True)], Type.NUMBER),
            ("string", [(VALUE_TYPES, True)], Type.STRING),
            ("datetime", [(VALUE_TYPES, True)], Type.DATETIME),
            ("coalesce", [(VALUE_TYPES, True), (VALUE_TYPES, True)], None),
            ("dateTrunc", [(frozenset((Type.DATETIME,)), False), (frozenset((Type.DURATION,)), False)], Type.DATETIME),
            ("now", [], Type.DATETIME),
            ("probe", [(NUMBER_ONLY, False)], Type.BOOL),
        ):
            with self.subTest(function=name):
                function = FUNCTIONS[name]
                self.assertEqual([(parameter.types, parameter.untyped) for parameter in function.parameters],
                                 parameters)
                self.assertEqual(function.returns, returns)
                if function.returns is None:
                    # a function without a type of its own has an argument to take its type from
                    self.assertTrue(function.parameters)
        self.assertEqual([function.name for function in FUNCTIONS.values() if function.variadic], ["coalesce"])
        self.assertEqual([function.name for function in FUNCTIONS.values() if function.enumerable], ["dateTrunc"])

    def test_needs(self):
        self.assertEqual(
            {entry.name: entry.needs for entry in registry.get_entries() if entry.needs},
            {"latest": {Capability.TIME}, "linked": {Capability.LINKED_OBJECTS}, "probe": {Capability.PROBE_MATCHES}},
        )
        self.assertEqual(set(CAPABILITY_NAMES), set(Capability))

    # the operators

    def test_operators(self):
        self.assertEqual(
            [entry.name for entry in OPERATORS],
            ["==", "!=", "<", "<=", ">", ">=", "in", "contains", "startswith", "endswith",
             "is null", "not", "and", "or", "+", "-"]
        )
        for entry in OPERATORS:
            with self.subTest(operator=entry.name):
                self.assertIsInstance(entry, Operator)
                name = entry.name
                self.assertIn(f" {name} " if name != "not" else "not ", f" {entry.syntax.replace('[not] ', '')} ")

    def test_the_operators_that_order(self):
        for entry in OPERATORS:
            with self.subTest(operator=entry.name):
                self.assertEqual(
                    "It orders datetimes, numbers and strings, and not booleans." in entry.notes_md,
                    entry.name in ("<", "<=", ">", ">=")
                )

    def test_the_word_operators_compare_exactly(self):
        for name in ("in", "contains", "startswith", "endswith"):
            with self.subTest(operator=name):
                entry = get_entry(OPERATORS, name)
                self.assertIn("It compares exactly, case included, as `==` does.", entry.notes_md)
                self.assertIn("[not]", entry.syntax)
                self.assertIn(f"`x not {name} ", entry.notes_md)

    # the literals

    def test_each_datetime_of_the_notes_is_one(self):
        entry = get_entry(LITERALS, "datetime")
        datetimes = re.findall(r'`"([^"`]+)"`', entry.notes_md)
        self.assertEqual(len(datetimes), 9)
        for text in datetimes:
            with self.subTest(datetime=text):
                self.assertIsNotNone(read_datetime(text))
        # the last one is the last second
        self.assertEqual(datetimes[-1], "2262-04-11T23:47:16Z")
        self.assertIsNone(read_datetime("2262-04-11T23:47:17Z"))
        for node, _ in iter_example_nodes(entry):
            if isinstance(node, ast.String):
                with self.subTest(datetime=node.value):
                    self.assertIsNotNone(read_datetime(node.value))
