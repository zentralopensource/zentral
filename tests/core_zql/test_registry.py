import re
from django.test import SimpleTestCase
from zentral.core.zql.parser import get_lark_parser
from zentral.core.zql.registry import (FUNCTIONS, ORDERED_TYPES, VALUE_TYPES, Capability, Function, Parameter, Type,
                                       by_name)


class ZQLRegistryTestCase(SimpleTestCase):
    def test_functions(self):
        self.assertEqual(
            sorted(function.name for function in FUNCTIONS.values() if not function.aggregate),
            ["coalesce", "dateTrunc", "datetime", "now", "number", "probe", "string"],
        )

    def test_aggregates(self):
        self.assertEqual(
            sorted(function.name for function in FUNCTIONS.values() if function.aggregate),
            ["avg", "count", "countDistinct", "latest", "max", "min", "sum"],
        )

    def test_names(self):
        for name, function in FUNCTIONS.items():
            with self.subTest(function=name):
                self.assertEqual(function.name, name)
                self.assertRegex(name, r"\A[a-z]+(?:[A-Z][a-z]+)*\Z")

    def test_a_name_is_not_a_keyword(self):
        # a call is a NAME and a parenthesis, and "linked" is a keyword with a rule of its own
        keywords = set()
        for terminal in get_lark_parser().terminals:
            match = re.fullmatch(r"([a-z]+)\(\?!.*\)", terminal.pattern.value)
            if match:
                keywords.add(match[1])
        self.assertIn("linked", keywords)
        self.assertIn("where", keywords)
        self.assertEqual(keywords & set(FUNCTIONS), set())

    def test_same_name_twice(self):
        function = Function(name="f", returns=Type.NUMBER)
        with self.assertRaises(ValueError) as cm:
            by_name(function, function)
        self.assertEqual(str(cm.exception), "two functions with the name f")

    def test_functions_are_read_only(self):
        with self.assertRaises(TypeError):
            FUNCTIONS["f"] = Function(name="f", returns=Type.NUMBER)

    def test_types(self):
        self.assertEqual(VALUE_TYPES, {Type.BOOL, Type.DATETIME, Type.NUMBER, Type.STRING})
        self.assertEqual(ORDERED_TYPES, {Type.DATETIME, Type.NUMBER, Type.STRING})

    def test_parameter_defaults(self):
        parameter = Parameter("x")
        self.assertEqual(parameter.types, VALUE_TYPES)
        self.assertTrue(parameter.untyped)

    def test_parameters(self):
        for function in FUNCTIONS.values():
            with self.subTest(function=function.name):
                names = [parameter.name for parameter in function.parameters]
                self.assertEqual(len(set(names)), len(names))
                for parameter in function.parameters:
                    self.assertTrue(parameter.types)
                    self.assertLessEqual(parameter.types, frozenset(Type))
                if function.variadic:
                    self.assertTrue(function.parameters)

    def test_type_of_the_arguments(self):
        # a function without a type of its own has an argument to take its type from
        for function in FUNCTIONS.values():
            if function.returns is None:
                with self.subTest(function=function.name):
                    self.assertTrue(function.parameters)
        self.assertEqual(sorted(f.name for f in FUNCTIONS.values() if f.returns is None),
                         ["coalesce", "latest", "max", "min"])

    def test_needs(self):
        self.assertEqual(
            {function.name: function.needs for function in FUNCTIONS.values() if function.needs},
            {"probe": {Capability.PROBE_MATCHES}, "latest": {Capability.TIME}},
        )

    def test_enumerable(self):
        self.assertEqual([f.name for f in FUNCTIONS.values() if f.enumerable], ["dateTrunc"])

    def test_a_duration_is_the_unit_of_date_trunc_only(self):
        self.assertEqual(
            [(function.name, parameter.name)
             for function in FUNCTIONS.values() for parameter in function.parameters
             if Type.DURATION in parameter.types],
            [("dateTrunc", "unit")],
        )
