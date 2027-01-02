import copy
import pickle
from django.test import SimpleTestCase
from zentral.core.zql.checker import check
from zentral.core.zql.errors import (ZQLCheckError, ZQLError, ZQLQueryTooExpensive, ZQLStoreBusy, ZQLStoreError,
                                     ZQLStoreUnreachable, ZQLSyntaxError)
from zentral.core.zql.parser import parse


class ZQLErrorsTestCase(SimpleTestCase):
    def assert_same_error(self, error, other):
        self.assertIsNot(other, error)
        self.assertIs(type(other), type(error))
        self.assertEqual(str(other), str(error))
        self.assertEqual(other.args, error.args)
        self.assertEqual((other.message, other.line, other.column, other.offset),
                         (error.message, error.line, error.column, error.offset))

    def test_syntax_error(self):
        error = ZQLSyntaxError("unexpected '<'", 1, 22, 21)
        self.assertIsInstance(error, ZQLError)
        self.assertEqual(str(error), "unexpected '<' at line 1, column 22")
        self.assertEqual(error.args, ("unexpected '<' at line 1, column 22",))
        self.assertEqual((error.message, error.line, error.column, error.offset), ("unexpected '<'", 1, 22, 21))

    def test_syntax_error_pickle(self):
        # the test runner pickles the error of a test that fails in another process
        error = ZQLSyntaxError("unexpected '<'", 1, 22, 21)
        for protocol in range(pickle.HIGHEST_PROTOCOL + 1):
            with self.subTest(protocol=protocol):
                self.assert_same_error(error, pickle.loads(pickle.dumps(error, protocol)))

    def test_syntax_error_copy(self):
        error = ZQLSyntaxError("unexpected end of query", 2, 13, 19)
        self.assert_same_error(error, copy.copy(error))
        self.assert_same_error(error, copy.deepcopy(error))

    def test_syntax_error_of_the_parser(self):
        # the test runner pickles an error with its context, and the error of lark cannot be pickled
        for query in (
            "events | where a < b < c",
            "events |",
            'events | where a == "\\q"',
            "events | where " + 40 * "not " + "a",
            "events | limit 0",
            "events | where a == 18446744073709551616",
            "events | where a > now() - 9223372037s",
        ):
            with self.subTest(query=query):
                with self.assertRaises(ZQLSyntaxError) as cm:
                    parse(query)
                self.assertIsNone(cm.exception.__context__)
                self.assertIsNone(cm.exception.__cause__)
                self.assert_same_error(cm.exception, pickle.loads(pickle.dumps(cm.exception)))

    def test_syntax_error_pickle_keeps_the_notes(self):
        error = ZQLSyntaxError("unexpected '<'", 1, 22, 21)
        error.add_note("a note")
        other = pickle.loads(pickle.dumps(error))
        self.assert_same_error(error, other)
        self.assertEqual(other.__notes__, ["a note"])

    def test_syntax_error_subclass_pickle(self):
        class OtherSyntaxError(ZQLSyntaxError):
            pass

        error = OtherSyntaxError("unexpected '<'", 1, 22, 21)
        self.assertIs(type(copy.copy(error)), OtherSyntaxError)

    def test_error_pickle(self):
        error = pickle.loads(pickle.dumps(ZQLError("a message")))
        self.assertIs(type(error), ZQLError)
        self.assertEqual(error.args, ("a message",))

    def test_check_error(self):
        error = ZQLCheckError('Unknown source "event".')
        self.assertIsInstance(error, ZQLError)
        self.assertNotIsInstance(error, ZQLSyntaxError)
        self.assertEqual(str(error), 'Unknown source "event".')

    def test_check_error_of_the_checker(self):
        for query in (
            "event | limit 1",
            "events | where datetrunc(a, 1d) > now()",
        ):
            with self.subTest(query=query):
                with self.assertRaises(ZQLCheckError) as cm:
                    check(parse(query))
                self.assertIsNone(cm.exception.__context__)
                self.assertIsNone(cm.exception.__cause__)
                for error in (pickle.loads(pickle.dumps(cm.exception)), copy.deepcopy(cm.exception)):
                    self.assertIs(type(error), ZQLCheckError)
                    self.assertEqual(error.args, cm.exception.args)

    def test_store_errors(self):
        for error, message in (
            (ZQLQueryTooExpensive(), "the query asks for more than the store allows"),
            (ZQLQueryTooExpensive("rows_scanned"), "the query asks for more than the store allows: rows_scanned"),
            (ZQLStoreBusy(), "too many queries run at the same time"),
            (ZQLStoreUnreachable(), "the store does not answer"),
        ):
            error.add_note("a note")
            for other in (error, pickle.loads(pickle.dumps(error)), copy.copy(error), copy.deepcopy(error)):
                with self.subTest(message=message):
                    self.assertIs(type(other), type(error))
                    self.assertIsInstance(other, ZQLStoreError)
                    self.assertIsInstance(other, ZQLError)
                    self.assertEqual(str(other), message)
                    self.assertEqual(other.__notes__, ["a note"])
        self.assertIsNone(ZQLQueryTooExpensive().dimension)
        self.assertEqual(copy.copy(ZQLQueryTooExpensive("rows_scanned")).dimension, "rows_scanned")
