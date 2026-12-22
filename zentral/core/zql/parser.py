from decimal import Decimal
from functools import cache
import json
import os.path
import re

from lark import Lark, Transformer, Tree, v_args
from lark.exceptions import UnexpectedCharacters, UnexpectedInput, VisitError

from . import ast
from .errors import ZQLSyntaxError


GRAMMAR_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "grammar.lark")

KEY_ESCAPE_RE = re.compile(r'\\.|"')
KEY_ESCAPES = {"\\`": "`", '"': '\\"'}

CHAIN_RULES = frozenset(("and_", "or_"))
NOT_EQUAL = "!="


def decode_string(token):
    # the grammar accepts a JSON string, and only one
    return json.loads(token)


def decode_key(token):
    if not token.startswith("`"):
        return str(token)
    # in backticks, the escapes are those of a string, and \` for a backtick
    string = KEY_ESCAPE_RE.sub(lambda m: KEY_ESCAPES.get(m[0], m[0]), token[1:-1])
    return decode_string(token.update(value=f'"{string}"'))


@v_args(inline=True)
class ASTBuilder(Transformer):

    # terminals

    def NAME(self, token):
        return str(token)

    IDENTIFIER = NAME

    def QUOTED_KEY(self, token):
        return decode_key(token)

    MEMBER_KEY = QUOTED_KEY

    def INT(self, token):
        return int(token)

    INDEX = INT

    def NUMBER(self, token):
        return ast.Number(Decimal(token) if "." in token else int(token))

    def DURATION(self, token):
        return ast.Duration(int(token[:-1]), ast.DurationUnit(token[-1]))

    def STRING(self, token):
        return ast.String(decode_string(token))

    def ENTITY_TYPE(self, token):
        return ast.EntityType(str(token))

    def COMPARISON_OPERATOR(self, token):
        return str(token)

    def ARITHMETIC_OPERATOR(self, token):
        return ast.ArithmeticOperator(token)

    # query and stages

    def start(self, query):
        return query

    def query(self, source, *stages):
        return ast.Query(source, stages)

    def source(self, name):
        return name

    def where(self, test):
        return ast.Where(test)

    def stats(self, *aggregations):
        by = ()
        if isinstance(aggregations[-1], tuple):
            *aggregations, by = aggregations
        return ast.Stats(tuple(aggregations), by)

    def aggregation(self, call, *test):
        # an alias is a str, and a test is a node
        alias = None
        if test and isinstance(test[-1], str):
            *test, alias = test
        return ast.Aggregation(call, *test, alias=alias)

    def condition(self, test):
        return test

    def paths(self, by=()):
        return ast.Paths(by)

    def group_by(self, *keys):
        return keys

    def group_key(self, expr, alias=None):
        return ast.GroupKey(expr, alias)

    def alias(self, name):
        return name

    def sort(self, *keys):
        return ast.Sort(keys)

    def sort_key(self, expr, descending=False):
        return ast.SortKey(expr, descending)

    def sort_order(self, token):
        return token.type == "DESC"

    def limit(self, count):
        return ast.Limit(count)

    def keep(self, *keys):
        return ast.Keep(keys)

    # expressions

    def or_(self, *operands):
        return ast.Or(operands)

    def and_(self, *operands):
        return ast.And(operands)

    def not_(self, operand):
        return ast.Not(operand)

    def is_null(self, operand):
        return ast.NullTest(operand)

    def is_not_null(self, operand):
        return ast.Not(ast.NullTest(operand))

    def compare(self, left, operator, right):
        if operator == NOT_EQUAL:
            return ast.Not(ast.Comparison(left, ast.ComparisonOperator.EQ, right))
        return ast.Comparison(left, ast.ComparisonOperator(operator), right)

    def in_(self, left, items):
        return ast.In(left, items)

    def not_in(self, left, items):
        return ast.Not(ast.In(left, items))

    def contains(self, left, right):
        return ast.StringTest(left, ast.StringOperator.CONTAINS, right)

    def not_contains(self, left, right):
        return ast.Not(ast.StringTest(left, ast.StringOperator.CONTAINS, right))

    def startswith(self, left, right):
        return ast.StringTest(left, ast.StringOperator.STARTSWITH, right)

    def not_startswith(self, left, right):
        return ast.Not(ast.StringTest(left, ast.StringOperator.STARTSWITH, right))

    def endswith(self, left, right):
        return ast.StringTest(left, ast.StringOperator.ENDSWITH, right)

    def not_endswith(self, left, right):
        return ast.Not(ast.StringTest(left, ast.StringOperator.ENDSWITH, right))

    def datetime_arithmetic(self, left, operator, duration):
        return ast.DatetimeArithmetic(left, operator, duration)

    def call(self, name, *args):
        return ast.Call(name, args)

    def linked(self, target, *args):
        return ast.Linked(target, tuple(ast.Number(arg) if isinstance(arg, int) else arg for arg in args))

    def path(self, root, *segments):
        return ast.Path(root, segments)

    def member(self, key):
        return ast.Member(key)

    def index(self, index):
        return ast.Index(index)

    def flatten(self):
        return ast.Flatten()

    def filter(self, test):
        return ast.Filter(test)

    def list(self, *items):
        return items

    def boolean(self, token):
        return ast.Boolean(token.type == "TRUE")


@cache
def get_lark_parser():
    return Lark.open(GRAMMAR_PATH, parser="lalr")


def flatten_chain(tree):
    operands = []
    stack = [tree]
    while stack:
        node = stack.pop()
        if isinstance(node, Tree) and node.data == tree.data:
            stack.extend(reversed(node.children))
        else:
            operands.append(node)
    tree.children = operands


def flatten_chains(tree):
    # The transformer is recursive, and a chain of "and" or of "or" is a tree as deep as the chain is long.
    # The subtrees come from the top, so the first node of a chain takes the operands of the whole chain.
    for subtree in tree.iter_subtrees_topdown():
        if subtree.data in CHAIN_RULES:
            flatten_chain(subtree)


def build_syntax_error(text, error):
    if isinstance(error, UnexpectedCharacters):
        found = error.char
    else:
        found = error.token
    if not found:
        # lark gives the position of the last token for the end of the text
        offset = len(text)
        return ZQLSyntaxError("unexpected end of query", text.count("\n") + 1, offset - text.rfind("\n"), offset)
    return ZQLSyntaxError(f"unexpected {str(found)!r}", error.line, error.column, error.pos_in_stream)


def parse(text):
    try:
        tree = get_lark_parser().parse(text)
        flatten_chains(tree)
        return ASTBuilder().transform(tree)
    except UnexpectedInput as e:
        error = build_syntax_error(text, e)
    except VisitError as e:
        error = e.orig_exc
    # An error raised in an except block has the error of lark as its context. That error holds the state
    # of the parser, and it cannot be pickled. So the error is raised here, and it has no context.
    raise error
