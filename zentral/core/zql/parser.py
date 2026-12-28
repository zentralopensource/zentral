from decimal import Decimal
from functools import cache
import json
import math
import os.path
import re

from lark import Lark, Token, Transformer, Tree, v_args
from lark.exceptions import UnexpectedCharacters, UnexpectedInput, VisitError

from . import ast
from .errors import ZQLSyntaxError


GRAMMAR_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "grammar.lark")

KEY_ESCAPE_RE = re.compile(r'\\.|"')
KEY_ESCAPES = {"\\`": "`", '"': '\\"'}
# IDENTIFIER and the word of MEMBER_KEY in the grammar: the keys that a query writes without backticks
FIRST_KEY_RE = re.compile(r"(?!(?:not|true|false|null|linked)\Z)[A-Za-z_][A-Za-z0-9_]*")
MEMBER_KEY_RE = re.compile(r"[A-Za-z0-9_]+")
QUOTED_KEY_RE = re.compile(r"\\.|`")
QUOTED_KEY_SPELLINGS = {'\\"': '"', "`": "\\`"}

# Some queries take a time and a memory that grow much faster than their length, in the parser and in what reads the
# syntax tree. This limit bounds them all, and it leaves room for a list of thousands of values.
MAX_LENGTH = 64 * 1024
MAX_DEPTH = 32
CHAIN_RULES = frozenset(("and_", "or_"))
# the rules of a negated operator, which give a Not and the node of the test
NEGATED_RULES = frozenset(("not_in", "not_contains", "not_startswith", "not_endswith", "is_not_null"))
NOT_EQUAL = "!="
# the rules of the grammar that give no node of the AST, and the terminals that give one
RULES_WITHOUT_NODE = frozenset(("start", "source", "condition", "alias", "group_by", "sort_order", "list"))
TERMINALS_WITH_NODE = frozenset(("STRING", "NUMBER", "DURATION", "ENTITY_TYPE"))

# An event store holds an integer as a signed or an unsigned 64-bit integer, a number with a fraction as a 64-bit
# float, and a datetime as a count of nanoseconds in a signed 64-bit integer. Outside these ranges, ClickHouse
# rounds an integer to a float, or makes it wrap, and it makes a datetime wrap: a wrong answer, and no error.
MIN_INT64 = -2**63
MAX_INT64 = 2**63 - 1
MAX_UINT64 = 2**64 - 1
MAX_DURATION_SECONDS = MAX_INT64 // 10**9
MAX_INTEGER_LENGTH = len(str(MIN_INT64))


def token_error(message, token):
    return ZQLSyntaxError(message, token.line, token.column, token.start_pos)


def offset_error(message, text, offset):
    return ZQLSyntaxError(message, text.count("\n", 0, offset) + 1, offset - text.rfind("\n", 0, offset), offset)


def get_integer(text, minimum, maximum):
    # int() raises a ValueError for more than 4300 digits, and no integer in range has more than 20 characters
    if len(text) <= MAX_INTEGER_LENGTH:
        value = int(text)
        if minimum <= value <= maximum:
            return value
    return None


def decode_integer(token, minimum, maximum):
    value = get_integer(token, minimum, maximum)
    if value is None:
        if token.startswith("-"):
            raise token_error(f"integer smaller than {minimum}", token)
        raise token_error(f"integer larger than {maximum}", token)
    return value


def decode_number(token):
    if "." not in token:
        return decode_integer(token, MIN_INT64, MAX_UINT64)
    value = Decimal(token)
    if not math.isfinite(float(value)):
        raise token_error("number out of the range of a 64-bit float", token)
    return value


def decode_duration(token):
    unit = ast.DurationUnit(token[-1])
    amount = get_integer(token[:-1], 0, MAX_DURATION_SECONDS // unit.seconds)
    if amount is None:
        raise token_error(f"duration longer than {MAX_DURATION_SECONDS} seconds", token)
    return ast.Duration(amount, unit)


def decode_string(token):
    # the grammar accepts a JSON string, and only one
    return json.loads(token)


def decode_key(token):
    if not token.startswith("`"):
        return str(token)
    # in backticks, the escapes are those of a string, and \` for a backtick
    string = KEY_ESCAPE_RE.sub(lambda m: KEY_ESCAPES.get(m[0], m[0]), token[1:-1])
    return decode_string(token.update(value=f'"{string}"'))


def encode_key(key, first=True):
    # the inverse of decode_key: the key as a query writes it, at the start of a path or after a dot
    if (FIRST_KEY_RE if first else MEMBER_KEY_RE).fullmatch(key):
        return key
    if "." in key:
        raise ValueError("a key with a dot has no spelling: a dot is always a separator")
    try:
        key.encode("utf-8")
    except UnicodeEncodeError:
        raise ValueError("a key with a surrogate without its pair has no spelling") from None
    string = json.dumps(key, ensure_ascii=False)[1:-1]
    return "`{}`".format(QUOTED_KEY_RE.sub(lambda m: QUOTED_KEY_SPELLINGS.get(m[0], m[0]), string))


def encode_path(keys):
    return ".".join(encode_key(key, first=i == 0) for i, key in enumerate(keys))


@v_args(inline=True)
class ASTBuilder(Transformer):

    # terminals

    def NAME(self, token):
        return str(token)

    IDENTIFIER = NAME

    def QUOTED_KEY(self, token):
        return decode_key(token)

    MEMBER_KEY = QUOTED_KEY

    def INDEX(self, token):
        return decode_integer(token, 0, MAX_INT64)

    def NUMBER(self, token):
        return ast.Number(decode_number(token))

    def DURATION(self, token):
        return decode_duration(token)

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

    def limit(self, token):
        count = decode_integer(token, 0, MAX_INT64)
        if not count:
            # no row, where a caller reads "no event": "limit 1" answers "is there one", and "stats count()" counts
            raise token_error("limit under 1", token)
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
        return ast.Linked(
            target,
            tuple(ast.Number(decode_integer(arg, 0, MAX_INT64)) if isinstance(arg, Token) else arg for arg in args)
        )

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
    return Lark.open(GRAMMAR_PATH, parser="lalr", propagate_positions=True)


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


def prepare_tree(tree):
    # The transformer and the walks of the AST are recursive. This walk is not, and it runs first.
    # A chain of "and" or of "or" is a tree as deep as the chain is long. The walk comes from the top,
    # so the first node of a chain takes the operands of the whole chain, and a chain is one level.
    # The depth is the depth of the AST, and the query is the first level.
    stack = [(tree, 0)]
    while stack:
        node, depth = stack.pop()
        if isinstance(node, Tree):
            if node.data in CHAIN_RULES:
                flatten_chain(node)
            if node.data not in RULES_WITHOUT_NODE:
                depth += 1
            if node.data in NEGATED_RULES or node.data == "compare" and node.children[1] == NOT_EQUAL:
                depth += 1
            position, children = node.meta, node.children
        else:
            if node.type in TERMINALS_WITH_NODE:
                depth += 1
            position, children = node, ()
        if depth > MAX_DEPTH:
            raise ZQLSyntaxError(
                f"nested deeper than {MAX_DEPTH} levels",
                position.line, position.column, position.start_pos
            )
        # the first child is the next one, so the error is at the first place in the text
        stack.extend((child, depth) for child in reversed(children))


def build_syntax_error(text, error):
    if isinstance(error, UnexpectedCharacters):
        found = error.char
    else:
        found = error.token
    if not found:
        # lark gives the position of the last token for the end of the text
        return offset_error("unexpected end of query", text, len(text))
    return ZQLSyntaxError(f"unexpected {str(found)!r}", error.line, error.column, error.pos_in_stream)


def parse(text):
    if len(text) > MAX_LENGTH:
        raise offset_error(f"longer than {MAX_LENGTH} characters", text, MAX_LENGTH)
    try:
        tree = get_lark_parser().parse(text)
        prepare_tree(tree)
        return ASTBuilder().transform(tree)
    except UnexpectedInput as e:
        error = build_syntax_error(text, e)
    except VisitError as e:
        error = e.orig_exc
    # An error raised in an except block has the error of lark as its context. That error holds the state
    # of the parser, and it cannot be pickled. So the error is raised here, and it has no context.
    raise error
