from . import registry
from .parser import GRAMMAR_PATH


# the page of the documentation is the reference, after the front matter of the documentation site
FRONT_MATTER = "---\ntitle: ZQL reference\nweight: 320\n---\n\n"

PREAMBLE_MD = """\
ZQL is the Zentral query language for events. This page is the reference of the language: its stages, \
aggregates, functions, operators, paths and literals, each one with its syntax and its examples, and then its \
grammar. The page is generated from the registry of the language, `zentral/core/zql/registry.py`, and from the \
grammar file. The tests of Zentral parse and check each example.

No Zentral endpoint runs ZQL queries yet.

Three rules carry the language:

1. A query is a source, then stages. A stage takes rows and gives rows.
2. A path selects zero, one or many values of a row.
3. A test holds when it holds for at least one of the values that its path selects. `where` introduces a test \
in three places: as a stage, for the rows; after an aggregate, for the rows that this aggregate reads; and in \
the brackets of a path, for the elements of an array.

The names are case-sensitive. The stages and the word operators are lowercase, and the functions are in camel \
case: `dateTrunc`, `countDistinct`. A keyword stops at the end of the word: `limit10` is an error.

Spaces, tabs and line breaks separate the words. A path is the exception: it has no space. A comment starts \
with `//` and stops at the end of the line.

In a syntax line, a name in angle brackets stands for what you write, a part in square brackets is optional, \
`[, ...]` says that you can write more of them, separated by commas, and a vertical bar separates the parts of \
a choice. In the syntax of a query, the vertical bar is a character that you write, and so are the square \
brackets in the syntax of a path."""

TYPES_MD = """\
A value is a bool, a datetime, a number or a string. A key that the source declares has a type: `created_at` is \
a datetime, and `type` is a string. A path under a key that the source leaves open has none: each type of event \
fills the payload as it wants, so `payload.count` has no type.

A test compares two values of one type: `type == 5` is an error. It reads a value without a type as the \
literal beside it: `payload.count > 5` reads a number, and `payload.decision == "ALLOW"` reads a string. Where \
no literal says it, `number()`, `string()`, `bool()` or `datetime()` says how to read the value: in a test of two \
paths, as in `number(payload.received) > number(payload.processed)`, in a `sort` key, in `min()` and \
`max()`, and beside a value with a type in `coalesce()`.

A row after `stats` has columns, and a column has the type of what it was computed from. A group key without \
a type is a string, and strings do not have the order of numbers: `"99"` comes after `"1000"`. To order the groups, \
or to read the key as a number, as a bool or as a datetime, the `by` says how to read it, as in \
`by number(payload.count) as n`. After the `stats`, it is too late: `number(payload.count)` is an error, and so is \
`datetime(payload.count)`."""

STAGES_MD = "A stage takes the rows that the stage before it gives. The first stage takes the rows of the source."

AGGREGATES_MD = (
    "An aggregate is in a `stats` stage, and nowhere else. An aggregate with an argument reads the values that "
    "the argument selects: a row where it selects no value takes no part."
)

FUNCTIONS_MD = "A function gives a value for each row, and it can be where a value can be."

PRECEDENCE_MD = (
    "Level 1 binds the tightest, and parentheses group. `and`, `or`, `+` and `-` are left-associative: "
    "`now() - 7d + 1h` is `(now() - 7d) + 1h`. The levels 2, 3 and 4 do not chain: `a < b < c` is a syntax "
    "error. `not` before `in`, `contains`, `startswith` or `endswith` is one operator, at the level of the "
    "operator. `is null` binds looser than a comparison: `a == b is null` is `(a == b) is null`."
)

PATHS_MD = (
    "A path selects zero, one or many values of a row. Without `[]`, it selects one value, or none when the "
    "row does not have the key."
)

LITERALS_MD = "A literal is a value that the query writes."

GRAMMAR_MD = (
    "The grammar is the file `zentral/core/zql/grammar.lark`. It is a Lark grammar, and Zentral parses with "
    "this file."
)


def fence(text, language="text"):
    return f"```{language}\n{text}\n```"


def code_heading(entry):
    return f"`{entry.name}`"


def call_heading(entry):
    if entry is registry.AGGREGATE_WHERE:
        return "`where` after an aggregate"
    return f"`{entry.name}()`"


def word_heading(entry):
    if entry.name.isalpha():
        return f"{entry.name.capitalize()}s"
    return code_heading(entry)


def iter_entry_blocks(entry):
    yield entry.summary
    yield fence(entry.syntax)
    if entry.needs:
        needs = " and ".join(registry.CAPABILITY_NAMES[capability] for capability in sorted(entry.needs))
        yield f"It needs a row that has {needs}, so it is not available after `stats` or `paths`."
    if entry.notes_md:
        yield entry.notes_md
    for example in entry.examples:
        yield f"{example.description}:"
        yield fence(example.query)


def render_table(header, rows):
    lines = [f"| {' | '.join(header)} |", f"|{' --- |' * len(header)}"]
    lines.extend(f"| {' | '.join(row)} |" for row in rows)
    return "\n".join(lines)


def render_precedence():
    levels = {}
    for operator in registry.OPERATORS:
        levels.setdefault(operator.precedence, []).append(code_heading(operator))
    return render_table(("Level", "Operators"), ((str(level), " ".join(levels[level])) for level in sorted(levels)))


def get_sections():
    # the title, the name of an entry in the table of the section, the introduction, the entries, their heading
    aggregates = tuple(function for function in registry.FUNCTIONS.values() if function.aggregate)
    functions = tuple(function for function in registry.FUNCTIONS.values() if not function.aggregate)
    return (
        ("Queries", None, (), (registry.QUERY,), None),
        ("Types", None, (TYPES_MD,), (), None),
        ("Stages", "Stage", (STAGES_MD,), registry.STAGES, code_heading),
        ("Aggregates", "Aggregate", (AGGREGATES_MD,), (*aggregates, registry.AGGREGATE_WHERE), call_heading),
        ("Functions", "Function", (FUNCTIONS_MD,), (*functions, registry.LINKED), call_heading),
        ("Operators", "Operator", (), registry.OPERATORS, code_heading),
        ("Precedence", None, (render_precedence(), PRECEDENCE_MD), (), None),
        ("Paths", "Path", (PATHS_MD,), registry.PATHS, word_heading),
        ("Literals", "Literal", (LITERALS_MD,), registry.LITERALS, word_heading),
    )


def iter_blocks():
    yield PREAMBLE_MD
    for title, label, introduction, entries, heading in get_sections():
        yield f"## {title}"
        yield from introduction
        if label:
            yield render_table((label, "Summary"), ((heading(entry), entry.summary) for entry in entries))
        for entry in entries:
            if heading:
                yield f"### {heading(entry)}"
            yield from iter_entry_blocks(entry)
    yield "## Grammar"
    yield GRAMMAR_MD
    with open(GRAMMAR_PATH, "r", encoding="utf-8") as f:
        yield fence(f.read().rstrip("\n"), "lark")


def render_reference():
    return "\n\n".join(iter_blocks()) + "\n"


def render_docs_page():
    return FRONT_MATTER + render_reference()
