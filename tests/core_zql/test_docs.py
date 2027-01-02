import os
import re
from unittest import skipUnless
from django.test import SimpleTestCase
from zentral.core.zql import docs, registry
from zentral.core.zql.errors import ZQLCheckError
from zentral.core.zql.parser import GRAMMAR_PATH
from .utils import check_text


DOCS_DIR = os.path.join(os.path.dirname(__file__), "..", "..", "docs")
DOCS_PAGE_PATH = os.path.join(DOCS_DIR, "content", "development", "zql-reference.md")
FENCE_RE = re.compile(r"^```([a-z]*)\n(.*?)\n```$", re.MULTILINE | re.DOTALL)
CODE_RE = re.compile(r"(`+).+?\1")


def get_headings(reference, level):
    return re.findall(rf"^{'#' * level} (.+)$", reference, re.MULTILINE)


def get_section(reference, heading):
    # the text of a section, up to the next heading of the same level or of a level above
    level = len(heading) - len(heading.lstrip("#"))
    start = reference.index(f"\n{heading}\n") + 1
    end = re.compile(rf"^#{{1,{level}}} ", re.MULTILINE).search(reference, start + len(heading))
    return reference[start:end.start() if end else len(reference)]


class ZQLDocsTestCase(SimpleTestCase):
    maxDiff = None

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.reference = docs.render_reference()

    # the document

    def test_reference_is_the_same_each_time(self):
        self.assertEqual(docs.render_reference(), self.reference)

    def test_reference_starts_with_the_preamble(self):
        self.assertTrue(self.reference.startswith(docs.PREAMBLE_MD + "\n\n## Queries\n\n"))
        self.assertTrue(self.reference.endswith("```\n"))
        self.assertNotIn("\n\n\n", self.reference)

    def test_reference_sections(self):
        self.assertEqual(
            get_headings(self.reference, 2),
            ["Queries", "Types", "Stages", "Aggregates", "Functions", "Operators", "Precedence", "Paths",
             "Literals", "Grammar"]
        )
        self.assertEqual(get_headings(self.reference, 1), [])

    def test_reference_headings(self):
        headings = get_headings(self.reference, 3)
        self.assertEqual(len(headings), len(set(headings)))
        self.assertEqual(len(headings), len(list(registry.get_entries())) - 1)
        for section, expected_headings in (
            ("Stages", ["`where`", "`stats`", "`sort`", "`limit`", "`keep`", "`paths`"]),
            ("Aggregates", ["`count()`", "`countDistinct()`", "`min()`", "`max()`", "`avg()`", "`sum()`",
                            "`latest()`", "`where` after an aggregate"]),
            ("Functions", ["`number()`", "`string()`", "`bool()`", "`datetime()`", "`coalesce()`", "`dateTrunc()`",
                           "`now()`", "`probe()`", "`linked()`"]),
            ("Operators", ["`==`", "`!=`", "`<`", "`<=`", "`>`", "`>=`", "`in`", "`contains`", "`startswith`",
                           "`endswith`", "`is null`", "`not`", "`and`", "`or`", "`+`", "`-`"]),
            ("Paths", ["Keys", "`[<index>]`", "`[]`", "`[where <test>]`"]),
            ("Literals", ["Strings", "Datetimes", "Numbers", "Booleans", "Durations", "Lists"]),
        ):
            with self.subTest(section=section):
                self.assertEqual(get_headings(get_section(self.reference, f"## {section}"), 3), expected_headings)

    def test_reference_has_no_html(self):
        # the documentation site drops raw HTML, and its build stops on it
        text = CODE_RE.sub("", FENCE_RE.sub("", self.reference))
        self.assertNotIn("`", text)
        self.assertNotIn("<", text)
        self.assertNotIn(">", text)

    def test_reference_code_blocks(self):
        blocks = FENCE_RE.findall(self.reference)
        self.assertEqual(len(re.findall(r"^```", self.reference, re.MULTILINE)), 2 * len(blocks))
        self.assertEqual({language for language, _ in blocks}, {"text", "lark"})
        for _, text in blocks:
            self.assertNotIn("```", text)

    # the entries

    def test_reference_has_each_entry(self):
        for title, _, _, entries, heading in docs.get_sections():
            for entry in entries:
                with self.subTest(section=title, entry=entry.name):
                    section = get_section(self.reference, f"### {heading(entry)}" if heading else f"## {title}")
                    blocks = section.split("\n\n")
                    self.assertEqual(blocks[1:3], [entry.summary, f"```text\n{entry.syntax}\n```"])
                    for example in entry.examples:
                        self.assertIn(f"\n\n{example.description}:\n\n```text\n{example.query}\n```\n", section)
                    if entry.notes_md:
                        self.assertIn(f"\n\n{entry.notes_md}\n\n", section)

    def test_each_query_of_the_reference_is_an_example_that_the_checker_accepts(self):
        syntaxes = {entry.syntax for entry in registry.get_entries()}
        queries = [text for language, text in FENCE_RE.findall(self.reference)
                   if language == "text" and text not in syntaxes]
        self.assertEqual(
            queries,
            [example.query for _, _, _, entries, _ in docs.get_sections()
             for entry in entries for example in entry.examples]
        )
        for query in queries:
            with self.subTest(query=query):
                self.assertEqual(check_text(query).warnings, ())

    def test_reference_tables(self):
        for title, label, _, entries, heading in docs.get_sections():
            if not label:
                continue
            with self.subTest(section=title):
                table = "\n".join((
                    f"| {label} | Summary |",
                    "| --- | --- |",
                    *(f"| {heading(entry)} | {entry.summary} |" for entry in entries)
                ))
                self.assertIn(f"\n\n{table}\n\n", get_section(self.reference, f"## {title}"))
                for entry in entries:
                    self.assertNotIn("|", heading(entry))
                    self.assertNotIn("|", entry.summary)

    def test_reference_precedence(self):
        self.assertTrue(get_section(self.reference, "## Precedence").startswith(
            "## Precedence\n\n"
            "| Level | Operators |\n"
            "| --- | --- |\n"
            "| 1 | `+` `-` |\n"
            "| 2 | `in` `contains` `startswith` `endswith` |\n"
            "| 3 | `==` `!=` `<` `<=` `>` `>=` |\n"
            "| 4 | `is null` |\n"
            "| 5 | `not` |\n"
            "| 6 | `and` |\n"
            "| 7 | `or` |\n\n"
            "Level 1 binds the tightest"
        ))

    # what a construct needs

    def test_reference_needs(self):
        for heading, needs, stage in (
            ("`latest()`", "a time", "stats latest(serial_number) as last"),
            ("`linked()`", "linked objects", 'where linked("file", 1)'),
            ("`probe()`", "probe matches", "where probe(1)"),
        ):
            with self.subTest(heading=heading):
                self.assertIn(
                    f"```\n\nIt needs a row that has {needs}, so it is not available after `stats` or `paths`.\n\n",
                    get_section(self.reference, f"### {heading}")
                )
                for query, rows in (
                    (f"machines | {stage}", "The rows of `machines`"),
                    (f"events | stats count() by serial_number | {stage}", "The rows after `stats`"),
                    (f"events | paths | {stage}", "The rows after `paths`"),
                ):
                    with self.assertRaises(ZQLCheckError) as cm:
                        check_text(query)
                    self.assertEqual(str(cm.exception), f"{heading} needs {needs}. {rows} have none.")
        self.assertEqual(self.reference.count("It needs a row that has"), 3)

    # the rules that the reference gives

    def test_the_checker_follows_the_rules_of_the_reference(self):
        for section, query, error in (
            ("## Types", 'events | where type == 5',
             "`type` is a string, and 5 is a number. They must have the same type."),
            ("## Types", 'events | where payload.count > 5', None),
            ("## Types", 'events | where payload.decision == "ALLOW"', None),
            ("## Types", 'events | where payload.received > payload.processed',
             "`payload.received` has no type. Write `datetime(payload.received)`, `number(payload.received)` or "
             "`string(payload.received)`."),
            ("## Types", 'events | where number(payload.received) > number(payload.processed)', None),
            ("## Types", 'events | sort payload.count',
             "`sort` orders datetimes, numbers and strings. `payload.count` has no type. "
             "Write `datetime(payload.count)`, `number(payload.count)` or `string(payload.count)`."),
            ("## Types", 'events | stats min(payload.count) as n',
             "`min()` needs a datetime, a number or a string. `payload.count` has no type. "
             "Write `datetime(payload.count)`, `number(payload.count)` or `string(payload.count)`."),
            ("## Types", 'events | stats count() by payload.decision | where payload.decision startswith "A"', None),
            ("## Types", 'events | stats count() by payload.count | sort payload.count',
             "`sort` orders datetimes, numbers and strings. The order of `payload.count` is not known, because its "
             "group key has no type. Write `by datetime(payload.count) as <name>`, "
             "`by number(payload.count) as <name>` or `by string(payload.count) as <name>`."),
            ("## Types", 'events | stats count() by number(payload.count) as n | sort n', None),
            ("## Types", 'events | stats count() by number(payload.count) as n | where n > 5', None),
            ("## Types", 'events | stats count() by payload.count | where number(payload.count) > 5',
             "`number()` needs a number. `payload.count` is a string here, because its group key has no type. "
             "Write `by number(payload.count) as <name>`."),
            ("## Types", 'events | stats count() by payload.count | where datetime(payload.count) > now()',
             "`datetime()` cannot read this group key. `payload.count` is a string here, because its group key has no "
             "type. Write `by datetime(payload.count) as <name>`."),
            ("### `sort`", 'events | sort tags[]',
             "A `sort` key must have one value for each row. `tags[]` selects several values."),
            ("### `limit`", 'events | limit 10 | stats count()',
             "A `limit` before a `stats` needs an order. Write a `sort` before the `limit`."),
            ("### `limit`", 'events | sort created_at desc | limit 10 | stats count()', None),
            ("### `keep`", 'events | stats count() | keep count',
             "`keep` selects the keys of a record. The rows after `stats` are not records. They have only the "
             "columns that `stats` gives."),
            ("### `paths`", 'events | limit 10 | paths', "Only `where` stages can come before `paths`."),
            ("### `paths`", 'events | paths | where coverage < 1 and events > 10 | sort path', None),
            ("### `bool()`", 'events | stats count() by payload.enabled | where payload.enabled == true',
             "`payload.enabled` is a string here, because its group key has no type. "
             "Write `by bool(payload.enabled) as <name>`."),
            ("### `bool()`", 'events | stats count() by bool(payload.enabled) as on | where on == true', None),
            ("### `coalesce()`", 'events | where coalesce(type, index) == "a"',
             "The values in `coalesce()` must have the same type. The query gives a number and a string."),
            ("### `coalesce()`", 'events | where coalesce(payload.count, 1) == 1',
             "The values in `coalesce()` must have the same type. `payload.count` has no type, and another value is a "
             "number. Write `number(payload.count)`."),
            ("### `coalesce()`", 'events | where coalesce(number(payload.count), 1) == 1', None),
            ("### `coalesce()`", 'events | where coalesce(payload.a, payload.b) == 4', None),
            ("### `coalesce()`", 'events | where coalesce(bool(payload.enabled), true)', None),
            ("### `coalesce()`", 'events | where coalesce(payload.enabled == true, true)',
             "A test always has a value. `coalesce()` never reads the values after it. "
             "For a default, read the value with `bool()`, for example `coalesce(bool(<path>), true)`."),
            ("### `coalesce()`", 'events | where coalesce(tags[], type) == "a"',
             "`coalesce()` needs one value for each argument. `tags[]` selects several values."),
            ("### `probe()`", 'events | where probe(-1)',
             "`probe()` needs the ID of a probe. Write an integer without a sign, for example `probe(12)`."),
            ("### `linked()`", 'events | where linked(Santa::Rule, 1)',
             'Unknown entity type "Santa::Rule".'),
            ("### `linked()`", 'events | where linked("no_such_key", 1)', None),
            ("### `<`", 'events | where request.user.is_superuser < true',
             "`<` orders datetimes, numbers and strings. It does not order bools."),
            ("### `in`", 'events | where payload.x in (1, "a")',
             "The values of a list must have the same type. This list has a number and a string."),
            ("### Keys", 'events | where request.user_agnt == "a"',
             'Unknown field "request.user_agnt". Did you mean "request.user_agent"?'),
            ("### Keys", 'events | where payload.no_such_key == "a"', None),
            ("### Datetimes", 'events | where created_at > "12/01/2026"',
             '"12/01/2026" is not a datetime. Write a datetime as "2026-12-01", "2026-12-01 10:30" or '
             '"2026-12-01T10:30:00Z". Use a year from 1900 to 2262.'),
            ("### Datetimes", 'events | where created_at > "2026-02-30"',
             '"2026-02-30" is not a datetime. Write a datetime as "2026-12-01", "2026-12-01 10:30" or '
             '"2026-12-01T10:30:00Z". Use a year from 1900 to 2262.'),
            ("### Datetimes", 'events | where coalesce(created_at, "2026-12-01") > now() - 1d', None),
            ("### Datetimes", 'events | where created_at > datetime("2026-12-01")', None),
            ("### Datetimes", 'events | where created_at > datetime("12/01/2026")',
             '"12/01/2026" is not a datetime. Write a datetime as "2026-12-01", "2026-12-01 10:30" or '
             '"2026-12-01T10:30:00Z". Use a year from 1900 to 2262.'),
        ):
            with self.subTest(query=query):
                self.assertIn(f"\n{section}\n", self.reference)
                if error is None:
                    self.assertEqual(check_text(query).warnings, ())
                else:
                    with self.assertRaises(ZQLCheckError) as cm:
                        check_text(query)
                    self.assertEqual(str(cm.exception), error)

    # the grammar

    def test_reference_has_the_grammar(self):
        with open(GRAMMAR_PATH, "r", encoding="utf-8") as f:
            grammar = f.read()
        blocks = [text for language, text in FENCE_RE.findall(self.reference) if language == "lark"]
        self.assertEqual(blocks, [grammar.rstrip("\n")])
        self.assertTrue(self.reference.endswith(f"\n\n```lark\n{grammar.rstrip(chr(10))}\n```\n"))
        self.assertIn("\n\n## Grammar\n\nThe grammar is the file `zentral/core/zql/grammar.lark`.", self.reference)

    # the page of the documentation

    def test_docs_page(self):
        page = docs.render_docs_page()
        self.assertTrue(page.startswith("---\ntitle: ZQL reference\nweight: 320\n---\n\nZQL is the Zentral query"))
        self.assertEqual(page, docs.FRONT_MATTER + self.reference)

    @skipUnless(os.path.isdir(DOCS_DIR), "the documentation is not in this copy of the repository")
    def test_docs_page_is_the_generated_reference(self):
        with open(DOCS_PAGE_PATH, "r", encoding="utf-8") as f:
            page = f.read()
        self.assertEqual(
            page, docs.render_docs_page(),
            "docs/content/development/zql-reference.md is not the reference that zentral.core.zql.docs generates. "
            'Write it again with: python -c "from zentral.core.zql.docs import render_docs_page; '
            'print(render_docs_page(), end=\'\')" > docs/content/development/zql-reference.md'
        )
