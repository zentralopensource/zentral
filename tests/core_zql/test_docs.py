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
                    (f"machines | {stage}", "the rows of `machines`"),
                    (f"events | stats count() by serial_number | {stage}", "the rows after `stats`"),
                    (f"events | paths | {stage}", "the rows after `paths`"),
                ):
                    with self.assertRaises(ZQLCheckError) as cm:
                        check_text(query)
                    self.assertEqual(str(cm.exception), f"{heading} needs {needs}, and {rows} have none")
        self.assertEqual(self.reference.count("It needs a row that has"), 3)

    # the rules that the reference gives

    def test_the_checker_follows_the_rules_of_the_reference(self):
        for section, query, error in (
            ("## Types", 'events | where type == 5', "`type` is a string and 5 is a number"),
            ("## Types", 'events | where payload.count > 5', None),
            ("## Types", 'events | where payload.decision == "ALLOW"', None),
            ("## Types", 'events | where payload.received > payload.processed',
             "`payload.received` has no type: datetime(), number() or string() say how to read it"),
            ("## Types", 'events | where number(payload.received) > number(payload.processed)', None),
            ("## Types", 'events | sort payload.count',
             "`sort` orders datetimes, numbers and strings, and `payload.count` has no type: "
             "datetime(), number() or string() say how to read it"),
            ("## Types", 'events | stats min(payload.count) as n',
             "`min()` takes a datetime, a number or a string, and `payload.count` has no type: "
             "datetime(), number() or string() say how to read it"),
            ("## Types", 'events | stats count() by payload.decision | where payload.decision startswith "A"', None),
            ("## Types", 'events | stats count() by payload.count | sort payload.count',
             "`sort` orders datetimes, numbers and strings, and `payload.count` comes from a group key without "
             "a type: datetime(), number() or string() in the `by` say how to read it"),
            ("## Types", 'events | stats count() by number(payload.count) as n | sort n', None),
            ("## Types", 'events | stats count() by number(payload.count) as n | where n > 5', None),
            ("## Types", 'events | stats count() by payload.count | where number(payload.count) > 5',
             "`number()` takes a number, and `payload.count` comes from a group key without a type: "
             "number() in the `by` says how to read it"),
            ("## Types", 'events | stats count() by payload.count | where datetime(payload.count) > now()',
             "`datetime()` reads a number as an epoch, and `payload.count` comes from a group key without a type: "
             "datetime() in the `by` says how to read it"),
            ("### `sort`", 'events | sort tags[]',
             "a `sort` key has one value for each row, and `tags[]` selects several"),
            ("### `limit`", 'events | limit 10 | stats count()',
             "a `limit` ahead of a `stats` takes the first rows of an order: a `sort` comes before it"),
            ("### `limit`", 'events | sort created_at desc | limit 10 | stats count()', None),
            ("### `keep`", 'events | stats count() | keep count',
             "`keep` prunes a record, and the rows after `stats` are columns: "
             "`stats` gives the columns that it names"),
            ("### `paths`", 'events | limit 10 | paths', "only `where` stages come before `paths`"),
            ("### `paths`", 'events | paths | where coverage < 1 and events > 10 | sort path', None),
            ("### `bool()`", 'events | stats count() by payload.enabled | where payload.enabled == true',
             '`payload.enabled` comes from a group key without a type: bool() in the `by` says how to read it'),
            ("### `bool()`", 'events | stats count() by bool(payload.enabled) as on | where on == true', None),
            ("### `coalesce()`", 'events | where coalesce(type, index) == "a"',
             "the arguments of `coalesce()` have one type, and not a number and a string"),
            ("### `coalesce()`", 'events | where coalesce(tags[], type) == "a"',
             "`coalesce()` takes one value for each argument, and `tags[]` selects several"),
            ("### `probe()`", 'events | where probe(-1)',
             "`probe()` takes the id of a probe, an integer without a sign"),
            ("### `linked()`", 'events | where linked(Santa::Rule, 1)',
             'unknown entity type "Santa::Rule"'),
            ("### `linked()`", 'events | where linked("no_such_key", 1)', None),
            ("### `<`", 'events | where request.user.is_superuser < true',
             "`<` orders datetimes, numbers and strings, and not bools"),
            ("### `in`", 'events | where payload.x in (1, "a")',
             "the values of a list have one type, and not a number and a string"),
            ("### Keys", 'events | where request.user_agnt == "a"',
             'unknown field "request.user_agnt", did you mean "request.user_agent"?'),
            ("### Keys", 'events | where payload.no_such_key == "a"', None),
            ("### Datetimes", 'events | where created_at > "12/01/2026"',
             '"12/01/2026" is not a datetime: a datetime is written "2026-12-01", "2026-12-01 10:30" or '
             '"2026-12-01T10:30:00Z", from 1900 to 2262'),
            ("### Datetimes", 'events | where created_at > "2026-02-30"',
             '"2026-02-30" is not a datetime: a datetime is written "2026-12-01", "2026-12-01 10:30" or '
             '"2026-12-01T10:30:00Z", from 1900 to 2262'),
            ("### Datetimes", 'events | where coalesce(created_at, "2026-12-01") > now() - 1d', None),
            ("### Datetimes", 'events | where created_at > datetime("2026-12-01")', None),
            ("### Datetimes", 'events | where created_at > datetime("12/01/2026")',
             '"12/01/2026" is not a datetime: a datetime is written "2026-12-01", "2026-12-01 10:30" or '
             '"2026-12-01T10:30:00Z", from 1900 to 2262'),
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
