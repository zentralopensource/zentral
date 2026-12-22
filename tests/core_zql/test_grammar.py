import os
from django.test import SimpleTestCase
from lark import Lark, Token, Tree
from lark.exceptions import LarkError


GRAMMAR_PATH = os.path.join(os.path.dirname(__file__), "..", "..", "zentral", "core", "zql", "grammar.lark")


def load_grammar(**kwargs):
    with open(GRAMMAR_PATH, "r", encoding="utf-8") as f:
        return Lark(f.read(), **kwargs)


# the query examples of the ZQL design, a where clause or a stage alone completed by a source
ACCEPTED_QUERIES = (
    # the language
    'events\n'
    '| where created_at > now() - 7d and type == "santa_event"\n'
    '| where payload.decision == "BLOCK_UNKNOWN"\n'
    '| stats count() as n by serial_number\n'
    '| sort n desc\n'
    '| limit 20',
    'events | where type == "mdm_request" and created_at > now() - 7d\n'
    '       | stats count() as requests,\n'
    '               count() where payload.status == "failure" as failures,\n'
    '               countDistinct(serial_number) where payload.status == "failure" as failing_devices\n'
    '         by dateTrunc(created_at, 1d) as day',
    'events | where machine.tags[0].name == "build"',
    'events | where machine.tags[].name == "build"',
    'events | where machine.tags.0 == "build"',
    'events | where machine.tags.`odd key` == "build"',
    'events | where machine.tags[].name in ("build", "ci")',
    'events | where machine.tags[].name in ("x") and machine.tags[].id in (5)',
    '// audit events about objects changed in the last week, by the object\'s own clock\n'
    'events | where type == "zentral_audit" and datetime(payload.object.new_value.updated_at) > now() - 7d',
    '// santa executions per day, read from the agent\'s epoch float\n'
    'events | where type == "santa_event"\n'
    '       | stats count() by dateTrunc(datetime(payload.execution_time), 1d) as day',
    'events | where created_at > now() - 30d and created_at < created_at + 1h',
    'events | where datetime(payload.execution_time) + 1d > now()',
    'events | where created_at > "2026-12-01"',
    'events | where type == "santa_event" | limit 1 | keep payload',
    'events | where serial_number == "C02EXAMPLE01" | keep created_at, type, payload',
    'events | where type == "santa_event" | sort created_at desc',
    'events | where type == "santa_event" | stats count() as n by machine.platform | sort machine.platform, n desc',
    'events | where type == "santa_event" | sort number(payload.duration) desc',
    '// how the fleet spreads across this week\'s block counts\n'
    'events | where type == "santa_event" and payload.decision == "BLOCK_UNKNOWN"\n'
    '              and created_at > now() - 7d\n'
    '       | stats count() as blocks by serial_number\n'
    '       | stats count() as machines by blocks\n'
    '       | sort blocks',
    '// how many devices started failing each day — the onset curve of an incident\n'
    'events | where type == "mdm_request" and payload.status == "failure"\n'
    '       | stats min(created_at) as first_failure by serial_number\n'
    '       | stats count() as devices by dateTrunc(first_failure, 1d) as day',
    'events | where type == "santa_event" and created_at > now() - 1d | paths',
    'events | where created_at > now() - 1d | paths by type       // which envelope paths each type carries',
    'events | where created_at > now() - 1d | paths | where path startswith "payload."',
    # the queries v1 has to serve
    '// the machine events page\n'
    'events | where serial_number == "C02EXAMPLE01" | sort created_at desc | limit 50',
    '// the santa configuration events page\n'
    'events | where linked(Santa::Configuration, 18) | sort created_at desc | limit 50',
    '// what is failing, and how much\n'
    'events | where type == "mdm_request" and payload.status == "failure"\n'
    '       | stats count() as n, countDistinct(serial_number) as devices by payload.reason\n'
    '       | sort n desc',
    '// agent version rollout\n'
    'events | where type == "santa_preflight" and created_at > now() - 7d\n'
    '       | stats countDistinct(serial_number) as machines by request.user_agent',
    '// what an undocumented type carries\n'
    'events | where type == "munki_request" and created_at > now() - 1d | paths',
    '// an incident\'s daily summary, in one query\n'
    'events | where type == "mdm_request" and created_at > now() - 7d\n'
    '       | stats count() as requests, count() where payload.status == "failure" as failures\n'
    '         by dateTrunc(created_at, 1d) as day',
    'events | stats count() as n, countDistinct(serial_number) as machines, min(created_at) as first by type',
    # the endpoint
    'events | stats count() as n, countDistinct(serial_number) as devices by type',
    'events | stats count()',
    'events | stats count() by type',
    'events | where type == "santa_event"\n'
    '       | stats count() by dateTrunc(created_at, 1d) as day, serial_number',
    'events | where type == "santa_event" | sort created_at desc | limit 100',
    'events | where type == "santa_event" and created_at < "2026-08-29T09:14:02.117Z"\n'
    '       | sort created_at desc | limit 100',
    'events | where id > 4820',
    # fields
    'events | where request.user_agent contains "santactl"      // not metadata.request.user_agent',
    'events | where machine.platform == "MACOS"                 // not metadata.machine.platform',
    'events | where payload.decision == "BLOCK_UNKNOWN"         // payload keeps its prefix',
    'events | where machine.osquery.name == "a" or machine.munki.os_version == "b" or machine.santa.name == "c"'
    ' or machine.mdm.name == "d" or machine.`workspace-one`.name == "e" or machine.`google-workspace`.name == "f"',
    'events | where coalesce(machine.osquery.name, machine.munki.name) == "build-07"',
    'events | where payload.decision is not null and number(payload.duration) is not null'
    ' and string(payload.pid) == "1"',
    'events | where payload.decision is null or payload.decision is not null',
    # linked objects, and probe matches
    'events | where linked(Santa::Configuration, 18)              // ownership — an entity type and its key',
    'events | where linked(Mdm::Asset, "1234567", "STDQ")         // ownership — a two-part invariant key',
    'events | where linked("file", "sha256", "3f2a…")             // mention — an object key and its args',
    'events | where linked("aple_team_id", "ABCD")',
    'events | where linked(Inventory::Machine, "C02EXAMPLE01")',
    'events | where linked(Monolith::PkgInfoName, 42)          // this row, however it is named\n'
    '   or linked("munki_pkginfo_name", "Firefox")    // this name, as any agent reported it',
    'events | where probe(12)                           // events probe 12 matched',
    'events | where linked(Probes::ProbeSource, 12)     // audit events about probe 12',
    # authorization
    'events | where payload.executing_user == "alice" and payload.decision == "BLOCK_UNKNOWN"\n'
    '       | stats count() by dateTrunc(created_at, 1d) as day',
    'events | stats count() by payload.executing_user',
    'events | where (linked(Inventory::MetaBusinessUnit, 3) or linked(Santa::Configuration, 18))\n'
    '        and not linked(Inventory::MetaBusinessUnit, 4)',
    'events | where linked(Inventory::MetaBusinessUnit, 3) or linked(Inventory::MetaBusinessUnit, 4)',
    'events | where machine.tags[].id in (3) and machine.platform in ("MACOS", "IOS")',
    'events | stats count() | where count > 10',
    # the lexical rules
    'events | where payload.text == "a \\"quoted\\" word, and a \\\\ backslash"',
    'events | where payload.text == "\\/ \\b \\f \\n \\r \\t \\u00e9 \\u00E9"',
    'events | where payload.text == "é…"',
    # a surrogate with its pair is one character, with an escape or as it is
    'events | where payload.text == "\\ud83d\\ude00 \\uD83D\\uDE00 \\ud800\\udc00 \\udbff\\udfff"',
    'events | where payload.text == "\\ud7ff \\ue000 \\ucafe \\uface \\u0d83" and payload.`\\ud83d\\ude00` == "😀"',
    'events | where payload.count >= -1 and payload.ratio < 0.5 and payload.delta != -2.25',
    'events | where payload.enabled == true and payload.disabled == false',
    'events | where payload.`true` == true and payload.not == 1 and `true` == 2 and payload.linked == 3'
    ' and payload.null == 4 and `null` == 5',
    'events | where created_at > now() - 30s and created_at > now() - 5m and created_at > now() - 2w',
    'events | where payload.list[] == "a" and payload.list[] == "b"',
    'events | where payload.path endswith ".app" and payload.path startswith "/Applications/"',
    'events | sort created_at asc, type',
    'events | keep `odd key`',
    'events | where x == 1 // a comment\n// another comment\n| limit 1',
    # a name can start with a keyword
    'events | where notes == 1 and trueish == 2 and nullable == 3 and linked_at == 4 and android == 5',
    'events | stats count() as notified by inbox, ascent | sort descent desc',
    # after a dot, every word is a key as written
    'events | where machine.tags.007 == "build"',
    'events | where payload.2fa_enabled == true and payload.1e3 == 1 and payload.0and == 2',
    # not before a word operator
    'events | where type not in ("a", "b") and payload.path not contains "x"',
    'events | where payload.path not startswith "/Applications/" and payload.path not endswith ".app"',
    'events | where not type not in ("a") and payload.not not in ("b")',
    # a no-break space is a space
    'events\u00a0|\u00a0where\u00a0type\u00a0==\u00a0"a\u00a0b"',
    # zero, and a decimal that starts with a zero
    'events | where payload.count == 0 and payload.ratio == -0.5 and payload.total == 10',
    # an expression in parentheses takes the arithmetic
    'events | where (created_at) + 1d > now()',
    # the spaces around a path, and around the punctuation that is not in a path
    'events | where ( machine.tags[0].name == "x" ) and count ( ) > 1 and f( machine.tags[].id , 1 )',
    'events | where machine.tags.0 == 1 and machine.tags.0.`odd key`[1][].x == 2',
    # the null test of a comparison, and a null test in parentheses as the side of a comparison
    'events | where payload.a == payload.b is null and (payload.c is null) == true',
    # in backticks: a backtick, a backslash, a control character with an escape, and no character at all
    'events | where payload.`a\\`b` == 1 and payload.`a\\tb` == 2 and payload.`C:\\\\Users` == 3',
    'events | where payload.`say "hi"` == 1 and payload.`\\" \\/ \\b \\f \\n \\r \\u00e9 \\u0060` == 2',
    'events | where `` == "x" and payload.`` == 1 and payload.``.``[0] == 2',
    'events | where `a\\\\`.b == 1',
    'events | keep ``, `a\\`b`',
    # where after an aggregate
    'events | stats max(created_at) where type == "santa_event" as santa,\n'
    '               max(created_at) where type == "mdm_request" as mdm\n'
    '         by serial_number',
    'events | stats count() where where == 1 as n by where',
    # the elements of an array where a test holds
    'events | where machine.tags[where name == "x" and id == 5] is not null',
    'events | where payload.rules[where policy == "ALLOWLIST"].identifier startswith "EQHXZ8M8AV"',
    'events | where a[where b[where c == 1].d == 2][0].e[where f in (1)][] == 3',
    'events | where machine.tags[where id == 5 ].name == "x"',
    # the words that were keywords, and the new one, are names
    'events | where has == 1 and any == 2 and all == 3 and fields == 4 and keep == 5',
)


REJECTED_QUERIES = (
    # a backtick segment cannot contain a dot, which is always a separator
    'events | where payload.`os.release.full` == "22.04"',
    'events | where `os.release`.full == "22.04"',
    # = for ==
    'events | where type = "santa_event"',
    # comparisons do not chain
    'events | where a < b < c',
    'events | where a == b == c',
    # the membership operators and the null test do not chain
    'events | where a in ("x") in (true)',
    'events | where a contains "x" startswith "y"',
    'events | where a not in ("x") not in (true)',
    'events | where a is null is null',
    'events | where a == b is null is not null',
    # a null test is not the side of a comparison
    'events | where a is null == true',
    # no null literal
    'events | where payload.decision == null',
    'events | where null == payload.decision',
    # the only arithmetic is a datetime plus or minus a duration
    'events | where payload.count + 1 > 2',
    'events | where created_at > now() - 7d - created_at',
    # a literal is not a datetime
    'events | where created_at > 7d - 1d',
    'events | where created_at > "2026-12-01" + 1d',
    'events | where payload.count == 1 + 1d',
    'events | where payload.enabled == true + 1d',
    # durations: an integer and one of s m h d w
    'events | where created_at > now() - 1mo',
    'events | where created_at > now() - 1.5d',
    'events | where created_at > now() - 7days',
    'events | where created_at > now() - 7 d',
    # numbers: no exponent, no leading dot, no leading zero
    'events | where payload.count > 1e3',
    'events | where payload.ratio > .5',
    'events | where payload.code == 007',
    'events | where payload.ratio > 00.5',
    'events | where created_at > now() - 07d',
    'events | where machine.tags[01].name == "x"',
    'events | limit 007',
    # strings: double quotes, the JSON escapes only, no control character
    "events | where type == 'santa_event'",
    'events | where type == "santa_event',
    'events | where payload.text == "a\\xb"',
    'events | where payload.text == "\\u00e"',
    'events | where payload.text == "\\U00e9"',
    'events | where payload.text == "a\nb"',
    'events | where payload.text == "a\tb"',
    # a surrogate without its pair is not a character, with an escape or as it is
    'events | where payload.text == "\\ud83d"',
    'events | where payload.text == "\\ude00"',
    'events | where payload.text == "\\uDBFF"',
    'events | where payload.text == "\\ude00\\ud83d"',
    'events | where payload.text == "\\ud83d\\ud83d"',
    'events | where payload.text == "\\ud83dx"',
    'events | where payload.text == "\\ud83d\\u0041"',
    'events | where payload.text == "\\ud83d \\ude00"',
    'events | where payload.text == "\\ud83d\\ude0"',
    'events | where payload.text == "a\ud83db"',
    'events | where payload.text == "\udc00"',
    # lists: one or more, no trailing comma
    'events | where type in ()',
    'events | where type in ("a", "b",)',
    'events | where type in "a"',
    'events | where machine.tags[].name has ("build")',
    # paths
    'events | where machine.tags[-1].name == "x"',
    'events | where machine.tags[name == "x" and id == 5]',
    'events | where machine.tags[where] is null',
    'events | where machine.tags[where id == 5',
    'events | where machine.tags[wherea == 5] is null',
    # where touches the bracket, and the bracket touches the path
    'events | where machine.tags[ where id == 5] is null',
    'events | where machine.tags [where id == 5] is null',
    # an array has no operator of its own
    'events | where machine.tags[].name has any ("build")',
    'events | where payload.list has all ("a", "b")',
    # where after an aggregate takes a test, before the alias
    'events | stats count() where',
    'events | stats count() where as n',
    'events | stats count() as n where a == 1',
    # fields is not a stage
    'events | fields payload',
    'events | where machine..tags == "x"',
    'events | where machine.tags. == "x"',
    # in backticks, a control character is written with an escape
    'events | where payload.`a\tb` == "x"',
    'events | where payload.`a\nb` == "x"',
    # in backticks, the escapes of a string and \`, and no other
    'events | where payload.`a\\qb` == "x"',
    'events | where payload.`a\\u00e` == "x"',
    'events | where payload.`a\\` == "x"',
    'events | where `a``b` == "x"',
    # in backticks too, a surrogate comes with its pair
    'events | where payload.`\\ud83d` == "x"',
    'events | where payload.`\\udc00\\ud83d` == "x"',
    'events | where `a\ud83d` == "x"',
    'events | keep `\\ud83d`',
    # a dot written with an escape is a dot
    'events | where payload.`a\\u002eb` == "x"',
    'events | where payload.`a\\u002Eb` == "x"',
    # a path has no space
    'events | where machine . platform == "MACOS"',
    'events | where machine .platform == "MACOS"',
    'events | where machine. platform == "MACOS"',
    'events | where machine\n.platform == "MACOS"',
    'events | where machine. // a comment\nplatform == "MACOS"',
    'events | where machine.tags [0].name == "x"',
    'events | where machine.tags[ 0].name == "x"',
    'events | where machine.tags[0 ].name == "x"',
    'events | where machine.tags[0] .name == "x"',
    'events | where machine.tags[ ].name == "x"',
    'events | where payload.`odd key` .name == "x"',
    'events | where payload. `odd key` == "x"',
    'events | where machine\u00a0.platform == "MACOS"',
    'events | where machine.\u00a0platform == "MACOS"',
    # the entity type is in linked() only
    'events | where linked(santa_configuration, 18)',
    'events | where linked(Santa::Configuration)',
    'events | where linked(Santa::Configuration, payload.id)',
    'events | where linked(Santa::Configuration, -1)',
    'events | where linked(Santa::Configuration, 1.5)',
    'events | where type == Santa::Configuration',
    'events | where linked == 1',
    'events | where not == 1',
    # verbs, operators and functions are case-sensitive keywords
    'events | Where type == "santa_event"',
    'events | where a == 1 AND b == 2',
    # a keyword stops at the end of the word
    'events | wherea == 1',
    'events | where a == b andc == d',
    'events | where a orb',
    'events | where a containsb',
    'events | where a hasany ("x")',
    'events | where payload.decision isnull',
    'events | where a == trueand b',
    'events | stats count() asn',
    'events | stats count() byday',
    'events | sort n descx',
    'events | limit10',
    'events | keepa',
    'events | pathsby type',
    # after a dot, a word is a key, and no keyword starts in it
    'events | where machine.tags.0and x == 1',
    'events | where payload.1is null',
    'events | where payload.2in ("a")',
    # not is before in, contains, startswith and endswith only
    'events | where type not',
    'events | where type not "a"',
    'events | where type not == "a"',
    'events | where type not is null',
    'events | where type not not in ("a")',
    'events | where type is not in ("a")',
    'events | where type notin ("a")',
    'events | where type not has ("a")',
    # incomplete queries
    '',
    '| where type == "santa_event"',
    'events |',
    'events | where',
    'events | where type == "santa_event" and',
    'events | where (type == "santa_event"',
    'events | where payload.decision is',
    'events | where machine.',
    'events | where machine.tags[',
    'events | where machine.tags[0',
    'events | where not',
    'events | stats',
    'events | stats count() by',
    'events | stats count() as',
    'events | stats count() as true',
    'events | stats count() as `n`',
    'events | sort',
    'events | sort created_at descending',
    'events | limit',
    'events | limit -1',
    'events | limit 1.5',
    'events | limit n',
    'events | keep',
    'events | paths by',
    # an aggregation is a function call
    'events | stats n',
    # keep takes top-level keys
    'events | keep payload.decision',
    # stages are separated by |
    'events where type == "santa_event"',
    'events | where type == "santa_event" limit 1',
)


def to_sexp(node):
    if isinstance(node, Token):
        return str(node)
    if isinstance(node, Tree):
        return (node.data, *(to_sexp(child) for child in node.children))
    return node


class ZQLGrammarTestCase(SimpleTestCase):
    maxDiff = None

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.parser = load_grammar(parser="lalr")

    def parse_where(self, expr):
        tree = self.parser.parse(f"events | where {expr}")
        query = tree.children[0]
        self.assertEqual(len(query.children), 2)
        where = query.children[1]
        self.assertEqual(where.data, "where")
        return to_sexp(where.children[0])

    def test_accepted_queries(self):
        for query in ACCEPTED_QUERIES:
            with self.subTest(query=query):
                self.assertEqual(self.parser.parse(query).data, "start")

    def test_rejected_queries(self):
        for query in REJECTED_QUERIES:
            with self.subTest(query=query):
                with self.assertRaises(LarkError):
                    self.parser.parse(query)

    def test_and_binds_tighter_than_or(self):
        self.assertEqual(
            self.parse_where("a or b and c"),
            ("or_", ("path", "a"), ("and_", ("path", "b"), ("path", "c")))
        )
        self.assertEqual(
            self.parse_where("a and b or c"),
            ("or_", ("and_", ("path", "a"), ("path", "b")), ("path", "c"))
        )

    def test_parentheses_group(self):
        self.assertEqual(
            self.parse_where("(a or b) and c"),
            ("and_", ("or_", ("path", "a"), ("path", "b")), ("path", "c"))
        )

    def test_and_or_left_associative(self):
        self.assertEqual(
            self.parse_where("a and b and c"),
            ("and_", ("and_", ("path", "a"), ("path", "b")), ("path", "c"))
        )
        self.assertEqual(
            self.parse_where("a or b or c"),
            ("or_", ("or_", ("path", "a"), ("path", "b")), ("path", "c"))
        )

    def test_not_binds_looser_than_comparison(self):
        self.assertEqual(
            self.parse_where('not a == "x"'),
            ("not_", ("compare", ("path", "a"), "==", '"x"'))
        )

    def test_not_binds_tighter_than_and(self):
        self.assertEqual(
            self.parse_where("not a and b"),
            ("and_", ("not_", ("path", "a")), ("path", "b"))
        )
        self.assertEqual(
            self.parse_where("not not a"),
            ("not_", ("not_", ("path", "a")))
        )

    def test_membership_binds_tighter_than_comparison(self):
        self.assertEqual(
            self.parse_where('a in ("x") == true'),
            ("compare", ("in_", ("path", "a"), ("list", '"x"')), "==", ("boolean", "true"))
        )
        self.assertEqual(
            self.parse_where('a == b in ("x")'),
            ("compare", ("path", "a"), "==", ("in_", ("path", "b"), ("list", '"x"')))
        )

    def test_null_test_binds_looser_than_comparison(self):
        self.assertEqual(
            self.parse_where('a == b is null'),
            ("is_null", ("compare", ("path", "a"), "==", ("path", "b")))
        )
        self.assertEqual(
            self.parse_where('a contains "x" is not null'),
            ("is_not_null", ("contains", ("path", "a"), '"x"'))
        )

    def test_null_test_binds_tighter_than_not(self):
        self.assertEqual(
            self.parse_where('not a is null and b'),
            ("and_", ("not_", ("is_null", ("path", "a"))), ("path", "b"))
        )

    def test_membership_operators(self):
        for operator, data in (("contains", "contains"),
                               ("startswith", "startswith"),
                               ("endswith", "endswith")):
            with self.subTest(operator=operator):
                self.assertEqual(
                    self.parse_where(f'a {operator} "x"'),
                    (data, ("path", "a"), '"x"')
                )
        self.assertEqual(
            self.parse_where('a in ("x", 1, true, 1d)'),
            ("in_", ("path", "a"), ("list", '"x"', "1", ("boolean", "true"), "1d"))
        )
        self.assertEqual(
            self.parse_where('a is not null'),
            ("is_not_null", ("path", "a"))
        )

    def test_not_before_a_word_operator(self):
        for operator, data in (("contains", "not_contains"),
                               ("startswith", "not_startswith"),
                               ("endswith", "not_endswith")):
            with self.subTest(operator=operator):
                self.assertEqual(
                    self.parse_where(f'a not {operator} "x"'),
                    (data, ("path", "a"), '"x"')
                )
        self.assertEqual(
            self.parse_where('a not in ("x")'),
            ("not_in", ("path", "a"), ("list", '"x"'))
        )
        self.assertEqual(
            self.parse_where('not a not in ("x") == true'),
            ("not_", ("compare", ("not_in", ("path", "a"), ("list", '"x"')), "==", ("boolean", "true")))
        )

    def test_datetime_arithmetic_binds_tighter_than_comparison(self):
        self.assertEqual(
            self.parse_where("created_at > now() - 7d"),
            ("compare",
             ("path", "created_at"),
             ">",
             ("datetime_arithmetic", ("call", "now"), "-", "7d"))
        )

    def test_datetime_arithmetic_left_associative(self):
        self.assertEqual(
            self.parse_where("now() - 7d + 1h == created_at"),
            ("compare",
             ("datetime_arithmetic", ("datetime_arithmetic", ("call", "now"), "-", "7d"), "+", "1h"),
             "==",
             ("path", "created_at"))
        )

    def test_datetime_arithmetic_binds_tighter_than_membership(self):
        self.assertEqual(
            self.parse_where('a contains created_at + 1h'),
            ("contains", ("path", "a"), ("datetime_arithmetic", ("path", "created_at"), "+", "1h"))
        )

    def test_negative_number_is_a_literal(self):
        self.assertEqual(
            self.parse_where("a > -1.5"),
            ("compare", ("path", "a"), ">", "-1.5")
        )

    def test_path_against_index(self):
        self.assertEqual(
            self.parse_where("machine.tags[0].name"),
            ("path", "machine", ("member", "tags"), ("index", "0"), ("member", "name"))
        )
        self.assertEqual(
            self.parse_where("machine.tags[].name"),
            ("path", "machine", ("member", "tags"), ("flatten",), ("member", "name"))
        )
        self.assertEqual(
            self.parse_where("machine.tags.0"),
            ("path", "machine", ("member", "tags"), ("member", "0"))
        )
        self.assertEqual(
            self.parse_where("machine.`odd key`.name"),
            ("path", "machine", ("member", "`odd key`"), ("member", "name"))
        )

    def test_keys_in_backticks(self):
        self.assertEqual(
            self.parse_where("payload.`a\\`b`.``"),
            ("path", "payload", ("member", "`a\\`b`"), ("member", "``"))
        )
        self.assertEqual(
            self.parse_where("``.`C:\\\\Users`"),
            ("path", "``", ("member", "`C:\\\\Users`"))
        )

    def test_keywords_at_the_head_of_an_expression(self):
        self.assertEqual(
            self.parse_where("true == `true`"),
            ("compare", ("boolean", "true"), "==", ("path", "`true`"))
        )
        self.assertEqual(
            self.parse_where("payload.true == payload.not"),
            ("compare",
             ("path", "payload", ("member", "true")),
             "==",
             ("path", "payload", ("member", "not")))
        )

    def test_linked(self):
        self.assertEqual(
            self.parse_where('linked(Mdm::Asset, "1234567", "STDQ")'),
            ("linked", "Mdm::Asset", '"1234567"', '"STDQ"')
        )
        self.assertEqual(
            self.parse_where('linked("file", "sha256", "3f2a")'),
            ("linked", '"file"', '"sha256"', '"3f2a"')
        )

    def test_stages(self):
        tree = self.parser.parse(
            "events"
            " | where a == 1"
            " | stats count() as n, count() where b == 2 by dateTrunc(created_at, 1d) as day, c"
            " | stats max(n) as m"
            " | sort m desc, day"
            " | limit 10"
        )
        self.assertEqual(
            to_sexp(tree),
            ("start",
             ("query",
              ("source", "events"),
              ("where", ("compare", ("path", "a"), "==", "1")),
              ("stats",
               ("aggregation", ("call", "count"), ("alias", "n")),
               ("aggregation", ("call", "count"), ("condition", ("compare", ("path", "b"), "==", "2"))),
               ("group_by",
                ("group_key", ("call", "dateTrunc", ("path", "created_at"), "1d"), ("alias", "day")),
                ("group_key", ("path", "c")))),
              ("stats", ("aggregation", ("call", "max", ("path", "n")), ("alias", "m"))),
              ("sort",
               ("sort_key", ("path", "m"), ("sort_order", "desc")),
               ("sort_key", ("path", "day"))),
              ("limit", "10")))
        )

    def test_aggregation_condition(self):
        self.assertEqual(
            to_sexp(self.parser.parse("events | stats max(a) where b or c as m, count() by d"))[1][2],
            ("stats",
             ("aggregation",
              ("call", "max", ("path", "a")),
              ("condition", ("or_", ("path", "b"), ("path", "c"))),
              ("alias", "m")),
             ("aggregation", ("call", "count")),
             ("group_by", ("group_key", ("path", "d"))))
        )

    def test_element_test(self):
        self.assertEqual(
            self.parse_where('tags[where name == "x" and id == 5].name[0] == "y"'),
            ("compare",
             ("path",
              "tags",
              ("filter",
               ("and_",
                ("compare", ("path", "name"), "==", '"x"'),
                ("compare", ("path", "id"), "==", "5"))),
              ("member", "name"),
              ("index", "0")),
             "==",
             '"y"')
        )

    def test_keep_and_paths(self):
        self.assertEqual(
            to_sexp(self.parser.parse("events | keep created_at, `odd key` | paths by type as t")),
            ("start",
             ("query",
              ("source", "events"),
              ("keep", "created_at", "`odd key`"),
              ("paths", ("group_by", ("group_key", ("path", "type"), ("alias", "t"))))))
        )

    # the contextual lexer emits a keyword only where the grammar accepts one

    def test_keyword_as_group_key(self):
        self.assertEqual(
            to_sexp(self.parser.parse("events | stats count() by by")),
            ("start",
             ("query",
              ("source", "events"),
              ("stats", ("aggregation", ("call", "count")), ("group_by", ("group_key", ("path", "by"))))))
        )

    def test_keyword_as_field(self):
        self.assertEqual(
            self.parse_where('by == "x"'),
            ("compare", ("path", "by"), "==", '"x"')
        )
        self.assertEqual(
            self.parse_where('where == "x" and stats.limit == 1'),
            ("and_",
             ("compare", ("path", "where"), "==", '"x"'),
             ("compare", ("path", "stats", ("member", "limit")), "==", "1"))
        )

    def test_no_lalr_conflict(self):
        # LALR resolves a shift/reduce conflict as a shift, and warns only with debug
        with self.assertNoLogs("lark", level="WARNING"):
            load_grammar(parser="lalr", debug=True)

    def test_lark_warns_about_a_lalr_conflict(self):
        # without this warning, test_no_lalr_conflict passes on any grammar
        with self.assertLogs("lark", level="WARNING") as cm:
            Lark('start: e\ne: e "+" e | "x"\n', parser="lalr", debug=True)
        self.assertIn("Shift/Reduce conflict", cm.output[0])

    def test_no_ambiguity(self):
        # the conflict test covers the whole grammar, this one covers the queries:
        # Earley reports each ambiguity as an _ambig node
        earley_parser = load_grammar(parser="earley", ambiguity="explicit")
        for query in ACCEPTED_QUERIES:
            with self.subTest(query=query):
                tree = earley_parser.parse(query)
                self.assertEqual(list(tree.find_data("_ambig")), [])
                # Earley has no contextual lexer, so it reads a keyword where LALR reads a name
                # if the two can match the same text
                self.assertEqual(tree, self.parser.parse(query))

    def test_earley_rejects_the_same_queries(self):
        earley_parser = load_grammar(parser="earley", ambiguity="explicit")
        for query in REJECTED_QUERIES:
            with self.subTest(query=query):
                with self.assertRaises(LarkError):
                    earley_parser.parse(query)
