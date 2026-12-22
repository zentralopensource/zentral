from django.test import SimpleTestCase
from zentral.core.zql import ast
from zentral.core.zql.checker import CheckedQuery, LinkedObject, Role, RowKind, check
from zentral.core.zql.errors import ZQLCheckError
from zentral.core.zql.parser import parse
from zentral.core.zql.registry import FUNCTIONS, Type
from .test_grammar import ACCEPTED_QUERIES
from .utils import EVENT_TYPES, EVENTS, MACHINES, SOURCES, check_text


EVENT_KEYS = ("created_at", "id", "index", "type", "namespace", "tags", "routing_key", "serial_number", "observer",
              "request", "machine", "probes", "incident_updates", "payload")

BOOL, DATETIME, NUMBER, STRING = Type.BOOL, Type.DATETIME, Type.NUMBER, Type.STRING
KEY, MEASURE = Role.GROUP_KEY, Role.MEASURE

DATETIME_FORM = (
    'a datetime is written "2026-12-01", "2026-12-01 10:30" or "2026-12-01T10:30:00Z", from 1900 to 2262'
)

HEARTBEATS = (
    'events | where tags[] == "heartbeat" and type in ("mdm_request", "osquery_request")'
    ' and serial_number != "" and created_at <= now() + 1h'
    ' | stats max(created_at) as last_contact, max(created_at) where type == "mdm_request" as mdm,'
    ' max(created_at) where type == "osquery_request" as osquery by serial_number'
)

# a query, and the name, the role, the type and the paths of each column of its rows
AGGREGATES = (
    ('events | stats count()',
     (("count", MEASURE, NUMBER, ()),)),
    ('events | stats count() by type',
     (("type", KEY, STRING, ("type",)), ("count", MEASURE, NUMBER, ()))),
    ('events | stats count() where payload.status == "failure"',
     (("count", MEASURE, NUMBER, ()),)),
    ('events | where type == "santa_event" | stats count() by dateTrunc(created_at, 1d) as day, serial_number',
     (("day", KEY, DATETIME, ("created_at",)),
      ("serial_number", KEY, STRING, ("serial_number",)),
      ("count", MEASURE, NUMBER, ()))),
    ('events | stats count() as n, countDistinct(serial_number) as devices by payload.reason',
     (("payload.reason", KEY, STRING, ("payload.reason",)),
      ("n", MEASURE, NUMBER, ()),
      ("devices", MEASURE, NUMBER, ("serial_number",)))),
    ('events | stats count() as requests, count() where payload.status == "failure" as failures,'
     ' countDistinct(serial_number) where payload.status == "failure" as failing_devices'
     ' by dateTrunc(created_at, 1d) as day',
     (("day", KEY, DATETIME, ("created_at",)),
      ("requests", MEASURE, NUMBER, ()),
      ("failures", MEASURE, NUMBER, ()),
      ("failing_devices", MEASURE, NUMBER, ("serial_number",)))),
    ('events | stats min(created_at) as first, max(number(payload.n)) as n, max(string(payload.n)) as s,'
     ' min(datetime(payload.t)) as t, max(type) as last_type',
     (("first", MEASURE, DATETIME, ("created_at",)),
      ("n", MEASURE, NUMBER, ("payload.n",)),
      ("s", MEASURE, STRING, ("payload.n",)),
      ("t", MEASURE, DATETIME, ("payload.t",)),
      ("last_type", MEASURE, STRING, ("type",)))),
    ('events | stats sum(payload.n) as total, avg(number(payload.n)) as mean, sum(index) as indexes',
     (("total", MEASURE, NUMBER, ("payload.n",)),
      ("mean", MEASURE, NUMBER, ("payload.n",)),
      ("indexes", MEASURE, NUMBER, ("index",)))),
    ('events | stats latest(type) as last_type, latest(payload.os_version) as os_version,'
     ' latest(coalesce(payload.os_version, "")) as last_os_version,'
     ' latest(request.user.is_superuser) as superuser by serial_number',
     (("serial_number", KEY, STRING, ("serial_number",)),
      ("last_type", MEASURE, STRING, ("type",)),
      ("os_version", MEASURE, None, ("payload.os_version",)),
      ("last_os_version", MEASURE, STRING, ("payload.os_version",)),
      ("superuser", MEASURE, BOOL, ("request.user.is_superuser",)))),
    ('events | stats count() by coalesce(machine.osquery.name, machine.munki.name) as name',
     (("name", KEY, STRING, ("machine.osquery.name", "machine.munki.name")),
      ("count", MEASURE, NUMBER, ()))),
    ('events | stats count() by number(payload.n) as n, created_at, index, (payload.a == 1) as a,'
     ' request.user.is_superuser',
     (("n", KEY, NUMBER, ("payload.n",)),
      ("created_at", KEY, DATETIME, ("created_at",)),
      ("index", KEY, NUMBER, ("index",)),
      ("a", KEY, BOOL, ("payload.a",)),
      ("request.user.is_superuser", KEY, BOOL, ("request.user.is_superuser",)),
      ("count", MEASURE, NUMBER, ()))),
    ('events | stats countDistinct(serial_number) as machines by machine.tags[].name',
     (("machine.tags[].name", KEY, STRING, ("machine.tags[].name",)),
      ("machines", MEASURE, NUMBER, ("serial_number",)))),
    ('events | stats countDistinct(serial_number) as machines by machine.tags[where id > 5].name as tag',
     (("tag", KEY, STRING, ("machine.tags[].name",)),
      ("machines", MEASURE, NUMBER, ("serial_number",)))),
    ('events | stats count() by payload.`odd key`[0].`a\\`b`',
     (("payload.`odd key`[0].`a\\`b`", KEY, STRING, ("payload.`odd key`[0].`a\\`b`",)),
      ("count", MEASURE, NUMBER, ()))),
    ('events | stats count() by linked(Santa::Configuration, 18) as santa, probe(12) as matched',
     (("santa", KEY, BOOL, ()), ("matched", KEY, BOOL, ()), ("count", MEASURE, NUMBER, ()))),
    # a stats after a stats reads the columns of the first one
    ('events | stats count() as blocks by serial_number | stats count() as machines by blocks | sort blocks',
     (("blocks", KEY, NUMBER, ()), ("machines", MEASURE, NUMBER, ()))),
    ('events | stats min(created_at) as first_failure by serial_number'
     ' | stats count() as devices by dateTrunc(first_failure, 1d) as day',
     (("day", KEY, DATETIME, ("created_at",)), ("devices", MEASURE, NUMBER, ()))),
    ('events | stats count() as n by serial_number, dateTrunc(created_at, 1w) as week'
     ' | stats max(n) as worst by serial_number | stats count() as devices by worst',
     (("worst", KEY, NUMBER, ()), ("devices", MEASURE, NUMBER, ()))),
    ('events | stats count() as n by machine.platform | where machine.platform == "MACOS" and n > 10'
     ' | sort machine.platform, n desc | limit 5',
     (("machine.platform", KEY, STRING, ("machine.platform",)), ("n", MEASURE, NUMBER, ()))),
    ('events | stats count() as n by payload.reason | stats sum(n) as total, avg(n) as mean, min(n) as least,'
     ' max(n) where n > 1 as never',
     None),
    (HEARTBEATS,
     (("serial_number", KEY, STRING, ("serial_number",)),
      ("last_contact", MEASURE, DATETIME, ("created_at",)),
      ("mdm", MEASURE, DATETIME, ("created_at",)),
      ("osquery", MEASURE, DATETIME, ("created_at",)))),
    (HEARTBEATS
     + ' | where last_contact > now() - 7d and (mdm <= now() - 30d and mdm >= "2026-09-01" or osquery is not null)'
       ' | stats count() as devices, count() where mdm == last_contact as mdm_last'
       ' by (mdm > now() - 7d) as mdm_active, mdm is not null as mdm_known, dateTrunc(last_contact, 1d) as day',
     (("mdm_active", KEY, BOOL, ("created_at",)),
      ("mdm_known", KEY, BOOL, ("created_at",)),
      ("day", KEY, DATETIME, ("created_at",)),
      ("devices", MEASURE, NUMBER, ()),
      ("mdm_last", MEASURE, NUMBER, ()))),
    # paths
    ('events | where type == "santa_event" and created_at > now() - 1d | paths',
     (("path", KEY, STRING, EVENT_KEYS),
      ("kinds", MEASURE, STRING, EVENT_KEYS),
      ("events", MEASURE, NUMBER, ()),
      ("coverage", MEASURE, NUMBER, ()))),
    ('events | paths by type, dateTrunc(created_at, 1d) as day'
     ' | where path startswith "payload." and kinds == "string" and coverage < 0.5 | sort events desc, path'
     ' | limit 10',
     (("type", KEY, STRING, ("type",)),
      ("day", KEY, DATETIME, ("created_at",)),
      ("path", KEY, STRING, EVENT_KEYS),
      ("kinds", MEASURE, STRING, EVENT_KEYS),
      ("events", MEASURE, NUMBER, ()),
      ("coverage", MEASURE, NUMBER, ()))),
    ('events | paths | stats count() as paths, max(events) as most by kinds',
     (("kinds", KEY, STRING, EVENT_KEYS), ("paths", MEASURE, NUMBER, ()), ("most", MEASURE, NUMBER, ()))),
)

# a query whose rows are records
RECORDS = (
    'events',
    'events | where created_at > now() - 7d and type == "santa_event" | where payload.decision == "BLOCK_UNKNOWN"',
    'events | where serial_number == "C02EXAMPLE01" | sort created_at desc | limit 50',
    'events | where linked(Santa::Configuration, 18) | sort created_at desc | limit 50',
    'events | where linked(Mdm::Asset, "1234567", "STDQ") or linked("file", "sha256", "3f2a")',
    'events | where linked(Monolith::PkgInfoName, 42) or linked("munki_pkginfo_name", "Firefox")',
    'events | where linked("aple_team_id", "ABCD") and probe(12) and linked(Probes::ProbeSource, 12)',
    'events | where linked(Santa::Configuration, 18) == true and probe(0) == false',
    'events | where machine.tags[].name == "build" and machine.tags[].name in ("build", "ci")',
    'events | where machine.tags[].name != "build" and machine.tags[0].name not in ("build")',
    'events | where machine.tags[where name == "x" and id == 5] is not null',
    'events | where machine.tags[where name == "x" and id == 5].name startswith "x" and machine.tags is not null',
    'events | where machine is null or tags is not null or payload is null or request.geo.city_name is null',
    'events | where tags[] == "heartbeat" and tags[0] contains "heart" and probes[].pk == 12'
    ' and probes[0].name == "x"',
    'events | where probes[where pk == 12 and name startswith "a"] is not null and observer.hostname == "x"',
    'events | where payload.list[where id == 12 and tags[where x == 1] is not null] is not null and routing_key == 1',
    'events | where incident_updates[where severity > 100].incident_type == "munki_reinstall"'
    ' and incident_updates[].key.munki_pkginfo_name == "Firefox"',
    'events | where machine.osquery.principal_user.id > 5 and machine.`workspace-one`.principal_user.unique_id == "x"',
    'events | where request.method == "POST" and request.view startswith "mdm" and request.user.id == 1'
    ' and request.user.session.mfa_authenticated and not request.user.session.token_authenticated'
    ' and request.user.session.realm.pk == "x" and request.user.session.expiry_age > 3600',
    'events | where datetime(request.user.session.token.expiry) > now() - 1d'
    ' and request.user.session.token.expiry == "2026-12-01T10:00:00"',
    'events | where payload.list[] == "a" and payload.list[] == "b" and payload.list[where k == "a"].v == 1',
    'events | where request.user_agent contains "santactl" and not request.ip endswith ".1"',
    'events | where request.user.is_superuser and not request.user.is_superuser or request.user.is_superuser == true',
    'events | where machine.osquery.name == "x" and machine.`workspace-one`.name == "y" and machine.platform == "z"',
    'events | where coalesce(machine.osquery.name, machine.munki.name) == "build-07"',
    'events | where coalesce(payload.a, payload.b, "x") == "x" and coalesce(type, namespace) == "x"',
    'events | where coalesce(number(payload.a), payload.b, 0) > 1 and coalesce(created_at, now()) > "2026-01-01"',
    'events | where type == "zentral_audit" and datetime(payload.object.new_value.updated_at) > now() - 7d',
    'events | where created_at > "2026-12-01" and "2026-12-31" >= created_at and created_at + 1h < now() - 7d + 1h',
    'events | where created_at in ("2026-12-01", "2026-12-02") and datetime(created_at) == created_at',
    'events | where datetime(payload.t) + 1d > created_at'
    ' and dateTrunc(datetime(payload.t), 1w) == dateTrunc(now(), 1w)',
    'events | where dateTrunc(created_at, 1m) < now() and dateTrunc(created_at, 1h) < now()',
    'events | where payload.n == 4 and payload.n > 0.5 and payload.s == "4" and payload.b == true and 4 == payload.n',
    'events | where number(payload.n) > index and string(payload.a) == string(payload.b) and string(index) == id',
    'events | where payload.x in (1, 2) and payload.y not in (true) and type in ("santa_event") and index in (1, 2.5)',
    'events | where payload.x[] in ("a") and payload.x[0][1].y[] > 3 and number(payload.x[]) > 3',
    'events | where type < "m" and id >= namespace and index <= 3 and type startswith namespace',
    'events | where (payload.a is null) == true and (payload.a == 1) == (payload.b == 2)',
    'events | where (payload.a == 1) == payload.b in (1) and not not payload.a == 1',
    'events | where now() > "2026-01-01" and created_at < "2026-12-31 23:59:59.999999999+01:00"',
    'events | where coalesce(datetime(payload.t), "2026-01-01") > now()'
    ' and coalesce("2026-01-01T00:00Z", created_at, datetime(payload.t)) < "2027-01-01"',
    'events | sort created_at desc, type, index, number(payload.n) desc, string(payload.s), datetime(payload.t)',
    'events | sort created_at | limit 5 | sort type | limit 2 | where type == "santa_event"',
    'events | limit 1 | limit 2 | sort created_at',
)

# a query that the grammar accepts, and why the checker refuses it
REFUSED = (
    # the source
    ('nosuchsource | where a == 1', 'unknown source "nosuchsource"'),
    ('event | limit 1', 'unknown source "event", did you mean "events"?'),
    # the paths
    ('events | where typ == "x"', 'unknown field "typ", did you mean "type"?'),
    ('events | where x == 1', 'unknown field "x"'),
    ('events | where `odd key` == 1', 'unknown field "`odd key`"'),
    ('events | where request.user_agnt == "x"',
     'unknown field "request.user_agnt", did you mean "request.user_agent"?'),
    ('events | where request.user.name == "x"',
     'unknown field "request.user.name", did you mean "request.user.username"?'),
    ('events | where machine.tags[].nam == "x"',
     'unknown field "machine.tags[].nam", did you mean "machine.tags[].name"?'),
    ('events | where machine.tags[where nam == "x"] is not null',
     'unknown field "machine.tags[].nam", did you mean "machine.tags[].name"?'),
    ('events | where machine.tags.name == "x"', '`machine.tags` is an array: `machine.tags[]` selects its elements'),
    ('events | where tags.0 == "x"', '`tags` is an array: `tags[]` selects its elements'),
    ('events | where type.name == "x"', '`type` is a string: it has no key'),
    ('events | where machine.tags[].name.first == "x"', '`machine.tags[].name` is a string: it has no key'),
    ('events | where type[] == "x"', '`type` is a string, not an array'),
    ('events | where index[0] == 1', '`index` is a number, not an array'),
    ('events | where machine[0] == 1', '`machine` is an object, not an array'),
    ('events | where machine.tags[][].name == "x"', '`machine.tags[]` is an object, not an array'),
    ('events | where tags[where name == "x"] is not null',
     'the elements of `tags` have no key, and `[where …]` tests the keys of an element'),
    ('events | where tags == "x"', '`tags` is an array: `tags[]` selects its elements'),
    ('events | where machine.tags[where id == 5] == "x"',
     '`machine.tags[where …]` is an object: a longer path selects one of its values'),
    ('events | where machine == "x"', '`machine` is an object: a longer path selects one of its values'),
    ('events | where machine', '`machine` is an object: a longer path selects one of its values'),
    ('events | sort machine.tags', '`machine.tags` is an array: `machine.tags[]` selects its elements'),
    ('events | stats count() by tags', '`tags` is an array: `tags[]` selects its elements'),
    ('events | stats latest(machine) as m', '`machine` is an object: a longer path selects one of its values'),
    ('events | where number(tags) > 1', '`tags` is an array: `tags[]` selects its elements'),
    ('events | where tags in ("a")', '`tags` is an array: `tags[]` selects its elements'),
    ('events | where created_at > machine + 1d', '`machine` is an object: a longer path selects one of its values'),
    # the tests
    ('events | where true', 'true is a literal, not a test'),
    ('events | where "x"', '"x" is a literal, not a test'),
    ('events | where 4.5', '4.5 is a literal, not a test'),
    ('events | where type == "x" and false', 'false is a literal, not a test'),
    ('events | where not true', 'true is a literal, not a test'),
    ('events | where 1d', '1d is a duration: it comes after `+` or `-`, or is the unit of `dateTrunc()`'),
    ('events | where payload.a', '`payload.a` has no type, so it is not a test: a comparison is one'),
    ('events | where type', '`type` is a string, not a test'),
    ('events | where type == "x" or index', '`index` is a number, not a test'),
    ('events | where now()', '`now()` is a datetime, not a test'),
    ('events | where not number(payload.a)', '`number()` is a number, not a test'),
    ('events | where created_at + 1d', 'the result of `+` is a datetime, not a test'),
    ('events | stats count() where type as n', '`type` is a string, not a test'),
    ('events | where machine.tags[where name] is not null', '`name` is a string, not a test'),
    # the comparisons
    ('events | where payload.a == payload.b',
     '`payload.a` has no type: datetime(), number() or string() say how to read it'),
    ('events | where type == payload.b',
     '`payload.b` has no type: datetime(), number() or string() say how to read it'),
    ('events | where payload.t > now() - 7d',
     '`payload.t` has no type: datetime(), number() or string() say how to read it'),
    ('events | where payload.a startswith payload.b',
     '`payload.a` has no type: datetime(), number() or string() say how to read it'),
    ('events | where payload.a == (payload.b == 1)',
     '`payload.a` has no type: datetime(), number() or string() say how to read it'),
    ('events | where type == 4', '`type` is a string and 4 is a number'),
    ('events | where 4 == type', '4 is a number and `type` is a string'),
    ('events | where type < true', '`type` is a string and true is a bool'),
    ('events | where index == "4"', '`index` is a number and "4" is a string'),
    ('events | where number(payload.n) == "4"', '`number()` is a number and "4" is a string'),
    ('events | where created_at > 1700000000', '`created_at` is a datetime and 1700000000 is a number'),
    ('events | where created_at == type', '`created_at` is a datetime and `type` is a string'),
    ('events | where datetime(payload.t) > string(payload.s)',
     '`datetime()` is a datetime and `string()` is a string'),
    ('events | where (payload.a == 1) == "true"', 'a test is a bool and "true" is a string'),
    ('events | where request.user.is_superuser < true', '`<` orders datetimes, numbers and strings, and not bools'),
    ('events | where payload.a >= false', '`>=` orders datetimes, numbers and strings, and not bools'),
    ('events | where payload.a[] == payload.b[]',
     '`payload.a[]` and `payload.b[]` both select several values: a test compares the values of one path'),
    ('events | where machine.tags[].name == machine.meta_business_units[].name',
     '`machine.tags[].name` and `machine.meta_business_units[].name` both select several values: '
     'a test compares the values of one path'),
    ('events | where type contains 4', '`type` is a string and 4 is a number'),
    ('events | where payload.a contains 4', '`contains` takes two strings, and not a number'),
    ('events | where created_at contains "2026"', '`contains` takes two strings, and not a datetime'),
    ('events | where index not endswith 4', '`endswith` takes two strings, and not a number'),
    ('events | where payload.a in ("x", 1, true)',
     'the values of a list have one type, and not a bool, a number and a string'),
    ('events | where payload.a in (1d)',
     '1d is a duration: it comes after `+` or `-`, or is the unit of `dateTrunc()`'),
    ('events | where type in (1, 2)', '`type` is a string and the list has numbers'),
    ('events | where index in ("1")', '`index` is a number and the list has strings'),
    ('events | where created_at in (1, 2)', '`created_at` is a datetime and the list has numbers'),
    ('events | where (payload.a == 1) is null',
     'a test always has a value: `is null` is for a path, a column or a function'),
    ('events | where payload.a == payload.b is null',
     '`payload.a` has no type: datetime(), number() or string() say how to read it'),
    ('events | where linked(Santa::Configuration, 1) is not null',
     '`linked()` always has a value: `is null` is for a path, a column or a function'),
    ('events | where probe(12) is null',
     '`probe()` always has a value: `is null` is for a path, a column or a function'),
    ('events | where "x" is not null', '"x" always has a value: `is null` is for a path, a column or a function'),
    # the datetime arithmetic
    ('events | where (payload.count) + 1d > now()',
     '`+` takes a datetime, and `payload.count` has no type: datetime() says how to read it'),
    ('events | where ("2026-12-01") + 1d > now()', '`+` takes a datetime, and "2026-12-01" is a string'),
    ('events | where index - 1d > now()', '`-` takes a datetime, and `index` is a number'),
    ('events | where number(payload.n) + 1h > now()', '`+` takes a datetime, and `number()` is a number'),
    ('events | where (type == "x") + 1h > now()', '`+` takes a datetime, and a test is a bool'),
    # the functions
    ('events | where datetrunc(created_at, 1d) > now()', 'unknown function "datetrunc", did you mean "dateTrunc"?'),
    ('events | where toNumber(payload.a) > 1', 'unknown function "toNumber", did you mean "number"?'),
    ('events | where f(payload.a) > 1', 'unknown function "f"'),
    ('events | where Linked("file", 1)', 'unknown function "Linked", did you mean "linked"?'),
    ('events | stats countdistinct(serial_number) as n',
     'unknown function "countdistinct", did you mean "countDistinct"?'),
    ('events | where number() > 1', '`number()` takes 1 argument, and not 0'),
    ('events | where string(payload.a, payload.b) == "x"', '`string()` takes 1 argument, and not 2'),
    ('events | where now(1) > created_at', '`now()` takes no arguments, and not 1'),
    ('events | where coalesce(payload.a) == 1', '`coalesce()` takes 2 arguments or more, and not 1'),
    ('events | where dateTrunc(created_at) > now()', '`dateTrunc()` takes 2 arguments, and not 1'),
    ('events | stats count(type) as n', '`count()` takes no arguments, and not 1'),
    ('events | stats countDistinct() as n', '`countDistinct()` takes 1 argument, and not 0'),
    ('events | where coalesce(type, 4) == "x"',
     'the arguments of `coalesce()` have one type, and not a number and a string'),
    ('events | where coalesce(datetime(payload.t), string(payload.s)) > now()',
     'the arguments of `coalesce()` have one type, and not a datetime and a string'),
    ('events | where coalesce(datetime(payload.t), "2026-01-01", type) > now()',
     'the arguments of `coalesce()` have one type, and not a datetime and a string'),
    ('events | where coalesce(datetime(payload.t), "tomorrow") > now()',
     '"tomorrow" is not a datetime: ' + DATETIME_FORM),
    # a datetime in a query
    ('events | where created_at > "banana"', '"banana" is not a datetime: ' + DATETIME_FORM),
    ('events | where "2026-12-01T25:00" < created_at', '"2026-12-01T25:00" is not a datetime: ' + DATETIME_FORM),
    ('events | where created_at != "2026-02-30"', '"2026-02-30" is not a datetime: ' + DATETIME_FORM),
    ('events | where created_at > "3000-01-01"', '"3000-01-01" is not a datetime: ' + DATETIME_FORM),
    ('events | where datetime(payload.t) == "01/12/2026"', '"01/12/2026" is not a datetime: ' + DATETIME_FORM),
    ('events | where created_at in ("2026-12-01", "Dec 1 2026")',
     '"Dec 1 2026" is not a datetime: ' + DATETIME_FORM),
    ('events | where created_at + 1d > ""', '"" is not a datetime: ' + DATETIME_FORM),
    ('events | stats max(created_at) as last by serial_number | where last > "yesterday"',
     '"yesterday" is not a datetime: ' + DATETIME_FORM),
    ('events | stats count() by dateTrunc(created_at, 1d) as day | where day in ("2026-12-01", "1764547200")',
     '"1764547200" is not a datetime: ' + DATETIME_FORM),
    # two literals
    ('events | where 1 == 1', '1 and 1 are two literals: a test reads a path, a column or a function'),
    ('events | where "a" < "b"', '"a" and "b" are two literals: a test reads a path, a column or a function'),
    ('events | where "a" startswith "a"', '"a" and "a" are two literals: a test reads a path, a column or a function'),
    ('events | where true != false', 'true and false are two literals: a test reads a path, a column or a function'),
    ('events | where type == "x" or 1 > "a"',
     '1 and "a" are two literals: a test reads a path, a column or a function'),
    ('events | where "a" in ("a", "b")', '"a" is a literal: `in` tests a path, a column or a function'),
    ('events | where 4 not in (4)', '4 is a literal: `in` tests a path, a column or a function'),
    # the metadata
    ('events | where machine.osquery.nam == "x"',
     'unknown field "machine.osquery.nam", did you mean "machine.osquery.name"?'),
    ('events | where machine.platfrom == "MACOS"',
     '`machine.platfrom` is an object: a longer path selects one of its values'),
    ('events | where probes[].id == 12', 'unknown field "probes[].id"'),
    ('events | where probes[where id == 12] is not null', 'unknown field "probes[].id"'),
    ('events | where request.user.session.token.expiry > now()',
     '`request.user.session.token.expiry` has no type: datetime(), number() or string() say how to read it'),
    ('events | where request.user.session.token_authenticated == "true"',
     '`request.user.session.token_authenticated` is a bool and "true" is a string'),
    ('events | where objects.santa_configuration[] == "18"', 'unknown field "objects", did you mean "probes"?'),
    ('events | where coalesce(payload.a[], "x") == "x"',
     '`coalesce()` takes one value for each argument, and `payload.a[]` selects several'),
    ('events | where coalesce(type, machine.tags[].name) == "x"',
     '`coalesce()` takes one value for each argument, and `machine.tags[].name` selects several'),
    ('events | where number(1d) > 1', '1d is a duration: it comes after `+` or `-`, or is the unit of `dateTrunc()`'),
    ('events | where dateTrunc(payload.t, 1d) > now()',
     '`dateTrunc()` takes a datetime, and `payload.t` has no type: datetime() says how to read it'),
    ('events | where dateTrunc(type, 1d) > now()', '`dateTrunc()` takes a datetime, and `type` is a string'),
    ('events | where dateTrunc("2026-12-01", 1d) > now()',
     '`dateTrunc()` takes a datetime, and "2026-12-01" is a string'),
    ('events | where dateTrunc(created_at, 3d) > now()', 'the unit of `dateTrunc()` is 1m, 1h, 1d or 1w, and not 3d'),
    ('events | where dateTrunc(created_at, 1s) > now()', 'the unit of `dateTrunc()` is 1m, 1h, 1d or 1w, and not 1s'),
    ('events | where dateTrunc(created_at, 0d) > now()', 'the unit of `dateTrunc()` is 1m, 1h, 1d or 1w, and not 0d'),
    ('events | where dateTrunc(created_at, "1d") > now()',
     'the unit of `dateTrunc()` is 1m, 1h, 1d or 1w, and not "1d"'),
    ('events | where dateTrunc(created_at, payload.unit) > now()',
     'the unit of `dateTrunc()` is 1m, 1h, 1d or 1w, and not `payload.unit`'),
    ('events | where probe()', '`probe()` takes 1 argument, and not 0'),
    ('events | where probe("12")', '`probe()` takes a number, and "12" is a string'),
    ('events | where probe(payload.id)',
     '`probe()` takes a number, and `payload.id` has no type: number() says how to read it'),
    ('events | where probe(index)', '`probe()` takes the id of a probe, an integer without a sign'),
    ('events | where probe(1.5)', '`probe()` takes the id of a probe, an integer without a sign'),
    ('events | where probe(-1)', '`probe()` takes the id of a probe, an integer without a sign'),
    ('events | where probe(9223372036854775808)', '`probe()` takes the id of a probe, an integer without a sign'),
    ('events | where linked("", "")', '`linked()` takes an entity type or the key of an object, and "" is no key'),
    ('events | where linked(Santa::Config, 1)',
     'unknown entity type "Santa::Config", did you mean "Santa::Configuration"?'),
    ('events | where linked(Nosuch::Thing, 1)', 'unknown entity type "Nosuch::Thing"'),
    # the aggregates
    ('events | where count() > 1', '`count()` is an aggregate: a `stats` stage calls it, and nothing else does'),
    ('events | sort max(created_at)', '`max()` is an aggregate: a `stats` stage calls it, and nothing else does'),
    ('events | stats count() by latest(type) as t',
     '`latest()` is an aggregate: a `stats` stage calls it, and nothing else does'),
    ('events | stats max(count()) as n', '`count()` is an aggregate: a `stats` stage calls it, and nothing else does'),
    ('events | stats count() where count() > 1 as n',
     '`count()` is an aggregate: a `stats` stage calls it, and nothing else does'),
    ('events | stats now()',
     '`now()` is not an aggregate: a `stats` stage calls count(), countDistinct(), min(), max(), avg(), sum() '
     'or latest()'),
    ('events | stats dateTrunc(created_at, 1d) as n',
     '`dateTrunc()` is not an aggregate: a `stats` stage calls count(), countDistinct(), min(), max(), avg(), '
     'sum() or latest()'),
    ('events | stats max(payload.n) as m',
     '`max()` takes a datetime, a number or a string, and `payload.n` has no type: '
     'datetime(), number() or string() say how to read it'),
    ('events | stats min(request.user.is_superuser) as m',
     '`min()` takes a datetime, a number or a string, and `request.user.is_superuser` is a bool'),
    ('events | stats max(payload.a == 1) as m',
     '`max()` takes a datetime, a number or a string, and a test is a bool'),
    ('events | stats avg(type) as a', '`avg()` takes a number, and `type` is a string'),
    ('events | stats sum(created_at) as a', '`sum()` takes a number, and `created_at` is a datetime'),
    ('events | stats latest(payload.x) as x | stats max(x) as m',
     '`max()` takes a datetime, a number or a string, and `x` has no type: '
     'datetime(), number() or string() say how to read it'),
    # the names of the columns
    ('events | stats max(created_at)', '`max()` needs a name: `max(…) as <name>`'),
    ('events | stats countDistinct(serial_number) by type',
     '`countDistinct()` needs a name: `countDistinct(…) as <name>`'),
    ('events | stats count() by (type == "x")', 'a group key that is not a path needs a name: `… as <name>`'),
    ('events | stats count() by dateTrunc(created_at, 1d)',
     'a group key that is not a path needs a name: `… as <name>`'),
    ('events | stats count() by "x"', 'a group key that is not a path needs a name: `… as <name>`'),
    ('events | paths by number(payload.n)', 'a group key that is not a path needs a name: `… as <name>`'),
    ('events | stats count() by machine.tags[where id > 5].name',
     'the group key `machine.tags[where …].name` needs a name: `… as <name>`'),
    ('events | stats count() as n, max(created_at) as n',
     'two columns of `stats` have the name "n": `as` gives a column another name'),
    ('events | stats count(), count() where payload.a == 1',
     'two columns of `stats` have the name "count": `as` gives a column another name'),
    ('events | stats count() as n by type | stats count() by n as count',
     'two columns of `stats` have the name "count": `as` gives a column another name'),
    ('events | stats count() as count by type | stats count() by count',
     'two columns of `stats` have the name "count": `as` gives a column another name'),
    ('events | stats count() as type by type',
     'two columns of `stats` have the name "type": `as` gives a column another name'),
    ('events | stats count() by payload.a as x, payload.b as x',
     'two columns of `stats` have the name "x": `as` gives a column another name'),
    ('events | stats count() by payload.a, payload.a',
     'two columns of `stats` have the name "payload.a": `as` gives a column another name'),
    ('events | stats count() by payload.a, payload.`a`',
     'two columns of `stats` have the name "payload.a": `as` gives a column another name'),
    ('events | paths by payload.a as x, payload.b as x',
     'two columns of `paths` have the name "x": `as` gives a column another name'),
    ('events | paths by type as path',
     'two columns of `paths` have the name "path": `as` gives a column another name'),
    ('events | paths by payload.kinds as kinds',
     'two columns of `paths` have the name "kinds": `as` gives a column another name'),
    # the rows after a stats
    ('events | stats count() by serial_number | where payload.decision == "x"',
     'unknown column "payload.decision": the rows after `stats` have serial_number and count'),
    ('events | stats count() as n | where type == "x"', 'unknown column "type": the rows after `stats` have n'),
    ('events | stats count() as blocks by serial_number | sort block',
     'unknown column "block", did you mean "blocks"?'),
    ('events | stats count() by machine.tags[].name | where machine.tags[where id == 1].name == "x"',
     'unknown column "machine.tags[where …].name", did you mean "machine.tags[].name"?'),
    ('events | stats count() by machine.platform | where machine.platform.x == 1',
     'unknown column "machine.platform.x", did you mean "machine.platform"?'),
    ('events | paths | where type == "x"',
     'unknown column "type": the rows after `paths` have path, kinds, events and coverage'),
    ('events | stats count() | where linked(Santa::Configuration, 1)',
     '`linked()` needs linked objects, and the rows after `stats` have none'),
    ('events | stats count() | where probe(12)',
     '`probe()` needs probe matches, and the rows after `stats` have none'),
    ('events | stats count() as n by type | stats latest(n) as l',
     '`latest()` needs a time, and the rows after `stats` have none'),
    ('events | paths | stats latest(path) as l', '`latest()` needs a time, and the rows after `paths` have none'),
    ('events | where machine.tags[where linked(Santa::Configuration, 1)] is not null',
     '`linked()` needs linked objects, and the elements of an array have none'),
    ('events | where probes[where probe(12)] is not null',
     '`probe()` needs probe matches, and the elements of an array have none'),
    ('machines | where linked("file", "sha256", "x")',
     '`linked()` needs linked objects, and the rows of `machines` have none'),
    ('machines | where probe(12)', '`probe()` needs probe matches, and the rows of `machines` have none'),
    ('machines | stats latest(serial_number) as s', '`latest()` needs a time, and the rows of `machines` have none'),
    # sort
    ('events | sort payload.n',
     '`sort` orders datetimes, numbers and strings, and `payload.n` has no type: '
     'datetime(), number() or string() say how to read it'),
    ('events | sort request.user.is_superuser',
     '`sort` orders datetimes, numbers and strings, and `request.user.is_superuser` is a bool'),
    ('events | sort linked(Santa::Configuration, 1)',
     '`sort` orders datetimes, numbers and strings, and `linked()` is a bool'),
    ('events | sort tags[]', 'a `sort` key has one value for each row, and `tags[]` selects several'),
    ('events | stats latest(tags[]) as t | sort t',
     'a `sort` key has one value for each row, and `t` selects several'),
    # keep
    ('events | keep payloads', 'unknown key "payloads", did you mean "payload"?'),
    ('events | keep `odd key`', 'unknown key "odd key"'),
    ('events | keep payload | keep type', 'unknown key "type"'),
    ('events | keep payload | where type == "x"', 'unknown field "type"'),
    ('events | keep payload | sort created_at', 'unknown field "created_at"'),
    ('events | stats count() | keep count',
     '`keep` prunes a record, and the rows after `stats` are columns: `stats` gives the columns that it names'),
    ('events | paths | keep path',
     '`keep` prunes a record, and the rows after `paths` are columns: `paths` gives the columns that it names'),
    # paths
    ('events | where type == "x" | paths | paths', 'only `where` stages come before `paths`'),
    ('events | stats count() | paths', 'only `where` stages come before `paths`'),
    ('events | keep payload | paths', 'only `where` stages come before `paths`'),
    ('events | sort created_at | paths', 'only `where` stages come before `paths`'),
    ('events | limit 10 | paths', 'only `where` stages come before `paths`'),
    ('events | where type == "x" | limit 10 | where index == 1 | paths', 'only `where` stages come before `paths`'),
    # limit
    ('events | limit 10 | stats count()',
     'a `limit` ahead of a `stats` takes the first rows of an order: a `sort` comes before it'),
    ('events | limit 10 | sort created_at | stats count()',
     'a `limit` ahead of a `stats` takes the first rows of an order: a `sort` comes before it'),
    ('events | stats count() as n by serial_number | limit 10 | stats count() by n',
     'a `limit` ahead of a `stats` takes the first rows of an order: a `sort` comes before it'),
    ('events | sort created_at | stats count() as n by serial_number | where n > 1 | limit 10 | stats count() by n',
     'a `limit` ahead of a `stats` takes the first rows of an order: a `sort` comes before it'),
)

# a query, and the paths that its result gives away
DISCLOSED = (
    ('events', EVENT_KEYS),
    ('events | where payload.decision == "BLOCK_UNKNOWN" | sort created_at desc | limit 50', EVENT_KEYS),
    ('events | limit 1 | keep payload', ("payload",)),
    ('events | keep type, created_at | keep created_at, created_at', ("created_at",)),
    ('events | paths', EVENT_KEYS),
    ('events | paths by type | where path startswith "payload."', EVENT_KEYS),
    ('events | paths | stats count() as paths, max(events) as most', ()),
    ('events | stats count()', ()),
    ('events | stats count() where payload.status == "failure" as failures', ()),
    ('events | stats countDistinct(serial_number) as devices', ()),
    ('events | stats countDistinct(payload.executing_user) where payload.decision == "BLOCK" as users', ()),
    ('events | stats count() by type', ()),
    ('events | stats count() by dateTrunc(created_at, 1d) as day', ()),
    ('events | stats count() by dateTrunc(datetime(payload.execution_time), 1d) as day', ()),
    ('events | stats count() by (payload.executing_user == "alice") as alice, request.user.is_superuser', ()),
    ('events | where payload.executing_user == "alice" and payload.decision == "BLOCK_UNKNOWN"'
     ' | stats count() by dateTrunc(created_at, 1d) as day', ()),
    ('events | stats count() by created_at', ("created_at",)),
    ('events | stats count() by serial_number', ("serial_number",)),
    ('events | stats count() by payload.executing_user', ("payload.executing_user",)),
    ('events | stats count() by request.user.username, machine.platform, machine.tags[].name, string(type) as t',
     ("request.user.username", "machine.platform", "machine.tags[].name", "type")),
    ('events | stats count() by coalesce(machine.osquery.name, machine.munki.name) as name',
     ("machine.osquery.name", "machine.munki.name")),
    ('events | stats count() by machine.tags[where id > 5].name as tag', ("machine.tags[].name",)),
    ('events | stats min(created_at) as first', ("created_at",)),
    ('events | stats max(number(payload.n)) as n, sum(payload.m) as m, avg(index) as i',
     ("payload.n", "payload.m", "index")),
    ('events | stats latest(type) as t, latest(payload.os_version) where machine.platform == "MACOS" as v',
     ("type", "payload.os_version")),
    ('events | stats count() as n, max(created_at) as last by type', ("created_at",)),
    # only the columns of the last stage are in the result
    ('events | stats count() as blocks by serial_number | stats count() as machines by blocks', ()),
    ('events | stats count() as blocks by serial_number | stats count() as machines by blocks | sort blocks'
     ' | limit 3', ()),
    ('events | stats min(created_at) as first_failure by serial_number'
     ' | stats count() as devices by dateTrunc(first_failure, 1d) as day', ()),
    ('events | stats min(created_at) as first_failure by serial_number'
     ' | stats count() as devices by first_failure', ("created_at",)),
    ('events | stats count() as n by serial_number | stats max(n) as worst, count() as devices', ()),
    ('events | stats count() as n by serial_number | stats count() by serial_number', ("serial_number",)),
    ('events | stats count() as n by serial_number | sort n desc | limit 10 | stats count() by serial_number as s',
     ("serial_number",)),
    ('events | stats latest(payload.user) as user by serial_number | stats count() by user', ("payload.user",)),
    ('events | stats max(string(payload.user)) as user by serial_number | stats max(user) as last',
     ("payload.user",)),
    ('events | stats countDistinct(payload.user) as users by type | stats sum(users) as s by type', ()),
    ('events | stats count() by type | stats count() as types by type', ()),
    ('events | stats count() by dateTrunc(created_at, 1d) as day | stats count() as days by day', ()),
    ('events | stats latest(request.user.is_superuser) as su by serial_number | stats count() by su', ()),
    ('events | stats latest(request.user.is_superuser) as su by type', ("request.user.is_superuser",)),
    (HEARTBEATS, ("serial_number", "created_at")),
    (HEARTBEATS + ' | stats count() as known, count() where last_contact > now() - 7d as active,'
                  ' count() where mdm is not null and mdm == last_contact as mdm_last'
                  ' by (osquery > now() - 7d) as osquery_active', ()),
)

# a query, and every path that it reads
READ = (
    ('events | where created_at > now() - 7d and type == "santa_event" | where payload.decision == "BLOCK_UNKNOWN"'
     ' | stats count() as n by serial_number | sort n desc | limit 20',
     ("created_at", "type", "payload.decision", "serial_number")),
    ('events | stats countDistinct(payload.user) where payload.decision == "BLOCK" as users',
     ("payload.user", "payload.decision")),
    ('events | where machine.tags[where name == "x" and id == 5].name is not null | stats count()',
     ("machine.tags[].name", "machine.tags[].id")),
    ('events | where machine.tags[where id == 5] is not null and payload.a[0].`b c`[].d == 1 | stats count()',
     ("machine.tags[].id", "machine.tags[]", "payload.a[0].`b c`[].d")),
    ('events | where payload.list[where k == "a" and sub[where x == 1].y == 2].v == 1 | stats count()',
     ("payload.list[].k", "payload.list[].sub[].x", "payload.list[].sub[].y", "payload.list[].v")),
    ('events | where coalesce(machine.osquery.name, machine.munki.name) == "x" | sort number(payload.n)'
     ' | limit 3 | stats count()',
     ("machine.osquery.name", "machine.munki.name", "payload.n")),
    ('events | where linked(Santa::Configuration, 18) and probe(12) | stats count()', ()),
    ('events | stats max(created_at) as last by serial_number | where last > now() - 7d | stats count() by last',
     ("created_at", "serial_number")),
    ('events | where type == "x" | keep payload, type', ("type", "payload")),
    ('events | where payload.a == 1', ("payload.a",) + EVENT_KEYS),
    ('events | where type == "x" | paths by request.user.username',
     ("type", "request.user.username", "created_at", "id", "index", "namespace", "tags", "routing_key",
      "serial_number", "observer", "request", "machine", "probes", "incident_updates", "payload")),
)

SANTA = frozenset(("santa_event", "santa_postflight", "santa_preflight"))

# the tests of a query, and the types of the events that it reads
NARROWED = (
    ('events', EVENT_TYPES),
    ('events | where payload.a == 1', EVENT_TYPES),
    ('events | where type == "santa_event"', {"santa_event"}),
    ('events | where "santa_event" == type', {"santa_event"}),
    ('events | where type == "nosuchtype"', set()),
    ('events | where type != "santa_event"', EVENT_TYPES - {"santa_event"}),
    ('events | where not type == "santa_event"', EVENT_TYPES - {"santa_event"}),
    ('events | where not not type == "santa_event"', {"santa_event"}),
    ('events | where type in ("santa_event", "mdm_request", "nosuchtype")', {"santa_event", "mdm_request"}),
    ('events | where type not in ("santa_event", "mdm_request")', EVENT_TYPES - {"santa_event", "mdm_request"}),
    ('events | where type startswith "santa_"', SANTA),
    ('events | where type not startswith "santa_"', EVENT_TYPES - SANTA),
    ('events | where type endswith "_request"', {"mdm_request", "munki_request", "osquery_request"}),
    ('events | where type contains "ta_p"', {"santa_postflight", "santa_preflight"}),
    ('events | where type == "santa_event" or type == "mdm_request"', {"santa_event", "mdm_request"}),
    ('events | where type == "santa_event" and type == "mdm_request"', set()),
    ('events | where type startswith "santa_" and type != "santa_event"', SANTA - {"santa_event"}),
    ('events | where type startswith "santa_" | where type != "santa_event" | where payload.a == 1',
     SANTA - {"santa_event"}),
    ('events | where type == "santa_event" and payload.a == 1', {"santa_event"}),
    ('events | where type == "santa_event" or payload.a == 1', EVENT_TYPES),
    ('events | where not (type == "santa_event" and payload.a == 1)', EVENT_TYPES),
    ('events | where not (type == "santa_event" or payload.a == 1)', EVENT_TYPES),
    ('events | where not (type == "santa_event" or type startswith "mdm")',
     EVENT_TYPES - {"santa_event", "mdm_request"}),
    ('events | where (type == "santa_event" or payload.a == 1) and type startswith "santa_"', SANTA),
    # what the checker does not work out leaves every type
    ('events | where type < "m"', EVENT_TYPES),
    ('events | where type == namespace', EVENT_TYPES),
    ('events | where string(type) == "santa_event"', EVENT_TYPES),
    ('events | where "santa_event" startswith type', EVENT_TYPES),
    ('events | where machine.type == "santa_event"', EVENT_TYPES),
    ('events | where payload.list[where type == "santa_event"] is not null', EVENT_TYPES),
    ('events | where (type == "santa_event") == true', EVENT_TYPES),
    ('events | where type startswith "santa_" | sort created_at | keep type | where type == "santa_event"',
     {"santa_event"}),
    # a test after a limit, a stats or a paths narrows the result, not the rows that the query reads
    ('events | where type startswith "santa_" | sort created_at | limit 5 | where type == "santa_event"', SANTA),
    ('events | limit 5 | where type == "santa_event"', EVENT_TYPES),
    ('events | where type startswith "santa_" | stats count() where type == "santa_event" as n by type', SANTA),
    ('events | where type startswith "santa_" | stats count() by type | where type == "santa_event"', SANTA),
    ('events | where type startswith "santa_" | paths by type | where type == "santa_event"', SANTA),
)


def linked(type, *args):
    return LinkedObject(type, args)


SANTA_18 = linked("Santa::Configuration", "18")
MACHINE_A = linked("Inventory::Machine", "A")
MACHINE_B = linked("Inventory::Machine", "B")
ASSET = linked("Mdm::Asset", "1234567", "STDQ")

# the tests of a query, and the sets of linked objects that every row it reads has one of
LINKED = (
    ('events', ()),
    ('events | where type == "santa_event"', ()),
    ('events | where linked(Santa::Configuration, 18)', ({SANTA_18},)),
    ('events | where linked(Santa::Configuration, "18")', ({SANTA_18},)),
    ('events | where linked(Mdm::Asset, "1234567", "STDQ")', ({ASSET},)),
    ('events | where linked(Mdm::Asset, 1234567, "STDQ")', ({ASSET},)),
    ('events | where serial_number == "A"', ({MACHINE_A},)),
    ('events | where "A" == serial_number', ({MACHINE_A},)),
    ('events | where linked(Inventory::Machine, "A")', ({MACHINE_A},)),
    ('events | where serial_number in ("A", "B")', ({MACHINE_A, MACHINE_B},)),
    ('events | where serial_number == "A" or serial_number == "B" or linked(Santa::Configuration, 18)',
     ({MACHINE_A, MACHINE_B, SANTA_18},)),
    ('events | where serial_number == "A" and linked(Santa::Configuration, 18)', ({MACHINE_A}, {SANTA_18})),
    ('events | where serial_number == "A" | where linked(Santa::Configuration, 18) | where serial_number == "A"',
     ({MACHINE_A}, {SANTA_18})),
    ('events | where (serial_number == "A" or linked(Santa::Configuration, 18))'
     ' and linked(Mdm::Asset, "1234567", "STDQ") and type == "x"',
     ({MACHINE_A, SANTA_18}, {ASSET})),
    ('events | where serial_number == "A" and type == "x"'
     ' or serial_number == "B" and linked(Santa::Configuration, 18)',
     ({MACHINE_A, MACHINE_B}, {MACHINE_A, SANTA_18})),
    # what does not name an object of a known type leaves every row
    ('events | where linked("file", "sha256", "3f2a")', ()),
    ('events | where probe(12)', ()),
    ('events | where linked(Santa::Configuration, 18) or linked("file", "sha256", "3f2a")', ()),
    ('events | where linked(Santa::Configuration, 18) or type == "x"', ()),
    ('events | where not linked(Santa::Configuration, 18)', ()),
    ('events | where serial_number != "A"', ()),
    ('events | where serial_number not in ("A", "B")', ()),
    ('events | where serial_number startswith "A"', ()),
    ('events | where serial_number > "A"', ()),
    ('events | where serial_number == id', ()),
    ('events | where payload == "A" and tags[] == "A" and machine.tags[0].name in ("A")', ()),
    ('events | where linked(Santa::Configuration, 18) == true', ()),
    ('events | where machine.tags[where name == "A"] is not null', ()),
    ('machines | where serial_number == "A"', ()),
    ('events | where serial_number == "A" | sort created_at | where linked(Santa::Configuration, 18)',
     ({MACHINE_A}, {SANTA_18})),
    # a test after a limit, a stats or a paths narrows the result, not the rows that the query reads
    ('events | where serial_number == "A" | sort created_at | limit 5 | where linked(Santa::Configuration, 18)',
     ({MACHINE_A},)),
    ('events | where serial_number == "A" | stats count() where linked(Santa::Configuration, 18) as n'
     ' by serial_number | where serial_number == "B"',
     ({MACHINE_A},)),
)

# a query, and what it probably gets wrong
WARNED = (
    ('events | where type == "santa_evnt"',
     ('"santa_evnt" is not a known value of `type`, did you mean "santa_event"?',)),
    ('events | where "MDM_Request" == type',
     ('"MDM_Request" is not a known value of `type`, did you mean "mdm_request"?',)),
    ('events | where type != "old_module_event"', ('"old_module_event" is not a known value of `type`',)),
    ('events | where type in ("santa_event", "mdm_reqest", "x")',
     ('"mdm_reqest" is not a known value of `type`, did you mean "mdm_request"?',
      '"x" is not a known value of `type`')),
    ('events | where type not in ("x") | stats count() where type == "x" as n, count() where type == "" as m',
     ('"x" is not a known value of `type`', '"" is not a known value of `type`')),
    ('events | stats count() by (type == "santa_evnt") as santa | sort count',
     ('"santa_evnt" is not a known value of `type`, did you mean "santa_event"?',)),
    # what is not the test of a value of the list
    ('events | where type == "santa_event" and type in ("mdm_request", "zentral_audit")', ()),
    ('events | where type startswith "nosuch" or type < "nosuch" or type contains "nosuch"', ()),
    ('events | where type == namespace and namespace == "nosuch" and payload.type == "nosuch"', ()),
    ('events | where machine.type == "nosuch" and string(type) == "nosuch"', ()),
    ('events | stats count() by type | where type == "nosuch"', ()),
    ('events | where type == 4 or true', None),
)

RELATIVE = (
    'events | where created_at > now() - 7d',
    'events | where datetime(payload.t) <= now()',
    'events | sort dateTrunc(now(), 1d)',
    'events | stats count() where created_at > now() - 1d as n',
    'events | stats count() by (created_at > now() - 1d) as recent',
    'events | stats max(created_at) as last by serial_number | where last < now() - 30d',
    'events | where payload.list[where name == "x" and id == 5 or datetime(created_at) > now()] is not null',
    'events | paths by dateTrunc(coalesce(datetime(payload.t), now()), 1d) as day',
)

ABSOLUTE = (
    'events',
    'events | where created_at > "2026-12-01" and created_at + 1h < "2026-12-31"',
    'events | where payload.now == 1 and payload.`now()` == 2',
    'events | stats count() by dateTrunc(created_at, 1d) as now',
)


class ZQLCheckerTestCase(SimpleTestCase):
    maxDiff = None

    def assert_refused(self, text, message):
        with self.assertRaises(ZQLCheckError) as cm:
            check_text(text)
        self.assertEqual(str(cm.exception), message)

    # the result

    def test_checked_query(self):
        query = parse('events | where type == "santa_event" | limit 1')
        checked = check(query, SOURCES)
        self.assertIsInstance(checked, CheckedQuery)
        self.assertIs(checked.query, query)
        self.assertIs(checked.source, EVENTS)

    def test_checked_query_of_another_source(self):
        checked = check_text('machines | where apps[where name == "Firefox" and version startswith "1"] is not null')
        self.assertIs(checked.source, MACHINES)
        self.assertEqual([column.name for column in checked.output.columns], ["serial_number", "apps", "extra_facts"])
        self.assertEqual(checked.field_values, {})

    def test_registered_sources_by_default(self):
        with self.assertRaises(ZQLCheckError) as cm:
            check(parse("nosuchsource"))
        self.assertEqual(str(cm.exception), 'unknown source "nosuchsource"')

    def test_grammar_corpus_is_checked_or_refused(self):
        checked = 0
        for text in ACCEPTED_QUERIES:
            with self.subTest(query=text):
                try:
                    check_text(text)
                except ZQLCheckError:
                    continue
                checked += 1
        self.assertGreater(checked, 50)

    def test_not_a_node(self):
        with self.assertRaises(TypeError):
            check(ast.Query("events", (ast.Where(ast.Comparison("a", ast.ComparisonOperator.EQ, "b")),)), SOURCES)
        with self.assertRaises(TypeError):
            check(ast.Query("events", (ast.String("a"),)), SOURCES)

    # records

    def test_records(self):
        for text in RECORDS:
            with self.subTest(query=text):
                output = check_text(text).output
                self.assertIs(output.kind, RowKind.RECORD)
                self.assertTrue(output.complete)
                self.assertEqual(tuple(column.name for column in output.columns), EVENT_KEYS)

    def test_record_columns(self):
        output = check_text("events").output
        self.assertEqual(
            [(column.name, column.type) for column in output.columns],
            [("created_at", DATETIME), ("id", STRING), ("index", NUMBER), ("type", STRING), ("namespace", STRING),
             ("tags", None), ("routing_key", None), ("serial_number", STRING), ("observer", None), ("request", None),
             ("machine", None), ("probes", None), ("incident_updates", None),
             ("payload", None)],
        )
        for column in output.columns:
            with self.subTest(column=column.name):
                self.assertIs(column.role, Role.FIELD)
                self.assertEqual(column.paths, (column.name,))
                self.assertEqual(column.discloses, (column.name,))
                self.assertFalse(column.many)

    def test_keep(self):
        for text, keys in (
            ('events | keep payload', ("payload",)),
            ('events | keep payload, payload', ("payload",)),
            # the keys are in the order of a row, not of the stage
            ('events | where type == "santa_event" | keep payload, type, created_at',
             ("created_at", "type", "payload")),
            ('events | keep payload, type, created_at | sort created_at | keep type, payload | where type == "x"',
             ("type", "payload")),
            ('events | keep serial_number, machine | where linked(Santa::Configuration, 18) and probe(12)',
             ("serial_number", "machine")),
        ):
            with self.subTest(query=text):
                output = check_text(text).output
                self.assertIs(output.kind, RowKind.RECORD)
                self.assertFalse(output.complete)
                self.assertEqual(tuple(column.name for column in output.columns), keys)

    # aggregates

    def test_aggregates(self):
        for text, columns in AGGREGATES:
            with self.subTest(query=text):
                output = check_text(text).output
                self.assertIs(output.kind, RowKind.AGGREGATE)
                self.assertFalse(output.complete)
                if columns is not None:
                    self.assertEqual(
                        tuple((column.name, column.role, column.type, column.paths) for column in output.columns),
                        columns,
                    )

    def test_columns_with_several_values(self):
        for text, expected in (
            ('events | stats latest(machine.tags[].name) as names, latest(type) as last_type,'
             ' max(number(payload.list[])) as n, countDistinct(tags[]) as tags by machine.tags[].id',
             {"machine.tags[].id": False, "names": True, "last_type": False, "n": False, "tags": False}),
            ('events | paths', {"path": False, "kinds": True, "events": False, "coverage": False}),
        ):
            with self.subTest(query=text):
                columns = check_text(text).output.columns
                self.assertEqual({column.name: column.many for column in columns}, expected)

    def test_test_on_column_with_several_values(self):
        check_text('events | stats latest(machine.tags[].name) as names by serial_number'
                   ' | where names == "build" and names in ("build", "ci") | stats count() by names')

    # refusals

    def test_refused(self):
        for text, message in REFUSED:
            with self.subTest(query=text):
                self.assert_refused(text, message)

    def test_refused_queries_parse(self):
        for text, _ in REFUSED:
            with self.subTest(query=text):
                self.assertIsInstance(parse(text), ast.Query)

    def test_unknown_function_hint_for_each_function(self):
        for name in FUNCTIONS:
            with self.subTest(function=name):
                wrong = name.swapcase()
                self.assert_refused(f"events | where {wrong}(payload.a) == 1",
                                    f'unknown function "{wrong}", did you mean "{name}"?')

    def test_aggregate_outside_stats_for_each_aggregate(self):
        for function in FUNCTIONS.values():
            with self.subTest(function=function.name):
                text = f"events | where {function.name}(created_at) > now()"
                if function.aggregate:
                    self.assert_refused(
                        text, f"`{function.name}()` is an aggregate: a `stats` stage calls it, and nothing else does"
                    )
                else:
                    self.assert_refused(
                        f"events | stats {function.name}(created_at) as c",
                        f"`{function.name}()` is not an aggregate: a `stats` stage calls count(), countDistinct(), "
                        "min(), max(), avg(), sum() or latest()",
                    )

    # the facts

    def test_discloses_paths(self):
        for text, paths in DISCLOSED:
            with self.subTest(query=text):
                self.assertEqual(check_text(text).discloses_paths, paths)

    def test_discloses_paths_is_not_the_paths_of_the_columns(self):
        checked = check_text('events | stats countDistinct(payload.user) as users by type')
        self.assertEqual([column.paths for column in checked.output.columns], [("type",), ("payload.user",)])
        self.assertEqual(checked.discloses_paths, ())

    def test_reads_paths(self):
        for text, paths in READ:
            with self.subTest(query=text):
                self.assertEqual(check_text(text).reads_paths, paths)

    def test_reads_paths_has_discloses_paths(self):
        for text, _ in DISCLOSED:
            with self.subTest(query=text):
                checked = check_text(text)
                self.assertLessEqual(set(checked.discloses_paths), set(checked.reads_paths))
                self.assertEqual(len(set(checked.reads_paths)), len(checked.reads_paths))

    def test_field_values(self):
        for text, types in NARROWED:
            with self.subTest(query=text):
                self.assertEqual(check_text(text).field_values, {"type": frozenset(types)})

    def test_linked_objects(self):
        for text, sets in LINKED:
            with self.subTest(query=text):
                self.assertEqual(check_text(text).linked_objects, tuple(frozenset(objects) for objects in sets))

    def test_linked_objects_of_a_long_or(self):
        def get_text(count):
            return "events | where " + " or ".join(
                f'serial_number == "A{i}" and linked(Santa::Configuration, {i})' for i in range(count)
            )

        self.assertEqual(len(check_text(get_text(4)).linked_objects), 16)
        self.assertEqual(check_text(get_text(5)).linked_objects, ())

    def test_warnings(self):
        for text, warnings in WARNED:
            with self.subTest(query=text):
                if warnings is None:
                    with self.assertRaises(ZQLCheckError):
                        check_text(text)
                else:
                    self.assertEqual(check_text(text).warnings, warnings)

    def test_no_warning(self):
        for text in RECORDS:
            with self.subTest(query=text):
                self.assertEqual(check_text(text).warnings, ())

    def test_has_relative_time(self):
        for text in RELATIVE:
            with self.subTest(query=text):
                self.assertTrue(check_text(text).has_relative_time)
        for text in ABSOLUTE:
            with self.subTest(query=text):
                self.assertFalse(check_text(text).has_relative_time)
