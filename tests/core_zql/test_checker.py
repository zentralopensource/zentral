import re
import tracemalloc
from unittest.mock import patch
from django.test import SimpleTestCase
from zentral.core.zql import ast
from zentral.core.zql.checker import (MAX_COLUMN_PATHS, MAX_FILTERED_PATH_LENGTH, MAX_LINKED_OBJECTS, MAX_PATH_PARTS,
                                      MAX_UNKNOWN_VALUES, MAX_WARNINGS, CheckedQuery, Checker, LinkedObject, Role,
                                      RowKind, check, did_you_mean, merge)
from zentral.core.zql.errors import ZQLCheckError
from zentral.core.zql.parser import parse
from zentral.core.zql.registry import FUNCTIONS, PATHS, STAGES, Type
from zentral.core.zql.sources import RowType, Scalar, Source
from .test_grammar import ACCEPTED_QUERIES
from .utils import EVENT_TYPES, EVENTS, MACHINES, SOURCES, build_sources, check_text


EVENT_KEYS = ("created_at", "id", "index", "type", "namespace", "tags", "routing_key", "serial_number", "observer",
              "request", "machine", "probes", "incident_updates", "payload")

BOOL, DATETIME, NUMBER, STRING = Type.BOOL, Type.DATETIME, Type.NUMBER, Type.STRING
KEY, MEASURE = Role.GROUP_KEY, Role.MEASURE

DATETIME_FORM = (
    'Write a datetime as "2026-12-01", "2026-12-01 10:30" or "2026-12-01T10:30:00Z". '
    'Use a year from 1900 to 2262.'
)

NO_TYPE = '`{0}` has no type. Write `bool({0})`, `datetime({0})`, `number({0})` or `string({0})`.'

NO_TYPE_TO_ORDER = '`{0}` has no type. Write `datetime({0})`, `number({0})` or `string({0})`.'

NO_ORDER = (
    'The order of `{0}` is not known, because its group key has no type. '
    'Write `by datetime({1}) as <name>`, `by number({1}) as <name>` or `by string({1}) as <name>`.'
)

STRING_GROUP_KEY = '`{}` is a string here, because its group key has no type. Write `by {} as <name>`.'

HEARTBEATS = (
    'events | where tags[] == "heartbeat" and type in ("mdm_request", "osquery_request")'
    ' and serial_number != "" and created_at <= now() + 1h'
    ' | stats max(created_at) as last_contact, max(created_at) where type == "mdm_request" as mdm,'
    ' max(created_at) where type == "osquery_request" as osquery by serial_number'
)

# a query, and the name, the role, the type and the paths of each column of its rows
AGGREGATES = (
    ('events | stats count() by bool(payload.a) as a | where coalesce(a, false) or a == true', None),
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
     ' latest(coalesce(string(payload.os_version), "")) as last_os_version,'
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
     (("tag", KEY, STRING, ("machine.tags[].name", "machine.tags[].id")),
      ("machines", MEASURE, NUMBER, ("serial_number",)))),
    ('events | stats latest(payload.list[where k == "a" and tags[where x == 1] is not null and v > 1].v) as v'
     ' by (payload.list[where secret == "x"] is not null) as a',
     (("a", KEY, BOOL, ("payload.list[]", "payload.list[].secret")),
      ("v", MEASURE, None, ("payload.list[].v", "payload.list[].k", "payload.list[].tags[]",
                            "payload.list[].tags[].x")))),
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
    # a group key without a type is ordered when the query says how to read it
    ('events | stats count() by number(payload.n) as n, string(payload.s) as s, coalesce(string(payload.a), "") as a'
     ' | sort n desc, s, a | stats max(n) as last_n, min(s) as first_s, max(a) as last_a',
     (("last_n", MEASURE, NUMBER, ("payload.n",)),
      ("first_s", MEASURE, STRING, ("payload.s",)),
      ("last_a", MEASURE, STRING, ("payload.a",)))),
    ('events | stats count() by payload.s | sort string(payload.s) | stats max(string(payload.s)) as s',
     (("s", MEASURE, STRING, ("payload.s",)),)),
    ('events | stats count() by datetime(payload.t) as t, string(payload.u) as u'
     ' | where t > now() - 7d and datetime(u) > now() - 7d | stats max(t) as t, max(datetime(u)) as u',
     (("t", MEASURE, DATETIME, ("payload.t",)), ("u", MEASURE, DATETIME, ("payload.u",)))),
    # it is a string for all the rest, and a literal says how to read it, as it does in a row of the source
    ('events | stats count() by payload.a, payload.b, type | where payload.a == payload.b and payload.a > "x"'
     ' and "x" <= payload.b and payload.a startswith type and payload.a in ("y", "z")'
     ' | stats countDistinct(payload.b) as n by payload.a',
     (("payload.a", KEY, STRING, ("payload.a",)), ("n", MEASURE, NUMBER, ("payload.b",)))),
    # paths
    ('events | where type == "santa_event" and created_at > now() - 1d | paths',
     (("path", KEY, STRING, ()),
      ("kinds", MEASURE, STRING, ()),
      ("events", MEASURE, NUMBER, ()),
      ("coverage", MEASURE, NUMBER, ()))),
    ('events | paths by type, dateTrunc(created_at, 1d) as day'
     ' | where path startswith "payload." and kinds == "string" and coverage < 0.5 | sort events desc, path'
     ' | limit 10',
     (("type", KEY, STRING, ("type",)),
      ("day", KEY, DATETIME, ("created_at",)),
      ("path", KEY, STRING, ()),
      ("kinds", MEASURE, STRING, ()),
      ("events", MEASURE, NUMBER, ()),
      ("coverage", MEASURE, NUMBER, ()))),
    ('events | paths | stats count() as paths, max(events) as most by kinds',
     (("kinds", KEY, STRING, ()), ("paths", MEASURE, NUMBER, ()), ("most", MEASURE, NUMBER, ()))),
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
    'events | where bool(payload.a) and not bool(payload.b) and bool(payload.c) is null and bool(payload.d[])',
    'events | where coalesce(bool(payload.a), true) and coalesce(request.user.is_superuser, payload.b == true)',
    'events | where coalesce(payload.a, payload.b) == "x" and coalesce(type, string(payload.a), "x") == "x"',
    'events | where coalesce(number(payload.a), number(payload.b), 0) > 1'
    ' and coalesce(created_at, now()) > "2026-01-01"',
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
    'events | where created_at > datetime("2026-12-01") and dateTrunc(datetime("2026-12-01T10:30Z"), 1d) < now()',
    'events | where coalesce(datetime(payload.t), "2026-01-01") > now()'
    ' and coalesce("2026-01-01T00:00Z", created_at, datetime(payload.t)) < "2027-01-01"',
    'events | sort created_at desc, type, index, number(payload.n) desc, string(payload.s), datetime(payload.t)',
    'events | sort created_at | limit 5 | sort type | limit 2 | where type == "santa_event"',
    'events | limit 1 | limit 2 | sort created_at',
)

# a query that the grammar accepts, and why the checker refuses it
REFUSED = (
    # the source
    ('nosuchsource | where a == 1', 'Unknown source "nosuchsource".'),
    ('event | limit 1', 'Unknown source "event". Did you mean "events"?'),
    # the paths
    ('events | where typ == "x"', 'Unknown field "typ". Did you mean "type"?'),
    ('events | where x == 1', 'Unknown field "x".'),
    ('events | where `odd key` == 1', 'Unknown field "`odd key`".'),
    ('events | where request.user_agnt == "x"',
     'Unknown field "request.user_agnt". Did you mean "request.user_agent"?'),
    ('events | where request.user.name == "x"',
     'Unknown field "request.user.name". Did you mean "request.user.username"?'),
    ('events | where machine.tags[].nam == "x"',
     'Unknown field "machine.tags[].nam". Did you mean "machine.tags[].name"?'),
    ('events | where machine.tags[where nam == "x"] is not null',
     'Unknown field "machine.tags[].nam". Did you mean "machine.tags[].name"?'),
    ('events | where machine.tags.name == "x"',
     '`machine.tags` is an array. Write `machine.tags[]` to select its elements.'),
    ('events | where tags.0 == "x"', '`tags` is an array. Write `tags[]` to select its elements.'),
    ('events | where type.name == "x"', '`type` is a string. It has no keys.'),
    ('events | where machine.tags[].name.first == "x"', '`machine.tags[].name` is a string. It has no keys.'),
    ('events | where type[] == "x"', '`type` is a string, not an array.'),
    ('events | where index[0] == 1', '`index` is a number, not an array.'),
    ('events | where machine[0] == 1', '`machine` is an object, not an array.'),
    ('events | where machine.tags[][].name == "x"', '`machine.tags[]` is an object, not an array.'),
    ('events | where tags[where name == "x"] is not null',
     '`[where …]` tests the keys of an element. The elements of `tags` have no keys. Compare `tags[]` with a value.'),
    ('events | where tags == "x"', '`tags` is an array. Write `tags[]` to select its elements.'),
    ('events | where machine.tags[where id == 5] == "x"',
     '`machine.tags[where …]` is an object. Write a longer path to select one of its values.'),
    ('events | where machine == "x"', '`machine` is an object. Write a longer path to select one of its values.'),
    ('events | where machine', '`machine` is an object. Write a longer path to select one of its values.'),
    ('events | sort machine.tags', '`machine.tags` is an array. Write `machine.tags[]` to select its elements.'),
    ('events | stats count() by tags', '`tags` is an array. Write `tags[]` to select its elements.'),
    ('events | stats latest(machine) as m',
     '`machine` is an object. Write a longer path to select one of its values.'),
    ('events | where number(tags) > 1', '`tags` is an array. Write `tags[]` to select its elements.'),
    ('events | where tags in ("a")', '`tags` is an array. Write `tags[]` to select its elements.'),
    ('events | where created_at > machine + 1d',
     '`machine` is an object. Write a longer path to select one of its values.'),
    # the tests
    ('events | where true', '`true` is a literal, not a test.'),
    ('events | where "x"', '"x" is a literal, not a test.'),
    ('events | where 4.5', '4.5 is a literal, not a test.'),
    ('events | where type == "x" and false', '`false` is a literal, not a test.'),
    ('events | where not true', '`true` is a literal, not a test.'),
    ('events | where 1d', '1d is a duration. Write it after `+` or `-`, or as the unit of `dateTrunc()`.'),
    ('events | where payload.a',
     '`payload.a` is not a test. Compare it with a value, for example `payload.a == true`.'),
    ('events | where coalesce(payload.a, payload.b)',
     '`coalesce()` is not a test. Compare it with a value, for example `coalesce(…) == true`.'),
    ('events | where type', '`type` is a string, not a test. Compare it with a value.'),
    ('events | where type == "x" or index', '`index` is a number, not a test. Compare it with a value.'),
    ('events | where now()', '`now()` is a datetime, not a test. Compare it with a value.'),
    ('events | where not number(payload.a)', '`number()` is a number, not a test. Compare it with a value.'),
    ('events | where created_at + 1d', 'The result of `+` is a datetime, not a test. Compare it with a value.'),
    ('events | stats count() where type as n', '`type` is a string, not a test. Compare it with a value.'),
    ('events | where machine.tags[where name] is not null',
     '`name` is a string, not a test. Compare it with a value.'),
    # the comparisons
    ('events | where payload.a == payload.b',
     NO_TYPE.format('payload.a')),
    ('events | where type == payload.b',
     '`payload.b` has no type. Write `string(payload.b)`.'),
    ('events | where payload.t > now() - 7d',
     '`payload.t` has no type. Write `datetime(payload.t)`.'),
    ('events | where payload.a startswith payload.b',
     '`payload.a` has no type. Write `string(payload.a)`.'),
    ('events | where payload.a < payload.b', NO_TYPE_TO_ORDER.format('payload.a')),
    ('events | where payload.a < (payload.b == 1)',
     '`<` orders datetimes, numbers and strings. It does not order bools.'),
    ('events | where payload.a == (payload.b == 1)',
     '`payload.a` has no type. Write `bool(payload.a)`.'),
    ('events | where type == 4', '`type` is a string, and 4 is a number. They must have the same type.'),
    ('events | where 4 == type', '4 is a number, and `type` is a string. They must have the same type.'),
    ('events | where type == true', '`type` is a string, and `true` is a bool. They must have the same type.'),
    ('events | where type < true', '`<` orders datetimes, numbers and strings. It does not order bools.'),
    ('events | where index == "4"', '`index` is a number, and "4" is a string. They must have the same type.'),
    ('events | where number(payload.n) == "4"',
     '`number()` is a number, and "4" is a string. They must have the same type.'),
    ('events | where created_at > 1700000000',
     '`created_at` is a datetime, and 1700000000 is a number. They must have the same type.'),
    ('events | where created_at == type',
     '`created_at` is a datetime, and `type` is a string. They must have the same type.'),
    ('events | where datetime(payload.t) > string(payload.s)',
     '`datetime()` is a datetime, and `string()` is a string. They must have the same type.'),
    ('events | where (payload.a == 1) == "true"',
     'A test is a bool, and "true" is a string. They must have the same type.'),
    ('events | where request.user.is_superuser < true',
     '`<` orders datetimes, numbers and strings. It does not order bools.'),
    ('events | where payload.a >= false', '`>=` orders datetimes, numbers and strings. It does not order bools.'),
    ('events | where payload.a[] == payload.b[]',
     '`payload.a[]` and `payload.b[]` both select several values. Only one side of a test can select several values.'),
    ('events | where machine.tags[].name == machine.meta_business_units[].name',
     '`machine.tags[].name` and `machine.meta_business_units[].name` both select several values. Only one side '
     'of a test can select several values.'),
    ('events | where type contains 4', '`type` is a string, and 4 is a number. They must have the same type.'),
    ('events | where payload.a contains 4', '`contains` needs two strings. The query gives a number.'),
    ('events | where created_at contains "2026"', '`contains` needs two strings. The query gives a datetime.'),
    ('events | where index not endswith 4', '`endswith` needs two strings. The query gives a number.'),
    ('events | where payload.a in ("x", 1, true)',
     'The values of a list must have the same type. This list has a bool, a number and a string.'),
    ('events | where payload.a in (1d)',
     '1d is a duration. Write it after `+` or `-`, or as the unit of `dateTrunc()`.'),
    ('events | where type in (1, 2)', '`type` is a string, and the list has numbers. They must have the same type.'),
    ('events | where index in ("1")', '`index` is a number, and the list has strings. They must have the same type.'),
    ('events | where created_at in (1, 2)',
     '`created_at` is a datetime, and the list has numbers. They must have the same type.'),
    ('events | where (payload.a == 1) is null',
     'A test always has a value. Use `is null` with a value that can be missing.'),
    ('events | where payload.a == payload.b is null',
     NO_TYPE.format('payload.a')),
    ('events | where linked(Santa::Configuration, 1) is not null',
     '`linked()` always has a value. Use `is null` with a value that can be missing.'),
    ('events | where probe(12) is null',
     '`probe()` always has a value. Use `is null` with a value that can be missing.'),
    ('events | where "x" is not null', '"x" always has a value. Use `is null` with a value that can be missing.'),
    # the datetime arithmetic
    ('events | where (payload.count) + 1d > now()',
     '`+` needs a datetime. `payload.count` has no type. Write `datetime(payload.count)`.'),
    ('events | where ("2026-12-01") + 1d > now()', '`+` needs a datetime. "2026-12-01" is a string.'),
    ('events | where index - 1d > now()', '`-` needs a datetime. `index` is a number.'),
    ('events | where number(payload.n) + 1h > now()', '`+` needs a datetime. `number()` is a number.'),
    ('events | where (type == "x") + 1h > now()', '`+` needs a datetime. A test is a bool.'),
    # the functions
    ('events | where datetrunc(created_at, 1d) > now()', 'Unknown function "datetrunc". Did you mean "dateTrunc"?'),
    ('events | where toNumber(payload.a) > 1', 'Unknown function "toNumber". Did you mean "number"?'),
    ('events | where f(payload.a) > 1', 'Unknown function "f".'),
    ('events | where Linked("file", 1)', 'Unknown function "Linked". Did you mean "linked"?'),
    ('events | stats countdistinct(serial_number) as n',
     'Unknown function "countdistinct". Did you mean "countDistinct"?'),
    ('events | where number() > 1', '`number()` takes 1 argument. The query gives 0.'),
    ('events | where string(payload.a, payload.b) == "x"', '`string()` takes 1 argument. The query gives 2.'),
    ('events | where now(1) > created_at', '`now()` takes no arguments. The query gives 1.'),
    ('events | where coalesce(payload.a) == 1', '`coalesce()` takes 2 arguments or more. The query gives 1.'),
    ('events | where dateTrunc(created_at) > now()', '`dateTrunc()` takes 2 arguments. The query gives 1.'),
    ('events | stats count(type) as n', '`count()` takes no arguments. The query gives 1.'),
    ('events | stats countDistinct() as n', '`countDistinct()` takes 1 argument. The query gives 0.'),
    ('events | where coalesce(type, 4) == "x"',
     'The values in `coalesce()` must have the same type. The query gives a number and a string.'),
    ('events | where coalesce(datetime(payload.t), string(payload.s)) > now()',
     'The values in `coalesce()` must have the same type. The query gives a datetime and a string.'),
    ('events | where coalesce(datetime(payload.t), "2026-01-01", type) > now()',
     'The values in `coalesce()` must have the same type. The query gives a datetime and a string.'),
    # a value without a type beside a value that has one: is another value than a number missing, or not?
    ('events | where coalesce(payload.a, 1) == 1',
     'The values in `coalesce()` must have the same type. `payload.a` has no type, and another value '
     'is a number. Write `number(payload.a)`.'),
    ('events | where coalesce("x", type, payload.a) is null',
     'The values in `coalesce()` must have the same type. `payload.a` has no type, and another value '
     'is a string. Write `string(payload.a)`.'),
    ('events | where coalesce(payload.t, "2026-01-01", created_at) > now()',
     'The values in `coalesce()` must have the same type. `payload.t` has no type, and another value '
     'is a datetime. Write `datetime(payload.t)`.'),
    ('events | where coalesce(payload.a, true)',
     'The values in `coalesce()` must have the same type. `payload.a` has no type, and another value is a bool. '
     'Write `bool(payload.a)`.'),
    ('events | where coalesce(payload.a, false)',
     'The values in `coalesce()` must have the same type. `payload.a` has no type, and another value is a bool. '
     'Write `bool(payload.a)`.'),
    ('events | where coalesce(payload.a, payload.b, true)',
     'The values in `coalesce()` must have the same type. `payload.a` has no type, and another value is a bool. '
     'Write `bool(payload.a)`.'),
    ('events | where coalesce(request.user.is_superuser, payload.a, true)',
     'The values in `coalesce()` must have the same type. `payload.a` has no type, and another value is a bool. '
     'Write `bool(payload.a)`.'),
    ('events | where coalesce(request.user.is_superuser, payload.a)',
     'The values in `coalesce()` must have the same type. `payload.a` has no type, and another value is a bool. '
     'Write `bool(payload.a)`.'),
    # a test is false for a missing value, and not null: a default after it is never used
    ('events | where coalesce(payload.a == true, true)',
     'A test always has a value. `coalesce()` never reads the values after it. For a default, read the value '
     'with `bool()`, for example `coalesce(bool(<path>), true)`.'),
    ('events | where coalesce(payload.a == true, request.user.is_superuser)',
     'A test always has a value. `coalesce()` never reads the values after it. For a default, read the value '
     'with `bool()`, for example `coalesce(bool(<path>), true)`.'),
    ('events | where coalesce(request.user.is_superuser, payload.a is null, true)',
     'A test always has a value. `coalesce()` never reads the values after it. For a default, read the value '
     'with `bool()`, for example `coalesce(bool(<path>), true)`.'),
    ('events | where coalesce(linked(Santa::Configuration, 1), true)',
     '`linked()` always has a value. `coalesce()` never reads the values after it. For a default, read the value'
     ' with `bool()`, for example `coalesce(bool(<path>), true)`.'),
    ('events | where coalesce(bool(payload.a == true), true)',
     '`bool()` always has a value. `coalesce()` never reads the values after it. For a default, read the value '
     'with `bool()`, for example `coalesce(bool(<path>), true)`.'),
    ('events | where coalesce(probe(12), true)',
     '`probe()` always has a value. `coalesce()` never reads the values after it. For a default, read the value '
     'with `bool()`, for example `coalesce(bool(<path>), true)`.'),
    ('events | where coalesce(coalesce(payload.a, payload.b), 1) == 1',
     'The values in `coalesce()` must have the same type. `coalesce()` has no type, and another value '
     'is a number. Write `number(coalesce(…))`.'),
    ('events | stats latest(payload.a) as a by payload.b | where coalesce(a, payload.b) == "5"',
     'The values in `coalesce()` must have the same type. `a` has no type, and another value '
     'is a string. Write `string(a)`.'),
    ('events | where coalesce(datetime(payload.t), "tomorrow") > now()',
     '"tomorrow" is not a datetime. ' + DATETIME_FORM),
    # a datetime in a query
    ('events | where created_at > "banana"', '"banana" is not a datetime. ' + DATETIME_FORM),
    ('events | where "2026-12-01T25:00" < created_at', '"2026-12-01T25:00" is not a datetime. ' + DATETIME_FORM),
    ('events | where created_at != "2026-02-30"', '"2026-02-30" is not a datetime. ' + DATETIME_FORM),
    ('events | where created_at > "3000-01-01"', '"3000-01-01" is not a datetime. ' + DATETIME_FORM),
    ('events | where datetime(payload.t) == "01/12/2026"', '"01/12/2026" is not a datetime. ' + DATETIME_FORM),
    ('events | where created_at in ("2026-12-01", "Dec 1 2026")',
     '"Dec 1 2026" is not a datetime. ' + DATETIME_FORM),
    ('events | where created_at + 1d > ""', '"" is not a datetime. ' + DATETIME_FORM),
    ('events | stats max(created_at) as last by serial_number | where last > "yesterday"',
     '"yesterday" is not a datetime. ' + DATETIME_FORM),
    ('events | stats count() by dateTrunc(created_at, 1d) as day | where day in ("2026-12-01", "1764547200")',
     '"1764547200" is not a datetime. ' + DATETIME_FORM),
    ('events | where created_at > datetime("yesterday")', '"yesterday" is not a datetime. ' + DATETIME_FORM),
    ('events | where dateTrunc(datetime("last week"), 1d) < created_at',
     '"last week" is not a datetime. ' + DATETIME_FORM),
    ('events | stats count() by datetime("1764547200") as t', '"1764547200" is not a datetime. ' + DATETIME_FORM),
    # two literals
    ('events | where 1 == 1', '1 and 1 are two literals. A test must read a path, a column or a function.'),
    ('events | where "a" < "b"', '"a" and "b" are two literals. A test must read a path, a column or a function.'),
    ('events | where "a" startswith "a"',
     '"a" and "a" are two literals. A test must read a path, a column or a function.'),
    ('events | where true != false',
     '`true` and `false` are two literals. A test must read a path, a column or a function.'),
    ('events | where type == "x" or 1 > "a"',
     '1 and "a" are two literals. A test must read a path, a column or a function.'),
    ('events | where "a" in ("a", "b")', '"a" is a literal. `in` must test a path, a column or a function.'),
    ('events | where 4 not in (4)', '4 is a literal. `in` must test a path, a column or a function.'),
    # the metadata
    ('events | where machine.osquery.nam == "x"',
     'Unknown field "machine.osquery.nam". Did you mean "machine.osquery.name"?'),
    ('events | where machine.platfrom == "MACOS"',
     '`machine.platfrom` is an object. Write a longer path to select one of its values.'),
    ('events | where probes[].id == 12', 'Unknown field "probes[].id".'),
    ('events | where probes[where id == 12] is not null', 'Unknown field "probes[].id".'),
    ('events | where request.user.session.token.expiry > now()',
     '`request.user.session.token.expiry` has no type. Write `datetime(request.user.session.token.expiry)`.'),
    ('events | where request.user.session.token_authenticated == "true"',
     '`request.user.session.token_authenticated` is a bool, and "true" is a string. They must have the same type.'),
    ('events | where objects.santa_configuration[] == "18"', 'Unknown field "objects". Did you mean "probes"?'),
    ('events | where coalesce(payload.a[], "x") == "x"',
     '`coalesce()` needs one value for each argument. `payload.a[]` selects several values.'),
    ('events | where coalesce(type, machine.tags[].name) == "x"',
     '`coalesce()` needs one value for each argument. `machine.tags[].name` selects several values.'),
    ('events | where number(1d) > 1', '1d is a duration. Write it after `+` or `-`, or as the unit of `dateTrunc()`.'),
    ('events | where dateTrunc(payload.t, 1d) > now()',
     '`dateTrunc()` needs a datetime. `payload.t` has no type. Write `datetime(payload.t)`.'),
    ('events | where dateTrunc(type, 1d) > now()', '`dateTrunc()` needs a datetime. `type` is a string.'),
    ('events | where dateTrunc("2026-12-01", 1d) > now()',
     '`dateTrunc()` needs a datetime. "2026-12-01" is a string.'),
    ('events | where dateTrunc(created_at, 3d) > now()',
     'The unit of `dateTrunc()` must be 1m, 1h, 1d or 1w. 3d is not one of them.'),
    ('events | where dateTrunc(created_at, 1s) > now()',
     'The unit of `dateTrunc()` must be 1m, 1h, 1d or 1w. 1s is not one of them.'),
    ('events | where dateTrunc(created_at, 0d) > now()',
     'The unit of `dateTrunc()` must be 1m, 1h, 1d or 1w. 0d is not one of them.'),
    ('events | where dateTrunc(created_at, "1d") > now()',
     'The unit of `dateTrunc()` must be 1m, 1h, 1d or 1w. "1d" is not one of them.'),
    ('events | where dateTrunc(created_at, payload.unit) > now()',
     'The unit of `dateTrunc()` must be 1m, 1h, 1d or 1w. `payload.unit` is not one of them.'),
    ('events | where probe()', '`probe()` takes 1 argument. The query gives 0.'),
    ('events | where probe("12")',
     '`probe()` needs the ID of a probe. Write an integer without a sign, for example `probe(12)`.'),
    ('events | where probe(payload.id)',
     '`probe()` needs the ID of a probe. Write an integer without a sign, for example `probe(12)`.'),
    ('events | where probe(number(payload.id))',
     '`probe()` needs the ID of a probe. Write an integer without a sign, for example `probe(12)`.'),
    ('events | where probe(index)',
     '`probe()` needs the ID of a probe. Write an integer without a sign, for example `probe(12)`.'),
    ('events | where probe(1.5)',
     '`probe()` needs the ID of a probe. Write an integer without a sign, for example `probe(12)`.'),
    ('events | where probe(-1)',
     '`probe()` needs the ID of a probe. Write an integer without a sign, for example `probe(12)`.'),
    ('events | where probe(9223372036854775808)',
     '`probe()` needs the ID of a probe. Write an integer without a sign, for example `probe(12)`.'),
    ('events | where linked("", "")', '`linked()` needs an entity type or the key of an object. "" is not a key.'),
    ('events | where linked(Santa::Config, 1)',
     'Unknown entity type "Santa::Config". Did you mean "Santa::Configuration"?'),
    ('events | where linked(Nosuch::Thing, 1)', 'Unknown entity type "Nosuch::Thing".'),
    # the aggregates
    ('events | where count() > 1', '`count()` is an aggregate. Only a `stats` stage can call it.'),
    ('events | sort max(created_at)', '`max()` is an aggregate. Only a `stats` stage can call it.'),
    ('events | stats count() by latest(type) as t',
     '`latest()` is an aggregate. Only a `stats` stage can call it.'),
    ('events | stats max(count()) as n', '`count()` is an aggregate. Only a `stats` stage can call it.'),
    ('events | stats count() where count() > 1 as n',
     '`count()` is an aggregate. Only a `stats` stage can call it.'),
    ('events | stats now()',
     '`now()` is not an aggregate. A `stats` stage can only call count(), countDistinct(), min(), max(), avg(), '
     'sum() or latest().'),
    ('events | stats dateTrunc(created_at, 1d) as n',
     '`dateTrunc()` is not an aggregate. A `stats` stage can only call count(), countDistinct(), min(), max(), '
     'avg(), sum() or latest().'),
    ('events | stats max(payload.n) as m',
     '`max()` needs a datetime, a number or a string. ' + NO_TYPE_TO_ORDER.format('payload.n')),
    ('events | stats min(request.user.is_superuser) as m',
     '`min()` needs a datetime, a number or a string. `request.user.is_superuser` is a bool.'),
    ('events | stats max(payload.a == 1) as m',
     '`max()` needs a datetime, a number or a string. A test is a bool.'),
    ('events | stats avg(type) as a', '`avg()` needs a number. `type` is a string.'),
    ('events | stats sum(created_at) as a', '`sum()` needs a number. `created_at` is a datetime.'),
    ('events | stats latest(payload.x) as x | stats max(x) as m',
     '`max()` needs a datetime, a number or a string. ' + NO_TYPE_TO_ORDER.format('x')),
    ('events | stats max("payload.n") as m',
     '"payload.n" is a literal. `max()` must read a path, a column or a function.'),
    ('events | stats countDistinct("serial_number") as devices',
     '"serial_number" is a literal. `countDistinct()` must read a path, a column or a function.'),
    ('events | stats sum(1) as n', '1 is a literal. `sum()` must read a path, a column or a function.'),
    ('events | stats avg("x") as a', '"x" is a literal. `avg()` must read a path, a column or a function.'),
    ('events | stats latest(true) as l', '`true` is a literal. `latest()` must read a path, a column or a function.'),
    # the names of the columns
    ('events | stats max(created_at)', '`max()` needs a name. Write `max(…) as <name>`.'),
    ('events | stats countDistinct(serial_number) by type',
     '`countDistinct()` needs a name. Write `countDistinct(…) as <name>`.'),
    ('events | stats count() by (type == "x")', 'A group key that is not a path needs a name. Write `… as <name>`.'),
    ('events | stats count() by dateTrunc(created_at, 1d)',
     'A group key that is not a path needs a name. Write `… as <name>`.'),
    ('events | stats count() by "x"', '"x" is a literal. A group key must be a path, a column or a function.'),
    ('events | stats count() by type, 1 as one',
     '1 is a literal. A group key must be a path, a column or a function.'),
    ('events | paths by true as x', '`true` is a literal. A group key must be a path, a column or a function.'),
    ('events | paths by number(payload.n)', 'A group key that is not a path needs a name. Write `… as <name>`.'),
    ('events | stats count() by machine.tags[where id > 5].name',
     'The group key `machine.tags[where …].name` needs a name. Write `… as <name>`.'),
    ('events | stats count() as n, max(created_at) as n',
     'Two columns of `stats` have the name "n". Use `as` to give one of them another name.'),
    ('events | stats count(), count() where payload.a == 1',
     'Two columns of `stats` have the name "count". Use `as` to give one of them another name.'),
    ('events | stats count() as n by type | stats count() by n as count',
     'Two columns of `stats` have the name "count". Use `as` to give one of them another name.'),
    ('events | stats count() as count by type | stats count() by count',
     'Two columns of `stats` have the name "count". Use `as` to give one of them another name.'),
    ('events | stats count() as type by type',
     'Two columns of `stats` have the name "type". Use `as` to give one of them another name.'),
    ('events | stats count() by payload.a as x, payload.b as x',
     'Two columns of `stats` have the name "x". Use `as` to give one of them another name.'),
    ('events | stats count() by payload.a, payload.a',
     'Two columns of `stats` have the name "payload.a". Use `as` to give one of them another name.'),
    ('events | stats count() by payload.a, payload.`a`',
     'Two columns of `stats` have the name "payload.a". Use `as` to give one of them another name.'),
    ('events | paths by payload.a as x, payload.b as x',
     'Two columns of `paths` have the name "x". Use `as` to give one of them another name.'),
    ('events | paths by type as path',
     'Two columns of `paths` have the name "path". Use `as` to give one of them another name.'),
    ('events | paths by payload.kinds as kinds',
     'Two columns of `paths` have the name "kinds". Use `as` to give one of them another name.'),
    # the rows after a stats
    ('events | stats count() by serial_number | where payload.decision == "x"',
     'Unknown column "payload.decision". The rows after `stats` have these columns: serial_number and count.'),
    ('events | stats count() as n | where type == "x"',
     'Unknown column "type". The rows after `stats` have these columns: n.'),
    ('events | stats count() as blocks by serial_number | sort block',
     'Unknown column "block". Did you mean "blocks"?'),
    ('events | stats count() by machine.tags[].name | where machine.tags[where id == 1].name == "x"',
     'Unknown column "machine.tags[where …].name". Did you mean "machine.tags[].name"?'),
    ('events | stats count() by machine.platform | where machine.platform.x == 1',
     'Unknown column "machine.platform.x". Did you mean "machine.platform"?'),
    ('events | paths | where type == "x"',
     'Unknown column "type". The rows after `paths` have these columns: path, kinds, events and coverage.'),
    ('events | stats count() | where linked(Santa::Configuration, 1)',
     '`linked()` needs linked objects. The rows after `stats` have none.'),
    ('events | stats count() | where probe(12)',
     '`probe()` needs probe matches. The rows after `stats` have none.'),
    ('events | stats count() as n by type | stats latest(n) as l',
     '`latest()` needs a time. The rows after `stats` have none.'),
    ('events | paths | stats latest(path) as l', '`latest()` needs a time. The rows after `paths` have none.'),
    ('events | where machine.tags[where linked(Santa::Configuration, 1)] is not null',
     '`linked()` needs linked objects. The elements of an array have none.'),
    ('events | where probes[where probe(12)] is not null',
     '`probe()` needs probe matches. The elements of an array have none.'),
    ('machines | where linked("file", "sha256", "x")',
     '`linked()` needs linked objects. The rows of `machines` have none.'),
    ('machines | where probe(12)', '`probe()` needs probe matches. The rows of `machines` have none.'),
    ('machines | stats latest(serial_number) as s', '`latest()` needs a time. The rows of `machines` have none.'),
    # sort
    ('events | sort payload.n',
     '`sort` orders datetimes, numbers and strings. ' + NO_TYPE_TO_ORDER.format('payload.n')),
    ('events | sort request.user.is_superuser',
     '`sort` orders datetimes, numbers and strings. `request.user.is_superuser` is a bool.'),
    ('events | sort linked(Santa::Configuration, 1)',
     '`sort` orders datetimes, numbers and strings. `linked()` is a bool.'),
    ('events | sort "created_at" desc | limit 10',
     '"created_at" is a literal. `sort` must order by a path, a column or a function.'),
    ('events | sort type, 1 | limit 10 | stats count()',
     '1 is a literal. `sort` must order by a path, a column or a function.'),
    ('events | stats count() by payload.n | sort payload.n desc | limit 5',
     '`sort` orders datetimes, numbers and strings. ' + NO_ORDER.format('payload.n', 'payload.n')),
    ('events | paths by payload.n as n | sort events, n',
     '`sort` orders datetimes, numbers and strings. ' + NO_ORDER.format('n', '…')),
    ('events | stats count() by payload.n | stats count() as c by payload.n as n | sort n',
     '`sort` orders datetimes, numbers and strings. ' + NO_ORDER.format('n', '…')),
    ('events | stats count() by payload.a, payload.b | sort coalesce(payload.a, payload.b)',
     '`sort` orders datetimes, numbers and strings. ' + NO_ORDER.format('coalesce()', '…')),
    ('events | stats count() as n by payload.n | stats max(payload.n) as m',
     '`max()` needs a datetime, a number or a string. ' + NO_ORDER.format('payload.n', 'payload.n')),
    ('events | stats count() by payload.a, payload.b | where payload.a < payload.b',
     NO_ORDER.format('payload.a', 'payload.a')),
    ('events | stats count() by payload.a, type | where type >= payload.a',
     'The order of `payload.a` is not known, because its group key has no type. '
     'Write `by string(payload.a) as <name>`.'),
    ('events | stats count() by payload.t | where payload.t > now() - 7d',
     STRING_GROUP_KEY.format('payload.t', 'datetime(payload.t)')),
    # a group key without a type is a string, and it is too late to read it as a number
    ('events | stats count() by payload.n | where number(payload.n) > 5',
     '`number()` needs a number. ' + STRING_GROUP_KEY.format('payload.n', 'number(payload.n)')),
    ('events | stats count() by payload.n | sort number(payload.n) desc',
     '`number()` needs a number. ' + STRING_GROUP_KEY.format('payload.n', 'number(payload.n)')),
    ('events | stats count() by payload.n as n | stats max(number(n)) as m',
     '`number()` needs a number. ' + STRING_GROUP_KEY.format('n', 'number(…)')),
    ('events | stats count() by payload.a, payload.b | where number(coalesce(payload.a, payload.b)) == 5',
     '`number()` needs a number. ' + STRING_GROUP_KEY.format('coalesce()', 'number(…)')),
    ('events | stats count() by payload.n | stats avg(payload.n) as a',
     '`avg()` needs a number. ' + STRING_GROUP_KEY.format('payload.n', 'number(payload.n)')),
    ('events | stats count() by payload.n | stats sum(payload.n) as a',
     '`sum()` needs a number. ' + STRING_GROUP_KEY.format('payload.n', 'number(payload.n)')),
    ('events | stats count() by payload.n | where payload.n > 5',
     STRING_GROUP_KEY.format('payload.n', 'number(payload.n)')),
    ('events | stats count() by payload.n | where 5 != payload.n',
     STRING_GROUP_KEY.format('payload.n', 'number(payload.n)')),
    ('events | stats count() by payload.n | where payload.n == count',
     STRING_GROUP_KEY.format('payload.n', 'number(payload.n)')),
    ('events | stats count() by payload.n | where payload.n not in (1, 2)',
     STRING_GROUP_KEY.format('payload.n', 'number(payload.n)')),
    ('events | stats count() by payload.t | where datetime(payload.t) > now() - 7d',
     '`datetime()` cannot read this group key. ' + STRING_GROUP_KEY.format('payload.t', 'datetime(payload.t)')),
    ('events | stats count() by payload.t | stats max(datetime(payload.t)) as t',
     '`datetime()` cannot read this group key. ' + STRING_GROUP_KEY.format('payload.t', 'datetime(payload.t)')),
    ('events | stats count() by coalesce(payload.t, payload.u) as t | sort datetime(t)',
     '`datetime()` cannot read this group key. ' + STRING_GROUP_KEY.format('t', 'datetime(…)')),
    ('events | stats count() by payload.t | where payload.t == now()',
     STRING_GROUP_KEY.format('payload.t', 'datetime(payload.t)')),
    ('events | stats count() by payload.t | where payload.t + 1h > now()',
     '`+` needs a datetime. ' + STRING_GROUP_KEY.format('payload.t', 'datetime(payload.t)')),
    ('events | stats count() by payload.t | stats count() by dateTrunc(payload.t, 1d) as day',
     '`dateTrunc()` needs a datetime. ' + STRING_GROUP_KEY.format('payload.t', 'datetime(payload.t)')),
    # a value with a type of its own is not read as another one
    ('events | where number(machine.munki.os_version) > 15',
     '`number()` needs a number. `machine.munki.os_version` is a string.'),
    ('events | sort number(machine.munki.os_version) desc',
     '`number()` needs a number. `machine.munki.os_version` is a string.'),
    ('events | stats count() by payload.n | sort number(string(payload.n))',
     '`number()` needs a number. `string()` is a string.'),
    ('events | stats count() by string(payload.n) as n | where number(n) > 5',
     '`number()` needs a number. `n` is a string.'),
    ('events | where number("5") == index', '`number()` needs a number. "5" is a string.'),
    ('events | where number(created_at) > 5', '`number()` needs a number. `created_at` is a datetime.'),
    ('events | where number(request.user.is_superuser) == 1',
     '`number()` needs a number. `request.user.is_superuser` is a bool.'),
    ('events | where datetime(request.user.is_superuser) > now()',
     '`datetime()` needs a datetime, a number or a string. `request.user.is_superuser` is a bool.'),
    ('events | where datetime(payload.a == 1) > now()',
     '`datetime()` needs a datetime, a number or a string. A test is a bool.'),
    ('events | where bool(type)', '`bool()` needs a bool. `type` is a string.'),
    ('events | where bool(1)', '`bool()` needs a bool. 1 is a number.'),
    ('events | sort bool(payload.a)', '`sort` orders datetimes, numbers and strings. `bool()` is a bool.'),
    ('events | stats max(bool(payload.a)) as m',
     '`max()` needs a datetime, a number or a string. `bool()` is a bool.'),
    ('events | stats count() by payload.b | where bool(payload.b)',
     '`bool()` needs a bool. ' + STRING_GROUP_KEY.format('payload.b', 'bool(payload.b)')),
    # a group key without a type is not a bool, and a string test takes no number
    ('events | stats count() by payload.b | where payload.b == true',
     '`payload.b` is a string here, because its group key has no type. Write `by bool(payload.b) as <name>`.'),
    ('events | stats count() by payload.b, type | where payload.b < (type == "x")',
     '`<` orders datetimes, numbers and strings. It does not order bools.'),
    ('events | stats count() by payload.b | where payload.b in (true)',
     '`payload.b` is a string here, because its group key has no type. Write `by bool(payload.b) as <name>`.'),
    ('events | stats count() by payload.n | where payload.n contains 5',
     '`payload.n` is a string, and 5 is a number. They must have the same type.'),
    ('events | sort tags[]', 'A `sort` key must have one value for each row. `tags[]` selects several values.'),
    ('events | stats latest(tags[]) as t | sort t',
     'A `sort` key must have one value for each row. `t` selects several values.'),
    # keep
    ('events | keep payloads', 'Unknown key "payloads". Did you mean "payload"?'),
    ('events | keep `odd key`', 'Unknown key "odd key".'),
    ('events | keep payload | keep type', 'Unknown key "type".'),
    ('events | keep payload | where type == "x"', 'Unknown field "type".'),
    ('events | keep payload | sort created_at', 'Unknown field "created_at".'),
    ('events | stats count() | keep count',
     '`keep` selects the keys of a record. The rows after `stats` are not records. They have only the columns '
     'that `stats` gives.'),
    ('events | paths | keep path',
     '`keep` selects the keys of a record. The rows after `paths` are not records. They have only the columns '
     'that `paths` gives.'),
    # paths
    ('events | where type == "x" | paths | paths', 'Only `where` stages can come before `paths`.'),
    ('events | stats count() | paths', 'Only `where` stages can come before `paths`.'),
    ('events | keep payload | paths', 'Only `where` stages can come before `paths`.'),
    ('events | sort created_at | paths', 'Only `where` stages can come before `paths`.'),
    ('events | limit 10 | paths', 'Only `where` stages can come before `paths`.'),
    ('events | where type == "x" | limit 10 | where index == 1 | paths',
     'Only `where` stages can come before `paths`.'),
    # limit
    ('events | limit 10 | stats count()',
     'A `limit` before a `stats` needs an order. Write a `sort` before the `limit`.'),
    ('events | limit 10 | sort created_at | stats count()',
     'A `limit` before a `stats` needs an order. Write a `sort` before the `limit`.'),
    ('events | stats count() as n by serial_number | limit 10 | stats count() by n',
     'A `limit` before a `stats` needs an order. Write a `sort` before the `limit`.'),
    ('events | sort created_at | stats count() as n by serial_number | where n > 1 | limit 10 | stats count() by n',
     'A `limit` before a `stats` needs an order. Write a `sort` before the `limit`.'),
)

SANTA = frozenset(("santa_event", "santa_postflight", "santa_preflight"))

# the tests of a query, and the types of the events that it reads
NARROWED = (
    ('events', EVENT_TYPES),
    ('events | where payload.a == 1', EVENT_TYPES),
    ('events | where type == "santa_event"', {"santa_event"}),
    ('events | where "santa_event" == type', {"santa_event"}),
    ('events | where type startswith "nosuch"', set()),
    ('events | where type != "santa_event"', EVENT_TYPES - {"santa_event"}),
    ('events | where not type == "santa_event"', EVENT_TYPES - {"santa_event"}),
    ('events | where not not type == "santa_event"', {"santa_event"}),
    ('events | where type in ("santa_event", "mdm_request")', {"santa_event", "mdm_request"}),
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
    # an old row can have a type that the source does not list, and the query reads it when a test names it
    ('events | where type == "nosuchtype"', {"nosuchtype"}),
    ('events | where "nosuchtype" == type', {"nosuchtype"}),
    ('events | where type in ("santa_event", "mdm_request", "nosuchtype")',
     {"santa_event", "mdm_request", "nosuchtype"}),
    ('events | where type == "santa_event" or type == "nosuchtype"', {"santa_event", "nosuchtype"}),
    ('events | where type == "nosuchtype" and type startswith "nosuch"', {"nosuchtype"}),
    ('events | where type in ("nosuchtype", "nosuch", "santa_event") | where not type endswith "type"',
     {"nosuch", "santa_event"}),
    ('events | where type == "nosuchtype" and type == "santa_event"', set()),
    ('events | where type == "nosuchtype" or payload.a == 1', EVENT_TYPES | {"nosuchtype"}),
    ('events | where type != "nosuchtype"', EVENT_TYPES),
    ('events | where type not in ("santa_event", "nosuchtype")', EVENT_TYPES - {"santa_event"}),
    ('events | where type != "santa_event" | where type in ("nosuchtype", "mdm_request")',
     {"nosuchtype", "mdm_request"}),
    ('events | where payload.list[where type == "nosuchtype"] is not null and machine.type == "nosuchtype"',
     EVENT_TYPES),
    ('events | limit 5 | where type == "nosuchtype"', EVENT_TYPES),
    ('events | stats count() where type == "nosuchtype" as n by type | where type == "nosuchtype"', EVENT_TYPES),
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
     ('"santa_evnt" is not a known value of `type`. Did you mean "santa_event"?',)),
    ('events | where "MDM_Request" == type',
     ('"MDM_Request" is not a known value of `type`. Did you mean "mdm_request"?',)),
    ('events | where type != "old_module_event"', ('"old_module_event" is not a known value of `type`.',)),
    ('events | where type in ("santa_event", "mdm_reqest", "x")',
     ('"mdm_reqest" is not a known value of `type`. Did you mean "mdm_request"?',
      '"x" is not a known value of `type`.')),
    ('events | where type not in ("x") | stats count() where type == "x" as n, count() where type == "" as m',
     ('"x" is not a known value of `type`.', '"" is not a known value of `type`.')),
    ('events | stats count() by (type == "santa_evnt") as santa | sort count',
     ('"santa_evnt" is not a known value of `type`. Did you mean "santa_event"?',)),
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
        self.assertEqual(str(cm.exception), 'Unknown source "nosuchsource".')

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

    def test_the_messages_are_sentences(self):
        messages = {message for _, message in REFUSED}
        messages.update(warning for _, warnings in WARNED for warning in warnings or ())
        for message in messages:
            with self.subTest(message=message):
                self.assertRegex(message, r"\A[^a-z].*[.?]\Z")

    def test_the_forms_of_the_messages_are_accepted(self):
        # {} is the value that the message is about, and then each form that the message gives
        for text, operand, count in (
            ('events | where {} == type', 'payload.a', 1),
            ('events | where {} > now()', 'payload.a', 1),
            ('events | where {} in (1, 2) or {} == index', 'payload.a', 1),
            ('events | where type startswith {}', 'payload.a', 1),
            ('events | where {} == request.user.is_superuser', 'payload.a', 1),
            ('events | where {}', 'payload.a', 1),
            ('events | where coalesce({}, 1) == 1', 'payload.a', 1),
            ('events | where coalesce({}, "x") == "x"', 'payload.a', 1),
            ('events | where coalesce({}, now()) > created_at', 'payload.a', 1),
            ('events | where coalesce({}, true)', 'payload.a', 1),
            ('events | where coalesce(request.user.is_superuser, {}, false)', 'payload.a', 1),
            ('events | where {} + 1d > now()', 'payload.a', 1),
            ('events | where dateTrunc({}, 1d) > now()', 'payload.a', 1),
            ('events | sort {}', 'payload.a', 3),
            ('events | stats max({}) as m', 'payload.a', 3),
            ('events | stats count() {} | sort `payload.a`', 'by payload.a', 3),
            ('events | stats count() {} | where `payload.a` > 5', 'by payload.a', 1),
            ('events | stats count() {} | where `payload.a` > now()', 'by payload.a', 1),
            ('events | stats count() {} | where `payload.a` == true', 'by payload.a', 1),
            ('events | stats count() {} | where `payload.a` in (false)', 'by payload.a', 1),
            ('events | stats count() {}, type | where type > `payload.a`', 'by payload.a', 1),
        ):
            with self.subTest(query=text):
                with self.assertRaises(ZQLCheckError) as cm:
                    check_text(text.replace("{}", operand).replace("`payload.a`", "payload.a"))
                forms = re.split("Write |for example ", str(cm.exception))[-1].split("`")[1::2]
                self.assertEqual(len(forms), count)
                for form in forms:
                    check_text(text.replace("{}", form.replace("<name>", "n")).replace("`payload.a`", "n"))

    def test_path_before_a_filter(self):
        key = "a" * (MAX_FILTERED_PATH_LENGTH - len("payload."))
        check_text(f"events | where payload.{key}[where b == 1] is not null")
        # the path in the brackets of another one counts from the row
        nested = "a" * (MAX_FILTERED_PATH_LENGTH - len("payload.a[]."))
        check_text(f"events | where payload.a[where {nested}[where c == 1] is not null] is not null")
        # the limit is on what the paths of the brackets repeat
        check_text(f"events | where payload.{key}a[].{key} == 1 and payload.a[where {key}a == 1].{key}a == 1")
        for path in (f"payload.{key}a[where b == 1]",
                     f"payload.{key}[].a[where b == 1]",
                     f"payload.a[where {nested}a[where c == 1] is not null]"):
            with self.subTest(path=path[-60:]):
                with self.assertRaises(ZQLCheckError) as cm:
                    check_text(f"events | where {path} is not null")
                self.assertEqual(str(cm.exception), "The path before a `[where …]` is longer than 500 characters.")

    def test_parts_of_a_path(self):
        keys = ".a" * (MAX_PATH_PARTS - 2)
        check_text(f"events | where payload.a{keys} == 1 and payload[0]{keys} == 1 and payload[]{keys} == 1")
        check_text(f"events | where payload.a{keys[2:]}[where b{keys}.c == 1] is not null")
        for text, start in (
            (f"events | where payload.a{keys}.b == 1", "payload.a.a"),
            (f"events | where payload.a{keys}[0] == 1", "payload.a.a"),
            (f"events | where payload.a{keys}[] == 1", "payload.a.a"),
            (f"events | where payload[0][]{keys} == 1", "payload[0][]"),
            ("events | where payload" + "[where b == 1]" * MAX_PATH_PARTS + " is not null",
             "payload[where …][where …]"),
            (f"events | where payload.a[where b{keys}.c.d == 1] is not null", "b.a.a"),
            (f"events | stats count() by payload.a | sort payload.a{keys}.b", "payload.a.a"),
            (f"events | where nosuchfield{keys}.a.b == 1", "nosuchfield.a.a"),
        ):
            with self.subTest(query=text[:40] + text[-30:]):
                with self.assertRaises(ZQLCheckError) as cm:
                    check_text(text)
                self.assertEqual(str(cm.exception),
                                 f"The path that starts with `{start}` has more than 32 keys and brackets.")

    def test_paths_of_a_column(self):
        def get_paths(count):
            return ", ".join(f"payload.k{i}" for i in range(count))

        paths = tuple(f"payload.k{i}" for i in range(MAX_COLUMN_PATHS))
        columns = check_text(
            f"events | stats latest(coalesce({get_paths(MAX_COLUMN_PATHS)})) as v"
            f" by coalesce({get_paths(MAX_COLUMN_PATHS)}) as k | stats count() by v, k"
        ).output.columns
        self.assertEqual([column.paths for column in columns], [paths, paths, ()])
        for text, name in (
            (f"events | stats count() by coalesce({get_paths(MAX_COLUMN_PATHS + 1)}) as k", "k"),
            (f"events | paths by coalesce({get_paths(MAX_COLUMN_PATHS + 1)}) as k", "k"),
            (f"events | stats latest(coalesce({get_paths(MAX_COLUMN_PATHS + 1)})) as v", "v"),
            (f"events | stats count() by coalesce({get_paths(MAX_COLUMN_PATHS)}) as k, payload.other"
             " | stats countDistinct(coalesce(k, payload.other)) as d", "d"),
        ):
            with self.subTest(query=text[-60:]):
                with self.assertRaises(ZQLCheckError) as cm:
                    check_text(text)
                self.assertEqual(str(cm.exception), f'The column "{name}" reads more than 100 paths.')
        # a test has no column
        check_text("events | where " + " and ".join(f"payload.k{i} == 1" for i in range(2 * MAX_COLUMN_PATHS)))

    def test_paths_of_the_columns_of_a_census(self):
        # the census reads a row with any number of keys, and a column that reads it stays under the limit
        wide = Source("wide", RowType({f"k{i}": Scalar(STRING) for i in range(MAX_COLUMN_PATHS + 1)}))
        columns = check(
            parse("wide | paths by k0"
                  " | stats countDistinct(path) as n, countDistinct(coalesce(path, k0)) as m by kinds"),
            build_sources(wide),
        ).output.columns
        self.assertEqual([(column.name, column.paths) for column in columns],
                         [("kinds", ()), ("n", ()), ("m", ("k0",))])

    def test_the_reference_has_the_limits_on_paths(self):
        for entries, name, text in (
            (PATHS, "[where <test>]",
             f"The path before the bracket has at most {MAX_FILTERED_PATH_LENGTH} characters."),
            (STAGES, "stats", f"A column reads at most {MAX_COLUMN_PATHS} paths."),
            (PATHS, "key", f"A path has at most {MAX_PATH_PARTS} keys and brackets."),
        ):
            with self.subTest(name=name):
                notes_md, = (entry.notes_md for entry in entries if entry.name == name)
                self.assertIn(text, notes_md)

    def test_columns_share_their_paths(self):
        paths = ", ".join(f"payload.k{i}" for i in range(MAX_COLUMN_PATHS))
        columns = check_text(
            f"events | stats count() by coalesce({paths}) as k"
            " | stats countDistinct(k) as a, countDistinct(string(k)) as b, countDistinct(coalesce(k, \"\")) as c"
        ).output.columns
        self.assertEqual(len(columns[0].paths), MAX_COLUMN_PATHS)
        for column in columns[1:]:
            self.assertIs(column.paths, columns[0].paths)

    def test_one_scope_for_the_stages_that_keep_the_columns(self):
        with patch.object(Checker, "get_scope", autospec=True, side_effect=Checker.get_scope) as get_scope:
            check_text('events | where type == "santa_event" | where index > 1 | keep type, index | where index > 2'
                       ' | sort index | limit 10 | stats count() by type | where count > 1 | where count > 2'
                       ' | sort count | limit 1')
        # the rows of the source, of the "keep" and of the "stats"
        self.assertEqual(get_scope.call_count, 3)

    def test_refused_queries_parse(self):
        for text, _ in REFUSED:
            with self.subTest(query=text):
                self.assertIsInstance(parse(text), ast.Query)

    def test_unknown_function_hint_for_each_function(self):
        for name in FUNCTIONS:
            with self.subTest(function=name):
                wrong = name.swapcase()
                self.assert_refused(f"events | where {wrong}(payload.a) == 1",
                                    f'Unknown function "{wrong}". Did you mean "{name}"?')

    def test_aggregate_outside_stats_for_each_aggregate(self):
        for function in FUNCTIONS.values():
            with self.subTest(function=function.name):
                text = f"events | where {function.name}(created_at) > now()"
                if function.aggregate:
                    self.assert_refused(
                        text, f"`{function.name}()` is an aggregate. Only a `stats` stage can call it."
                    )
                else:
                    self.assert_refused(
                        f"events | stats {function.name}(created_at) as c",
                        f"`{function.name}()` is not an aggregate. A `stats` stage can only call count(), "
                        "countDistinct(), min(), max(), avg(), sum() or latest().",
                    )

    # the facts

    def test_field_values(self):
        for text, types in NARROWED:
            with self.subTest(query=text):
                self.assertEqual(check_text(text).field_values, {"type": frozenset(types)})

    def assertCheckMemoryLess(self, text, limit):
        query = parse(text)
        tracemalloc.start()
        try:
            checked = check(query, SOURCES)
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertLess(peak, limit)
        return checked

    def test_field_values_of_many_unknown_values(self):
        for operator, word, field_values in (
            ("!=", "and", EVENT_TYPES),
            ("==", "or", {f"x{i}" for i in range(2000)}),
        ):
            with self.subTest(operator=operator):
                # a copy of the values for each operand takes more than 100 MB
                checked = self.assertCheckMemoryLess(
                    "events | where " + f" {word} ".join(f'type {operator} "x{i}"' for i in range(2000)),
                    10 * 2 ** 20
                )
                self.assertEqual(checked.field_values["type"], field_values)

    def test_field_values_of_a_string_test_with_many_unknown_values(self):
        def get_field_values(count, test):
            values = ", ".join(f'"santa_x{i}"' for i in range(count))
            return check_text(f"events | where type not in ({values}) | where {test}").field_values["type"]

        for test, field_values in (
            ('type startswith "santa_"', SANTA),
            ('type not startswith "santa_"', EVENT_TYPES - SANTA),
        ):
            with self.subTest(test=test):
                self.assertEqual(get_field_values(MAX_UNKNOWN_VALUES, test), field_values)
                # too many values to try the test on
                self.assertEqual(get_field_values(MAX_UNKNOWN_VALUES + 1, test), EVENT_TYPES)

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
        # the two objects of the first operand are in each set, and it does not multiply them
        text = f'{get_text(5)} or serial_number == "A0" or linked(Santa::Configuration, 0)'
        self.assertEqual(len(check_text(text).linked_objects), 16)

    def test_linked_objects_of_an_or_of_thousands_of_operands(self):
        copied = 0

        def counting_merge(*sequences):
            nonlocal copied
            merged = merge(*sequences)
            copied += sum(len(item) for item in merged if isinstance(item, frozenset))
            return merged

        serial_numbers = [f"A{i}" for i in range(2 * MAX_LINKED_OBJECTS)]
        machines = {linked("Inventory::Machine", serial_number) for serial_number in serial_numbers}
        santa_1, santa_2 = linked("Santa::Configuration", "1"), linked("Santa::Configuration", "2")
        text = "events | where " + " or ".join(f'serial_number == "{number}"' for number in serial_numbers)
        for text, sets in (
            (text, (machines,)),
            (f"{text} or linked(Santa::Configuration, 1) and linked(Santa::Configuration, 2)",
             (machines | {santa_1}, machines | {santa_2})),
        ):
            with self.subTest(sets=len(sets)):
                copied = 0
                with patch("zentral.core.zql.checker.merge", counting_merge):
                    self.assertEqual(check_text(text).linked_objects, sets)
                # a copy of the set for each operand is 2 000 000 objects
                self.assertLess(copied, 10 * len(serial_numbers))

    def test_linked_objects_of_an_or_with_large_sets(self):
        def get_text(count):
            # three sets, and each operand adds an object to each one
            return "events | where " + " or ".join(
                f'(serial_number == "A{i}" or linked(Santa::Configuration, 1))'
                f' and (serial_number == "A{i}" or linked(Santa::Configuration, 2))'
                for i in range(count)
            )

        machines = {linked("Inventory::Machine", f"A{i}") for i in range(3)}
        santa_1, santa_2 = linked("Santa::Configuration", "1"), linked("Santa::Configuration", "2")
        self.assertEqual(
            check_text(get_text(3)).linked_objects,
            (machines | {santa_1}, machines | {santa_1, santa_2}, machines | {santa_2})
        )
        self.assertEqual(len(check_text(get_text((MAX_LINKED_OBJECTS - 4) // 3)).linked_objects), 3)
        self.assertEqual(check_text(get_text((MAX_LINKED_OBJECTS - 4) // 3 + 1)).linked_objects, ())

    def test_linked_objects_of_a_long_or_of_long_ands(self):
        def get_operand(start, count):
            return " and ".join(f"linked(Santa::Configuration, {i})" for i in range(start, start + count))

        # the product has 250 000 sets, and takes more than 50 MB
        checked = self.assertCheckMemoryLess(
            f"events | where ({get_operand(0, 500)}) or ({get_operand(500, 500)})",
            10 * 2 ** 20
        )
        self.assertEqual(checked.linked_objects, ())

    def test_warnings(self):
        for text, warnings in WARNED:
            with self.subTest(query=text):
                if warnings is None:
                    with self.assertRaises(ZQLCheckError):
                        check_text(text)
                else:
                    self.assertEqual(check_text(text).warnings, warnings)

    def test_warnings_of_many_unknown_values(self):
        def get_text(count):
            values = ", ".join(f'"santa_evnt{i}"' for i in range(count))
            return f"events | where type in ({values}, {values}) | where type == \"santa_evnt0\""

        warnings = tuple(
            f'"santa_evnt{i}" is not a known value of `type`. Did you mean "santa_event"?' for i in range(MAX_WARNINGS)
        )
        for count, expected_warnings in (
            (MAX_WARNINGS, warnings),
            (MAX_WARNINGS + 1, (*warnings, "The query has other values that are not known.")),
            (20 * MAX_WARNINGS, (*warnings, "The query has other values that are not known.")),
        ):
            with self.subTest(count=count):
                with patch("zentral.core.zql.checker.did_you_mean", wraps=did_you_mean) as hint:
                    self.assertEqual(check_text(get_text(count)).warnings, expected_warnings)
                self.assertEqual(hint.call_count, MAX_WARNINGS)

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
