from dataclasses import dataclass
from enum import StrEnum
from types import MappingProxyType


class Type(StrEnum):
    BOOL = "bool"
    DATETIME = "datetime"
    DURATION = "duration"
    NUMBER = "number"
    STRING = "string"


class Capability(StrEnum):
    LINKED_OBJECTS = "linked_objects"
    PROBE_MATCHES = "probe_matches"
    TIME = "time"


# what a row has when it has the capability, as an error and the reference say it
CAPABILITY_NAMES = MappingProxyType({
    Capability.LINKED_OBJECTS: "linked objects",
    Capability.PROBE_MATCHES: "probe matches",
    Capability.TIME: "a time",
})

VALUE_TYPES = frozenset(Type) - {Type.DURATION}
ORDERED_TYPES = frozenset((Type.DATETIME, Type.NUMBER, Type.STRING))


@dataclass(frozen=True, slots=True)
class Example:
    description: str
    query: str


@dataclass(frozen=True, slots=True, kw_only=True)
class Entry:
    name: str
    summary: str
    syntax: str
    examples: tuple[Example, ...]
    notes_md: str = ""
    # What the construct needs of a row. A source says what its rows have, and a row of columns has nothing.
    needs: frozenset[Capability] = frozenset()
    # the rules and the terminals that a parse tree of the grammar has for the construct
    grammar: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class Parameter:
    name: str
    types: frozenset[Type] = VALUE_TYPES
    # A value without a type, a path that the source does not declare, is read as the parameter needs it.
    # Without this, the query has to say how to read it, with number(), string(), bool() or datetime().
    untyped: bool = True


@dataclass(frozen=True, slots=True, kw_only=True)
class Function(Entry):
    parameters: tuple[Parameter, ...] = ()
    # the last parameter takes one argument or more
    variadic: bool = False
    # None: the type of its arguments
    returns: Type | None
    aggregate: bool = False
    grammar: tuple[str, ...] = ("call",)


@dataclass(frozen=True, slots=True, kw_only=True)
class Operator(Entry):
    # 1 binds the tightest
    precedence: int


def by_name(*functions):
    functions_by_name = {}
    for function in functions:
        if function.name in functions_by_name:
            raise ValueError(f"two functions with the name {function.name}")
        functions_by_name[function.name] = function
    return MappingProxyType(functions_by_name)


QUERY = Entry(
    name="query",
    summary="A source, then stages separated by a vertical bar.",
    syntax="<source> | <stage> | <stage> ...",
    examples=(
        Example(
            "The 20 most recent events of one type",
            'events | where type == "santa_event" | sort created_at desc | limit 20',
        ),
        Example(
            "The 20 machines with the most blocked executions in the last 7 days",
            'events\n'
            '| where created_at > now() - 7d and type == "santa_event"\n'
            '| where payload.decision == "BLOCK_UNKNOWN"\n'
            '| stats count() as n by serial_number\n'
            '| sort n desc\n'
            '| limit 20',
        ),
    ),
    notes_md=(
        "The source names the rows that the query reads, for example `events`. The first stage takes the rows "
        "of the source. Each other stage takes the rows that the stage before it gives."
    ),
    grammar=("start", "query", "source", "NAME"),
)


STAGES = (
    Entry(
        name="where",
        summary="Keeps the rows that a test holds for.",
        syntax="where <test>",
        examples=(
            Example("The events of one machine", 'events | where serial_number == "C02EXAMPLE01"'),
            Example(
                "Two stages keep the rows that both tests hold for",
                'events\n'
                '| where created_at > now() - 7d and type == "santa_event"\n'
                '| where payload.decision == "BLOCK_UNKNOWN"',
            ),
            Example(
                "After stats, the test reads the columns of the groups",
                'events | stats count() as n by type | where n > 10',
            ),
        ),
        notes_md=(
            "A test holds for a row when it holds for at least one of the values that its path selects. "
            "A test on a path that selects no value does not hold."
        ),
        grammar=("where",),
    ),
    Entry(
        name="stats",
        summary="Gives one row for each group, with the aggregates that you name.",
        syntax="stats <aggregate> [where <test>] [as <name>] [, ...] [by <key> [as <name>] [, ...]]",
        examples=(
            Example(
                "The number of events of each machine",
                'events | where type == "santa_event" | stats count() as n by serial_number',
            ),
            Example(
                "One row, without a key",
                'events | where type == "mdm_request" | stats count() as requests, '
                'countDistinct(serial_number) as devices',
            ),
            Example(
                "A group for each day and each machine",
                'events | where type == "santa_event"\n'
                '       | stats count() by dateTrunc(created_at, 1d) as day, serial_number',
            ),
            Example(
                "Two stats stages, for the number of machines with each number of blocked executions",
                'events | where type == "santa_event" and payload.decision == "BLOCK_UNKNOWN"\n'
                '       | stats count() as blocks by serial_number\n'
                '       | stats count() as machines by blocks\n'
                '       | sort blocks',
            ),
        ),
        notes_md=(
            "A row after `stats` has one column for each key and each aggregate, and nothing else of the rows "
            "that the stage read. A later stage reads a column by its name. A path keeps its name: the column of "
            "`by payload.reason` is `payload.reason`. The column of `count()` is `count`. Another aggregate, and "
            "a key that is not a path, take their name from `as`. Two columns cannot have the same name. A column "
            "reads at most 100 paths."
        ),
        grammar=("stats", "aggregation", "group_by", "group_key", "alias"),
    ),
    Entry(
        name="sort",
        summary="Gives the rows in order.",
        syntax="sort <key> [asc | desc] [, ...]",
        examples=(
            Example("The most recent events first", 'events | where type == "santa_event" | sort created_at desc'),
            Example(
                "Two keys",
                'events | where type == "santa_event" | stats count() as n by machine.platform\n'
                '       | sort machine.platform asc, n desc',
            ),
            Example(
                "A path of the payload, read as a number",
                'events | where type == "santa_postflight" | sort number(payload.rules_received) desc',
            ),
        ),
        notes_md=(
            "Without `asc` or `desc`, the order is ascending. A row where the key selects no value comes last, "
            "in both orders. A key is a datetime, a number or a string: read a path that has no type, for example "
            "a path of the payload, with `number()`, `string()` or `datetime()`. A key selects one value for each "
            "row, so a path with `[]` is not a key."
        ),
        grammar=("sort", "sort_key", "sort_order", "ASC", "DESC"),
    ),
    Entry(
        name="limit",
        summary="Gives the first rows.",
        syntax="limit <integer>",
        examples=(
            Example(
                "The 50 most recent events of a machine",
                'events | where serial_number == "C02EXAMPLE01" | sort created_at desc | limit 50',
            ),
        ),
        notes_md=(
            "The integer is 1 or more. To know if a query matches, use `limit 1`. To know how many rows match, "
            "use `stats count()`. Before a `stats`, a `limit` comes after a `sort`: without an order, the first "
            "rows are any rows, and the aggregates would not show it."
        ),
        grammar=("limit", "INT"),
    ),
    Entry(
        name="keep",
        summary="Keeps the top-level keys that you name, and drops the others.",
        syntax="keep <key> [, ...]",
        examples=(
            Example("The payload of one event", 'events | where type == "santa_event" | limit 1 | keep payload'),
            Example(
                "Three keys",
                'events | where serial_number == "C02EXAMPLE01" | keep created_at, type, payload',
            ),
        ),
        notes_md=(
            "A key is kept whole: `keep payload` keeps all the payload. A path is not a key: "
            "`keep payload.decision` is an error. It takes the rows of a source, and not the rows after `stats` "
            "or `paths`, which have the columns that these stages name."
        ),
        grammar=("keep",),
    ),
    Entry(
        name="paths",
        summary="Gives one row for each path that the rows have.",
        syntax="paths [by <key> [as <name>] [, ...]]",
        examples=(
            Example(
                "What the events of one type have",
                'events | where type == "santa_event" and created_at > now() - 1d | paths',
            ),
            Example("The paths of each type", 'events | where created_at > now() - 1d | paths by type'),
            Example(
                "The paths of the payload only",
                'events | where created_at > now() - 1d | paths | where path startswith "payload."',
            ),
        ),
        notes_md=(
            "Only `where` stages can come before it. A row has four columns: the `path`, written as a query "
            "writes it, the `kinds` of its values (`string`, `number`, `bool`, `array`), `events`, the number of "
            "rows that have the path, and `coverage`, this number divided by the number of rows that the stage "
            "read. The numbers are exact. With `by`, there is one row for each path and each group. After "
            "`paths`, a `where`, a `sort` and a `limit` read these rows."
        ),
        grammar=("paths",),
    ),
)


# the aggregates, then the functions: the order of the reference
FUNCTIONS = by_name(
    Function(
        name="count",
        summary="The number of rows.",
        syntax="count()",
        examples=(
            Example("The number of events of one type", 'events | where type == "santa_event" | stats count()'),
            Example("The number of events of each type", 'events | stats count() by type'),
        ),
        returns=Type.NUMBER,
        aggregate=True,
    ),
    Function(
        name="countDistinct",
        summary="The number of different values.",
        syntax="countDistinct(<value>)",
        examples=(
            Example(
                "The number of machines for each version of an agent",
                'events | where type == "santa_preflight" and created_at > now() - 7d\n'
                '       | stats countDistinct(serial_number) as machines by request.user_agent',
            ),
        ),
        notes_md="The count is exact, never an estimate.",
        parameters=(Parameter("value"),),
        returns=Type.NUMBER,
        aggregate=True,
    ),
    Function(
        name="min",
        summary="The smallest value.",
        syntax="min(<value>)",
        examples=(
            Example(
                "The first failure of each machine",
                'events | where type == "mdm_request" and payload.status == "failure"\n'
                '       | stats min(created_at) as first_failure by serial_number',
            ),
        ),
        notes_md=(
            "The value has a type: read a path that has none, for example a path of the payload, with "
            "`number()`, `string()` or `datetime()`."
        ),
        parameters=(Parameter("value", ORDERED_TYPES, untyped=False),),
        returns=None,
        aggregate=True,
    ),
    Function(
        name="max",
        summary="The largest value.",
        syntax="max(<value>)",
        examples=(
            Example(
                "The last event of each machine",
                'events | where created_at > now() - 30d | stats max(created_at) as last_event by serial_number',
            ),
            Example(
                "The largest number of rules that each machine received, with the payload read as a number",
                'events | where type == "santa_postflight"\n'
                '       | stats max(number(payload.rules_received)) as rules by serial_number',
            ),
        ),
        notes_md=(
            "The value has a type: read a path that has none, for example a path of the payload, with "
            "`number()`, `string()` or `datetime()`."
        ),
        parameters=(Parameter("value", ORDERED_TYPES, untyped=False),),
        returns=None,
        aggregate=True,
    ),
    Function(
        name="avg",
        summary="The average of the numbers.",
        syntax="avg(<value>)",
        examples=(
            Example(
                "The average number of rules that each machine received",
                'events | where type == "santa_postflight"\n'
                '       | stats avg(payload.rules_received) as average by serial_number',
            ),
        ),
        notes_md="It reads the values that are numbers, and skips the others.",
        parameters=(Parameter("value", frozenset((Type.NUMBER,))),),
        returns=Type.NUMBER,
        aggregate=True,
    ),
    Function(
        name="sum",
        summary="The sum of the numbers.",
        syntax="sum(<value>)",
        examples=(
            Example(
                "The total number of rules that each machine processed",
                'events | where type == "santa_postflight"\n'
                '       | stats sum(payload.rules_processed) as total by serial_number',
            ),
        ),
        notes_md="It reads the values that are numbers, and skips the others.",
        parameters=(Parameter("value", frozenset((Type.NUMBER,))),),
        returns=Type.NUMBER,
        aggregate=True,
    ),
    Function(
        name="latest",
        summary="The most recent value, by the time of the rows.",
        syntax="latest(<value>)",
        examples=(
            Example(
                "The last contact of each machine, with the type and the platform of its last events",
                'events | where tags[] == "heartbeat"\n'
                '       | stats max(created_at) as last_contact,\n'
                '               latest(type) as last_type,\n'
                '               latest(machine.platform) as platform\n'
                '         by serial_number',
            ),
        ),
        notes_md=(
            "It is the value of the most recent row that has one: `latest(payload.os_version)` is the last "
            "version that an event gave, also when the most recent event of the group has none. So two `latest` "
            "of one group can come from two rows. It does not order by the value, and the value needs no "
            "reading function."
        ),
        parameters=(Parameter("value"),),
        returns=None,
        needs=frozenset((Capability.TIME,)),
        aggregate=True,
    ),
    Function(
        name="number",
        summary="Reads a value as a number.",
        syntax="number(<value>)",
        examples=(
            Example(
                "The syncs that received more than 100 rules",
                'events | where type == "santa_postflight" and number(payload.rules_received) > 100',
            ),
        ),
        notes_md=(
            "It is null when the value is not a number. `number(x) is not null` holds when it is one. It does not "
            "read the number in a string, so a value that the source declares as a string is an error. A group key "
            "without a type is a string after the `stats`: use `number()` in the `by`, as in "
            "`by number(payload.count) as n`."
        ),
        parameters=(Parameter("value", frozenset((Type.NUMBER,))),),
        returns=Type.NUMBER,
    ),
    Function(
        name="string",
        summary="Reads a value as a string.",
        syntax="string(<value>)",
        examples=(
            Example(
                "The logins, in the order of the usernames",
                'events | where type == "zentral_login" | sort string(payload.user.username)',
            ),
        ),
        parameters=(Parameter("value"),),
        returns=Type.STRING,
    ),
    Function(
        name="bool",
        summary="Reads a value as a bool.",
        syntax="bool(<value>)",
        examples=(
            Example(
                "The number of Santa preflights for each sync result",
                'events | where type == "santa_preflight"\n'
                '       | stats count() by bool(payload.sync_session.sync_ok) as sync_ok',
            ),
        ),
        notes_md=(
            "It is null when the value is not a bool: a missing one, and also the string `\"true\"` and the number "
            "`1`. So a default is for them too: `coalesce(bool(payload.enabled), true)` is true when "
            "`payload.enabled` is the string `\"false\"`. A group key without a type is a string after the `stats`: "
            "use `bool()` in the `by`, as in `by bool(payload.enabled) as enabled`."
        ),
        parameters=(Parameter("value", frozenset((Type.BOOL,))),),
        returns=Type.BOOL,
    ),
    Function(
        name="datetime",
        summary="Reads a value as a datetime.",
        syntax="datetime(<value>)",
        examples=(
            Example(
                "The audit events about the objects changed in the last week, by the time of the object",
                'events | where type == "zentral_audit"\n'
                '              and datetime(payload.object.new_value.updated_at) > now() - 7d',
            ),
            Example(
                "The executions of each day, by the time that the agent gave",
                'events | where type == "santa_event"\n'
                '       | stats count() by dateTrunc(datetime(payload.execution_time), 1d) as day',
            ),
        ),
        notes_md=(
            "It reads what an agent wrote in an event: a string in a usual form, ISO 8601 for example, or a "
            "number, which is an epoch. A time without a zone is UTC. It is null when the value is not a time "
            "that it can read without a guess, for example a date written with slashes. A datetime that the "
            "query writes has one form: see the datetime literal. A group key without a type is a string after "
            "the `stats`, and no string says that it was a number: use `datetime()` in the `by`, as in "
            "`by datetime(payload.execution_time) as t`."
        ),
        parameters=(Parameter("value", ORDERED_TYPES),),
        returns=Type.DATETIME,
    ),
    Function(
        name="coalesce",
        summary="The first value that is not null.",
        syntax="coalesce(<value>, <value> [, ...])",
        examples=(
            Example(
                "The name of a machine, from two inventory sources",
                'events | where coalesce(machine.osquery.name, machine.munki.name) == "build-07"',
            ),
            Example(
                "The number of events for each decision, with a name for the events without one",
                'events | where type == "santa_event"\n'
                '       | stats count() by coalesce(string(payload.decision), "unknown") as decision',
            ),
        ),
        notes_md=(
            "The values have one type, or none of them has one. Beside a value with a type, for example a default, "
            "read a path that has none, as in `coalesce(number(payload.count), 1)`. The default is for each value "
            "that `number()`, `bool()` or `datetime()` reads as null: a missing one, and one that they cannot read. "
            "`payload.count is null` holds for a missing one only. Without a type, the first value that is not null "
            "is the one that the query reads: `coalesce(payload.a, payload.b) == 4` does not hold when `payload.a` "
            "is a string. Each argument selects one value for each row, so a path with `[]` is not an argument.\n\n"
            "A test always has a value: `payload.enabled == true` is false, and not null, when the value is missing. "
            "So a test is the last argument only. For a default, read the value: "
            "`coalesce(bool(payload.enabled), true)`."
        ),
        parameters=(Parameter("value"), Parameter("value")),
        variadic=True,
        returns=None,
    ),
    Function(
        name="dateTrunc",
        summary="The start of the minute, the hour, the day or the week of a datetime.",
        syntax="dateTrunc(<datetime>, <unit>)",
        examples=(
            Example(
                "The number of events of each hour",
                'events | where type == "santa_event" and created_at > now() - 1d\n'
                '       | stats count() by dateTrunc(created_at, 1h) as hour',
            ),
            Example(
                "The number of machines that started to fail on each day",
                'events | where type == "mdm_request" and payload.status == "failure"\n'
                '       | stats min(created_at) as first_failure by serial_number\n'
                '       | stats count() as devices by dateTrunc(first_failure, 1d) as day',
            ),
        ),
        notes_md=(
            "The unit is `1m`, `1h`, `1d` or `1w`, and no other duration. A day starts at midnight UTC, and a "
            "week starts on Monday. The first argument is a datetime: read a path that has no type with "
            "`datetime()`."
        ),
        parameters=(
            Parameter("datetime", frozenset((Type.DATETIME,)), untyped=False),
            Parameter("unit", frozenset((Type.DURATION,)), untyped=False),
        ),
        returns=Type.DATETIME,
    ),
    Function(
        name="now",
        summary="The current time.",
        syntax="now()",
        examples=(Example("The events of the last 7 days", 'events | where created_at > now() - 7d'),),
        returns=Type.DATETIME,
    ),
    Function(
        name="probe",
        summary="Holds when a probe matched the row.",
        syntax="probe(<id>)",
        examples=(Example("The events that the probe 12 matched", 'events | where probe(12)'),),
        notes_md="The argument is the ID of the probe, an integer without a sign.",
        parameters=(Parameter("id", frozenset((Type.NUMBER,)), untyped=False),),
        returns=Type.BOOL,
        needs=frozenset((Capability.PROBE_MATCHES,)),
    ),
)


AGGREGATE_WHERE = Entry(
    name="where",
    summary="Narrows one aggregate to the rows that a test holds for.",
    syntax="<aggregate> where <test> [as <name>]",
    examples=(
        Example(
            "The requests, the failures and the machines with a failure, for each day",
            'events | where type == "mdm_request" and created_at > now() - 7d\n'
            '       | stats count() as requests,\n'
            '               count() where payload.status == "failure" as failures,\n'
            '               countDistinct(serial_number) where payload.status == "failure" as failing_devices\n'
            '         by dateTrunc(created_at, 1d) as day',
        ),
        Example(
            "The last event of two types, for each machine",
            'events | stats max(created_at) where type == "santa_event" as santa,\n'
            '               max(created_at) where type == "mdm_request" as mdm\n'
            '         by serial_number',
        ),
    ),
    notes_md=(
        "Every aggregate takes a `where`, before its `as`. The test is a test of a `where` stage, and the other "
        "aggregates of the stage read every row. When the test holds for no row of a group, a count is 0, and a "
        "`min` or a `max` is null."
    ),
    grammar=("condition",),
)


LINKED = Entry(
    name="linked",
    summary="Holds when the row is linked to an object.",
    syntax="linked(<target>, <value> [, ...])",
    examples=(
        Example(
            "The 50 most recent events linked to a Santa configuration",
            'events | where linked(Santa::Configuration, 18) | sort created_at desc | limit 50',
        ),
        Example(
            "The events linked to a file, with the key of the link and two values",
            'events | where linked("file", "sha256", '
            '"9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08")',
        ),
    ),
    notes_md=(
        "The target is an entity type, for example `Santa::Configuration`, or the key of the link in a "
        "string. The values identify the object: each one is a string or an integer without a sign, and "
        "an object can have more than one. An entity type that the source does not have is an error. A key "
        "that no row has is not an error: the test holds for no row."
    ),
    needs=frozenset((Capability.LINKED_OBJECTS,)),
    grammar=("linked", "ENTITY_TYPE"),
)


EXACT_MD = "It compares exactly, case included, as `==` does."


def string_operator(name, summary, examples):
    return Operator(
        name=name,
        summary=summary,
        syntax=f"<value> [not] {name} <string>",
        examples=examples,
        notes_md=f"{EXACT_MD} `x not {name} \"a\"` is `not x {name} \"a\"`.",
        precedence=2,
        grammar=(name, f"not_{name}"),
    )


ORDER_MD = "It orders datetimes, numbers and strings, and not booleans."


def comparison_operator(name, summary, examples, notes_md=ORDER_MD):
    return Operator(
        name=name,
        summary=summary,
        syntax=f"<value> {name} <value>",
        examples=examples,
        notes_md=notes_md,
        precedence=3,
        grammar=("compare", "COMPARISON_OPERATOR"),
    )


OPERATORS = (
    comparison_operator(
        "==",
        "Holds when two values are equal.",
        (Example("The events of one type", 'events | where type == "santa_event"'),),
        "It compares exactly, case included.",
    ),
    comparison_operator(
        "!=",
        "Holds when two values are not equal.",
        (
            Example(
                "The executions with another decision, and the events without a decision",
                'events | where payload.decision != "ALLOW"',
            ),
            Example(
                "The executions with another decision only",
                'events | where payload.decision is not null and payload.decision != "ALLOW"',
            ),
        ),
        "`a != b` is `not a == b`. So it holds when the path selects no value, and on a path with `[]` it holds "
        "when no element is equal.",
    ),
    comparison_operator(
        "<",
        "Holds when the first value is smaller than the second.",
        (Example("The events before a time", 'events | where created_at < "2026-08-29T09:14:02.117Z"'),),
    ),
    comparison_operator(
        "<=",
        "Holds when the first value is smaller than the second, or equal.",
        (Example("The events up to a time", 'events | where created_at <= "2026-08-29T09:14:02.117Z"'),),
    ),
    comparison_operator(
        ">",
        "Holds when the first value is larger than the second.",
        (Example("The events of the last hour", 'events | where created_at > now() - 1h'),),
    ),
    comparison_operator(
        ">=",
        "Holds when the first value is larger than the second, or equal.",
        (Example("The events from a day", 'events | where created_at >= "2026-12-01"'),),
    ),
    Operator(
        name="in",
        summary="Holds when the value is in a list of literals.",
        syntax="<value> [not] in (<literal> [, ...])",
        examples=(
            Example("The events of two types", 'events | where type in ("santa_event", "santa_preflight")'),
            Example(
                "The events of the machines with one of two tags",
                'events | where machine.tags[].name in ("build", "ci")',
            ),
            Example(
                "The events of the other platforms, and the events without a platform",
                'events | where machine.platform not in ("MACOS", "IOS")',
            ),
        ),
        notes_md=f"{EXACT_MD} The literals of a list have one type. `x not in (\"a\")` is `not x in (\"a\")`.",
        precedence=2,
        grammar=("in_", "not_in"),
    ),
    string_operator(
        "contains",
        "Holds when a string contains another string.",
        (
            Example("The requests of an agent", 'events | where request.user_agent contains "santactl"'),
            Example("The other requests", 'events | where request.user_agent not contains "santactl"'),
        ),
    ),
    string_operator(
        "startswith",
        "Holds when a string starts with another string.",
        (
            Example(
                "The executions in a folder",
                'events | where type == "santa_event" and payload.file_path startswith "/Applications/"',
            ),
            Example(
                "The executions in the other folders",
                'events | where type == "santa_event" and payload.file_path not startswith "/Applications/"',
            ),
        ),
    ),
    string_operator(
        "endswith",
        "Holds when a string ends with another string.",
        (
            Example(
                "The requests for one kind of path",
                'events | where request.path endswith "/preflight/"',
            ),
            Example(
                "The requests for the other paths",
                'events | where request.path not endswith "/preflight/"',
            ),
        ),
    ),
    Operator(
        name="is null",
        summary="Holds when a path selects no value.",
        syntax="<value> is [not] null",
        examples=(
            Example("The events without a machine", 'events | where serial_number is null'),
            Example("The events with a decision", 'events | where payload.decision is not null'),
        ),
        notes_md=(
            "`is not null` holds when the path selects at least one value. A key that a row does not have and "
            "a key with a null value are the same. There is no `null` literal: `x == null` is a syntax error."
        ),
        precedence=4,
        grammar=("is_null", "is_not_null"),
    ),
    Operator(
        name="not",
        summary="Holds when a test does not hold.",
        syntax="not <test>",
        examples=(
            Example(
                "The events that are not linked to a meta business unit",
                'events | where not linked(Inventory::MetaBusinessUnit, 4)',
            ),
        ),
        notes_md=(
            "A test on a path that selects no value does not hold, so `not` in front of it holds: "
            "`not payload.x == \"a\"` holds for a row without `payload.x`. For the rows that have another "
            "value, add `payload.x is not null`."
        ),
        precedence=5,
        grammar=("not_",),
    ),
    Operator(
        name="and",
        summary="Holds when two tests hold.",
        syntax="<test> and <test>",
        examples=(
            Example(
                "The failed requests of the last 7 days",
                'events | where type == "mdm_request" and payload.status == "failure" and created_at > now() - 7d',
            ),
        ),
        notes_md=(
            "On two paths with `[]`, the two tests can hold for two different elements. For one element, "
            "put the test in the brackets: `machine.tags[where name == \"x\" and id == 5]`."
        ),
        precedence=6,
        grammar=("and_",),
    ),
    Operator(
        name="or",
        summary="Holds when at least one of two tests holds.",
        syntax="<test> or <test>",
        examples=(
            Example(
                "The events linked to one of two objects",
                'events | where linked(Inventory::MetaBusinessUnit, 3) or linked(Santa::Configuration, 18)',
            ),
        ),
        precedence=7,
        grammar=("or_",),
    ),
    Operator(
        name="+",
        summary="A datetime plus a duration.",
        syntax="<datetime> + <duration>",
        examples=(
            Example(
                "The events of the first hour after a time that the payload gives",
                'events | where type == "santa_event" and created_at < datetime(payload.execution_time) + 1h',
            ),
        ),
        notes_md=(
            "The left side is a datetime: a function call, a path or an expression in parentheses, and never "
            "a literal. The right side is a duration literal."
        ),
        precedence=1,
        grammar=("datetime_arithmetic", "ARITHMETIC_OPERATOR"),
    ),
    Operator(
        name="-",
        summary="A datetime minus a duration.",
        syntax="<datetime> - <duration>",
        examples=(Example("The events of the last 30 minutes", 'events | where created_at > now() - 30m'),),
        notes_md=(
            "The left side is a datetime: a function call, a path or an expression in parentheses, and never "
            "a literal. The right side is a duration literal. There is no other arithmetic."
        ),
        precedence=1,
        grammar=("datetime_arithmetic", "ARITHMETIC_OPERATOR"),
    ),
)


PATHS = (
    Entry(
        name="key",
        summary="A key of a row, then the keys of the objects inside it, separated by dots.",
        syntax="<key>.<key>",
        examples=(
            Example("A key of the payload", 'events | where payload.decision == "BLOCK_UNKNOWN"'),
            Example(
                "After a dot, a word is a key as you write it",
                'events | where payload.2fa_enabled == true',
            ),
            Example(
                "Backticks for a key that is not a word",
                'events | where machine.`workspace-one`.name == "build-07"',
            ),
            Example(
                "A word in backticks is the same key",
                'events | where `type` == "santa_event"',
            ),
        ),
        notes_md=(
            "A path has no space. A dot is always a separator: a key in backticks cannot have one. In "
            "backticks, the escapes are those of a string, and `` \\` `` for a backtick. At the start of a path, "
            "`not`, `true`, `false`, `null` and `linked` are not keys without backticks. A source declares the "
            "keys of its rows, and a key that it does not declare is an error, with the nearest name. Under a "
            "key that the source leaves open, for example the payload, a path that no row has is not an error: "
            "it selects no value. A path has at most 32 keys and brackets."
        ),
        grammar=("path", "member", "IDENTIFIER", "MEMBER_KEY", "QUOTED_KEY"),
    ),
    Entry(
        name="[<index>]",
        summary="One element of an array, by its position from 0.",
        syntax="<path>[<index>]",
        examples=(Example("The name of the first tag", 'events | where machine.tags[0].name == "build"'),),
        notes_md="A number after a dot is a key, and never an index: `machine.tags.0` is the key `0`.",
        grammar=("index", "INDEX"),
    ),
    Entry(
        name="[]",
        summary="Every element of an array.",
        syntax="<path>[]",
        examples=(
            Example("The events of the machines with a tag", 'events | where machine.tags[].name == "build"'),
            Example("The events with a tag of the event", 'events | where tags[] == "heartbeat"'),
        ),
        notes_md="A test on a path with `[]` holds when it holds for at least one element.",
        grammar=("flatten",),
    ),
    Entry(
        name="[where <test>]",
        summary="The elements of an array that a test holds for.",
        syntax="<path>[where <test>]",
        examples=(
            Example(
                "The events of the machines with one tag that has this name and this ID",
                'events | where machine.tags[where name == "build" and id == 5] is not null',
            ),
        ),
        notes_md=(
            "The names in the test are the keys of an element, not the keys of the row. `where` touches the "
            "bracket. The path can go on after the bracket: `machine.tags[where id == 5].name`. The path before the "
            "bracket has at most 500 characters. A path in the brackets of another one counts with the path before "
            "those brackets."
        ),
        grammar=("filter",),
    ),
)


LITERALS = (
    Entry(
        name="string",
        summary="Characters in double quotes.",
        syntax='"<characters>"',
        examples=(
            Example("A string", 'events | where type == "santa_event"'),
            Example("A string with two double quotes", r'events | where payload.file_name == "the \"best\" app"'),
        ),
        notes_md=(
            r"The escapes are those of JSON: `\"`, `\\`, `\/`, `\b`, `\f`, `\n`, `\r`, `\t` and `\uXXXX`. "
            "A control character, a newline included, is written with an escape."
        ),
        grammar=("STRING",),
    ),
    Entry(
        name="datetime",
        summary="A string in the form of a date or of a date and a time, beside a datetime.",
        syntax='"<date>[T<time>[<offset>]]"',
        examples=(
            Example(
                "The events of one day",
                'events | where created_at >= "2026-12-01" and created_at < "2026-12-02"',
            ),
            Example(
                "The events of 90 minutes, with a time in UTC and a time with an offset",
                'events | where created_at >= "2026-12-01 10:30" and created_at < "2026-12-01T13:00:00+01:00"',
            ),
            Example(
                "The events of two exact times",
                'events | where created_at in ("2026-12-01T10:30:00Z", "2026-12-01T10:30:00.250Z")',
            ),
        ),
        notes_md=(
            "There is no datetime literal of its own: a string is a datetime when the other side of a "
            "comparison is one, in the list of an `in` on a datetime, beside a datetime in `coalesce()`, and in "
            "`datetime()`. "
            "The date is a year of four digits, a month and a day: `\"2026-12-01\"`, which is midnight. The time "
            "is hours and minutes, then seconds, then a fraction of at most 9 digits: `\"2026-12-01T10:30\"`, "
            "`\"2026-12-01T10:30:00\"`, `\"2026-12-01T10:30:00.250\"`. A space can replace the `T`. The offset is "
            "`Z` or hours and minutes from UTC: `\"2026-12-01T10:30:00Z\"`, `\"2026-12-01T10:30:00+01:00\"`, "
            "`\"2026-12-01T10:30:00-0800\"`, `\"2026-12-01T10:30+01\"`. Without an offset, the time is UTC. "
            "A string in another form is an error, and so is a date that does not exist, or a datetime before "
            "1900 or after `\"2262-04-11T23:47:16Z\"`, the last second that an event store holds."
        ),
        grammar=("STRING",),
    ),
    Entry(
        name="number",
        summary="An integer or a decimal.",
        syntax="[-]<digits>[.<digits>]",
        examples=(
            Example(
                "An integer and a decimal",
                'events | where payload.count >= -1 and payload.ratio < 0.5',
            ),
        ),
        notes_md=(
            "There is no exponent and no leading zero: `007` is an error. A number without a fraction is a "
            "signed or an unsigned 64-bit integer, and a number with a fraction is in the range of a 64-bit "
            "float."
        ),
        grammar=("NUMBER",),
    ),
    Entry(
        name="boolean",
        summary="True or false.",
        syntax="true | false",
        examples=(
            Example(
                "The two booleans",
                'events | where payload.enabled == true or payload.supervised == false',
            ),
        ),
        notes_md="There is no `null` literal: use `is null` and `is not null`.",
        grammar=("boolean", "TRUE", "FALSE"),
    ),
    Entry(
        name="duration",
        summary="An integer and a unit.",
        syntax="<integer><unit>",
        examples=(
            Example("90 seconds", 'events | where created_at > now() - 90s'),
            Example("Two weeks", 'events | where created_at > now() - 2w'),
        ),
        notes_md=(
            "The units are `s` for seconds, `m` for minutes, `h` for hours, `d` for days and `w` for weeks. "
            "There is no unit for a month or a year: they do not have one length. The integer has no leading "
            "zero, and a duration is at most 9223372036 seconds, about 292 years."
        ),
        grammar=("DURATION",),
    ),
    Entry(
        name="list",
        summary="One literal or more, in parentheses.",
        syntax="(<literal> [, ...])",
        examples=(Example("A list of two strings", 'events | where machine.platform in ("MACOS", "IOS")'),),
        notes_md="A list is the right side of `in` only. It has no trailing comma.",
        grammar=("list",),
    ),
)


def get_entries():
    yield QUERY
    yield from STAGES
    yield from FUNCTIONS.values()
    yield AGGREGATE_WHERE
    yield LINKED
    yield from OPERATORS
    yield from PATHS
    yield from LITERALS
