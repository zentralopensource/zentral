---
title: ZQL reference
weight: 320
---

ZQL is the Zentral query language for events. This page is the reference of the language: its stages, aggregates, functions, operators, paths and literals, each one with its syntax and its examples, and then its grammar. The page is generated from the registry of the language, `zentral/core/zql/registry.py`, and from the grammar file. The tests of Zentral parse and check each example.

No Zentral endpoint runs ZQL queries yet.

Three rules carry the language:

1. A query is a source, then stages. A stage takes rows and gives rows.
2. A path selects zero, one or many values of a row.
3. A test holds when it holds for at least one of the values that its path selects. `where` introduces a test in three places: as a stage, for the rows; after an aggregate, for the rows that this aggregate reads; and in the brackets of a path, for the elements of an array.

The names are case-sensitive. The stages and the word operators are lowercase, and the functions are in camel case: `dateTrunc`, `countDistinct`. A keyword stops at the end of the word: `limit10` is an error.

Spaces, tabs and line breaks separate the words. A path is the exception: it has no space. A comment starts with `//` and stops at the end of the line.

In a syntax line, a name in angle brackets stands for what you write, a part in square brackets is optional, `[, ...]` says that you can write more of them, separated by commas, and a vertical bar separates the parts of a choice. In the syntax of a query, the vertical bar is a character that you write, and so are the square brackets in the syntax of a path.

## Queries

A source, then stages separated by a vertical bar.

```text
<source> | <stage> | <stage> ...
```

The source names the rows that the query reads, for example `events`. The first stage takes the rows of the source. Each other stage takes the rows that the stage before it gives.

The 20 most recent events of one type:

```text
events | where type == "santa_event" | sort created_at desc | limit 20
```

The 20 machines with the most blocked executions in the last 7 days:

```text
events
| where created_at > now() - 7d and type == "santa_event"
| where payload.decision == "BLOCK_UNKNOWN"
| stats count() as n by serial_number
| sort n desc
| limit 20
```

## Types

A value is a bool, a datetime, a number or a string. A key that the source declares has a type: `created_at` is a datetime, and `type` is a string. A path under a key that the source leaves open has none: each type of event fills the payload as it wants, so `payload.count` has no type.

A test compares two values of one type: `type == 5` is an error. It reads a value without a type as the literal beside it: `payload.count > 5` reads a number, and `payload.decision == "ALLOW"` reads a string. Where no literal says it, `number()`, `string()`, `bool()` or `datetime()` says how to read the value: in a test of two paths, as in `number(payload.received) > number(payload.processed)`, in a `sort` key, in `min()` and `max()`, and beside a value with a type in `coalesce()`.

A row after `stats` has columns, and a column has the type of what it was computed from. A group key without a type is a string, and strings do not have the order of numbers: `"99"` comes after `"1000"`. To order the groups, or to read the key as a number, as a bool or as a datetime, the `by` says how to read it, as in `by number(payload.count) as n`. After the `stats`, it is too late: `number(payload.count)` is an error, and so is `datetime(payload.count)`.

## Stages

A stage takes the rows that the stage before it gives. The first stage takes the rows of the source.

| Stage | Summary |
| --- | --- |
| `where` | Keeps the rows that a test holds for. |
| `stats` | Gives one row for each group, with the aggregates that you name. |
| `sort` | Gives the rows in order. |
| `limit` | Gives the first rows. |
| `keep` | Keeps the top-level keys that you name, and drops the others. |
| `paths` | Gives one row for each path that the rows have. |

### `where`

Keeps the rows that a test holds for.

```text
where <test>
```

A test holds for a row when it holds for at least one of the values that its path selects. A test on a path that selects no value does not hold.

The events of one machine:

```text
events | where serial_number == "C02EXAMPLE01"
```

Two stages keep the rows that both tests hold for:

```text
events
| where created_at > now() - 7d and type == "santa_event"
| where payload.decision == "BLOCK_UNKNOWN"
```

After stats, the test reads the columns of the groups:

```text
events | stats count() as n by type | where n > 10
```

### `stats`

Gives one row for each group, with the aggregates that you name.

```text
stats <aggregate> [where <test>] [as <name>] [, ...] [by <key> [as <name>] [, ...]]
```

A row after `stats` has one column for each key and each aggregate, and nothing else of the rows that the stage read. A later stage reads a column by its name. A path keeps its name: the column of `by payload.reason` is `payload.reason`. The column of `count()` is `count`. Another aggregate, and a key that is not a path, take their name from `as`. Two columns cannot have the same name. A column reads at most 100 paths.

The number of events of each machine:

```text
events | where type == "santa_event" | stats count() as n by serial_number
```

One row, without a key:

```text
events | where type == "mdm_request" | stats count() as requests, countDistinct(serial_number) as devices
```

A group for each day and each machine:

```text
events | where type == "santa_event"
       | stats count() by dateTrunc(created_at, 1d) as day, serial_number
```

Two stats stages, for the number of machines with each number of blocked executions:

```text
events | where type == "santa_event" and payload.decision == "BLOCK_UNKNOWN"
       | stats count() as blocks by serial_number
       | stats count() as machines by blocks
       | sort blocks
```

### `sort`

Gives the rows in order.

```text
sort <key> [asc | desc] [, ...]
```

Without `asc` or `desc`, the order is ascending. A row where the key selects no value comes last, in both orders. A key is a datetime, a number or a string: read a path that has no type, for example a path of the payload, with `number()`, `string()` or `datetime()`. A key selects one value for each row, so a path with `[]` is not a key.

The most recent events first:

```text
events | where type == "santa_event" | sort created_at desc
```

Two keys:

```text
events | where type == "santa_event" | stats count() as n by machine.platform
       | sort machine.platform asc, n desc
```

A path of the payload, read as a number:

```text
events | where type == "santa_postflight" | sort number(payload.rules_received) desc
```

### `limit`

Gives the first rows.

```text
limit <integer>
```

The integer is 1 or more. To know if a query matches, use `limit 1`. To know how many rows match, use `stats count()`. Before a `stats`, a `limit` comes after a `sort`: without an order, the first rows are any rows, and the aggregates would not show it.

The 50 most recent events of a machine:

```text
events | where serial_number == "C02EXAMPLE01" | sort created_at desc | limit 50
```

### `keep`

Keeps the top-level keys that you name, and drops the others.

```text
keep <key> [, ...]
```

A key is kept whole: `keep payload` keeps all the payload. A path is not a key: `keep payload.decision` is an error. It takes the rows of a source, and not the rows after `stats` or `paths`, which have the columns that these stages name.

The payload of one event:

```text
events | where type == "santa_event" | limit 1 | keep payload
```

Three keys:

```text
events | where serial_number == "C02EXAMPLE01" | keep created_at, type, payload
```

### `paths`

Gives one row for each path that the rows have.

```text
paths [by <key> [as <name>] [, ...]]
```

Only `where` stages can come before it. A row has four columns: the `path`, written as a query writes it, the `kinds` of its values (`string`, `number`, `bool`, `array`), `events`, the number of rows that have the path, and `coverage`, this number divided by the number of rows that the stage read. The numbers are exact. With `by`, there is one row for each path and each group. After `paths`, a `where`, a `sort` and a `limit` read these rows.

What the events of one type have:

```text
events | where type == "santa_event" and created_at > now() - 1d | paths
```

The paths of each type:

```text
events | where created_at > now() - 1d | paths by type
```

The paths of the payload only:

```text
events | where created_at > now() - 1d | paths | where path startswith "payload."
```

## Aggregates

An aggregate is in a `stats` stage, and nowhere else. An aggregate with an argument reads the values that the argument selects: a row where it selects no value takes no part.

| Aggregate | Summary |
| --- | --- |
| `count()` | The number of rows. |
| `countDistinct()` | The number of different values. |
| `min()` | The smallest value. |
| `max()` | The largest value. |
| `avg()` | The average of the numbers. |
| `sum()` | The sum of the numbers. |
| `latest()` | The most recent value, by the time of the rows. |
| `where` after an aggregate | Narrows one aggregate to the rows that a test holds for. |

### `count()`

The number of rows.

```text
count()
```

The number of events of one type:

```text
events | where type == "santa_event" | stats count()
```

The number of events of each type:

```text
events | stats count() by type
```

### `countDistinct()`

The number of different values.

```text
countDistinct(<value>)
```

The count is exact, never an estimate.

The number of machines for each version of an agent:

```text
events | where type == "santa_preflight" and created_at > now() - 7d
       | stats countDistinct(serial_number) as machines by request.user_agent
```

### `min()`

The smallest value.

```text
min(<value>)
```

The value has a type: read a path that has none, for example a path of the payload, with `number()`, `string()` or `datetime()`.

The first failure of each machine:

```text
events | where type == "mdm_request" and payload.status == "failure"
       | stats min(created_at) as first_failure by serial_number
```

### `max()`

The largest value.

```text
max(<value>)
```

The value has a type: read a path that has none, for example a path of the payload, with `number()`, `string()` or `datetime()`.

The last event of each machine:

```text
events | where created_at > now() - 30d | stats max(created_at) as last_event by serial_number
```

The largest number of rules that each machine received, with the payload read as a number:

```text
events | where type == "santa_postflight"
       | stats max(number(payload.rules_received)) as rules by serial_number
```

### `avg()`

The average of the numbers.

```text
avg(<value>)
```

It reads the values that are numbers, and skips the others.

The average number of rules that each machine received:

```text
events | where type == "santa_postflight"
       | stats avg(payload.rules_received) as average by serial_number
```

### `sum()`

The sum of the numbers.

```text
sum(<value>)
```

It reads the values that are numbers, and skips the others.

The total number of rules that each machine processed:

```text
events | where type == "santa_postflight"
       | stats sum(payload.rules_processed) as total by serial_number
```

### `latest()`

The most recent value, by the time of the rows.

```text
latest(<value>)
```

It needs a row that has a time, so it is not available after `stats` or `paths`.

It is the value of the most recent row that has one: `latest(payload.os_version)` is the last version that an event gave, also when the most recent event of the group has none. So two `latest` of one group can come from two rows. It does not order by the value, and the value needs no reading function.

The last contact of each machine, with the type and the platform of its last events:

```text
events | where tags[] == "heartbeat"
       | stats max(created_at) as last_contact,
               latest(type) as last_type,
               latest(machine.platform) as platform
         by serial_number
```

### `where` after an aggregate

Narrows one aggregate to the rows that a test holds for.

```text
<aggregate> where <test> [as <name>]
```

Every aggregate takes a `where`, before its `as`. The test is a test of a `where` stage, and the other aggregates of the stage read every row. When the test holds for no row of a group, a count is 0, and a `min` or a `max` is null.

The requests, the failures and the machines with a failure, for each day:

```text
events | where type == "mdm_request" and created_at > now() - 7d
       | stats count() as requests,
               count() where payload.status == "failure" as failures,
               countDistinct(serial_number) where payload.status == "failure" as failing_devices
         by dateTrunc(created_at, 1d) as day
```

The last event of two types, for each machine:

```text
events | stats max(created_at) where type == "santa_event" as santa,
               max(created_at) where type == "mdm_request" as mdm
         by serial_number
```

## Functions

A function gives a value for each row, and it can be where a value can be.

| Function | Summary |
| --- | --- |
| `number()` | Reads a value as a number. |
| `string()` | Reads a value as a string. |
| `bool()` | Reads a value as a bool. |
| `datetime()` | Reads a value as a datetime. |
| `coalesce()` | The first value that is not null. |
| `dateTrunc()` | The start of the minute, the hour, the day or the week of a datetime. |
| `now()` | The current time. |
| `probe()` | Holds when a probe matched the row. |
| `linked()` | Holds when the row is linked to an object. |

### `number()`

Reads a value as a number.

```text
number(<value>)
```

It is null when the value is not a number. `number(x) is not null` holds when it is one. It does not read the number in a string, so a value that the source declares as a string is an error. A group key without a type is a string after the `stats`: use `number()` in the `by`, as in `by number(payload.count) as n`.

The syncs that received more than 100 rules:

```text
events | where type == "santa_postflight" and number(payload.rules_received) > 100
```

### `string()`

Reads a value as a string.

```text
string(<value>)
```

The logins, in the order of the usernames:

```text
events | where type == "zentral_login" | sort string(payload.user.username)
```

### `bool()`

Reads a value as a bool.

```text
bool(<value>)
```

It is null when the value is not a bool: a missing one, and also the string `"true"` and the number `1`. So a default is for them too: `coalesce(bool(payload.enabled), true)` is true when `payload.enabled` is the string `"false"`. A group key without a type is a string after the `stats`: use `bool()` in the `by`, as in `by bool(payload.enabled) as enabled`.

The number of Santa preflights for each sync result:

```text
events | where type == "santa_preflight"
       | stats count() by bool(payload.sync_session.sync_ok) as sync_ok
```

### `datetime()`

Reads a value as a datetime.

```text
datetime(<value>)
```

It reads what an agent wrote in an event: a string in a usual form, ISO 8601 for example, or a number, which is an epoch. A time without a zone is UTC. It is null when the value is not a time that it can read without a guess, for example a date written with slashes. A datetime that the query writes has one form: see the datetime literal. A group key without a type is a string after the `stats`, and no string says that it was a number: use `datetime()` in the `by`, as in `by datetime(payload.execution_time) as t`.

The audit events about the objects changed in the last week, by the time of the object:

```text
events | where type == "zentral_audit"
              and datetime(payload.object.new_value.updated_at) > now() - 7d
```

The executions of each day, by the time that the agent gave:

```text
events | where type == "santa_event"
       | stats count() by dateTrunc(datetime(payload.execution_time), 1d) as day
```

### `coalesce()`

The first value that is not null.

```text
coalesce(<value>, <value> [, ...])
```

The values have one type, or none of them has one. Beside a value with a type, for example a default, read a path that has none, as in `coalesce(number(payload.count), 1)`. The default is for each value that `number()`, `bool()` or `datetime()` reads as null: a missing one, and one that they cannot read. `payload.count is null` holds for a missing one only. Without a type, the first value that is not null is the one that the query reads: `coalesce(payload.a, payload.b) == 4` does not hold when `payload.a` is a string. Each argument selects one value for each row, so a path with `[]` is not an argument.

A test always has a value: `payload.enabled == true` is false, and not null, when the value is missing. So a test is the last argument only. For a default, read the value: `coalesce(bool(payload.enabled), true)`.

The name of a machine, from two inventory sources:

```text
events | where coalesce(machine.osquery.name, machine.munki.name) == "build-07"
```

The number of events for each decision, with a name for the events without one:

```text
events | where type == "santa_event"
       | stats count() by coalesce(string(payload.decision), "unknown") as decision
```

### `dateTrunc()`

The start of the minute, the hour, the day or the week of a datetime.

```text
dateTrunc(<datetime>, <unit>)
```

The unit is `1m`, `1h`, `1d` or `1w`, and no other duration. A day starts at midnight UTC, and a week starts on Monday. The first argument is a datetime: read a path that has no type with `datetime()`.

The number of events of each hour:

```text
events | where type == "santa_event" and created_at > now() - 1d
       | stats count() by dateTrunc(created_at, 1h) as hour
```

The number of machines that started to fail on each day:

```text
events | where type == "mdm_request" and payload.status == "failure"
       | stats min(created_at) as first_failure by serial_number
       | stats count() as devices by dateTrunc(first_failure, 1d) as day
```

### `now()`

The current time.

```text
now()
```

The events of the last 7 days:

```text
events | where created_at > now() - 7d
```

### `probe()`

Holds when a probe matched the row.

```text
probe(<id>)
```

It needs a row that has probe matches, so it is not available after `stats` or `paths`.

The argument is the ID of the probe, an integer without a sign.

The events that the probe 12 matched:

```text
events | where probe(12)
```

### `linked()`

Holds when the row is linked to an object.

```text
linked(<target>, <value> [, ...])
```

It needs a row that has linked objects, so it is not available after `stats` or `paths`.

The target is an entity type, for example `Santa::Configuration`, or the key of the link in a string. The values identify the object: each one is a string or an integer without a sign, and an object can have more than one. An entity type that the source does not have is an error. A key that no row has is not an error: the test holds for no row.

The 50 most recent events linked to a Santa configuration:

```text
events | where linked(Santa::Configuration, 18) | sort created_at desc | limit 50
```

The events linked to a file, with the key of the link and two values:

```text
events | where linked("file", "sha256", "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08")
```

## Operators

| Operator | Summary |
| --- | --- |
| `==` | Holds when two values are equal. |
| `!=` | Holds when two values are not equal. |
| `<` | Holds when the first value is smaller than the second. |
| `<=` | Holds when the first value is smaller than the second, or equal. |
| `>` | Holds when the first value is larger than the second. |
| `>=` | Holds when the first value is larger than the second, or equal. |
| `in` | Holds when the value is in a list of literals. |
| `contains` | Holds when a string contains another string. |
| `startswith` | Holds when a string starts with another string. |
| `endswith` | Holds when a string ends with another string. |
| `is null` | Holds when a path selects no value. |
| `not` | Holds when a test does not hold. |
| `and` | Holds when two tests hold. |
| `or` | Holds when at least one of two tests holds. |
| `+` | A datetime plus a duration. |
| `-` | A datetime minus a duration. |

### `==`

Holds when two values are equal.

```text
<value> == <value>
```

It compares exactly, case included.

The events of one type:

```text
events | where type == "santa_event"
```

### `!=`

Holds when two values are not equal.

```text
<value> != <value>
```

`a != b` is `not a == b`. So it holds when the path selects no value, and on a path with `[]` it holds when no element is equal.

The executions with another decision, and the events without a decision:

```text
events | where payload.decision != "ALLOW"
```

The executions with another decision only:

```text
events | where payload.decision is not null and payload.decision != "ALLOW"
```

### `<`

Holds when the first value is smaller than the second.

```text
<value> < <value>
```

It orders datetimes, numbers and strings, and not booleans.

The events before a time:

```text
events | where created_at < "2026-08-29T09:14:02.117Z"
```

### `<=`

Holds when the first value is smaller than the second, or equal.

```text
<value> <= <value>
```

It orders datetimes, numbers and strings, and not booleans.

The events up to a time:

```text
events | where created_at <= "2026-08-29T09:14:02.117Z"
```

### `>`

Holds when the first value is larger than the second.

```text
<value> > <value>
```

It orders datetimes, numbers and strings, and not booleans.

The events of the last hour:

```text
events | where created_at > now() - 1h
```

### `>=`

Holds when the first value is larger than the second, or equal.

```text
<value> >= <value>
```

It orders datetimes, numbers and strings, and not booleans.

The events from a day:

```text
events | where created_at >= "2026-12-01"
```

### `in`

Holds when the value is in a list of literals.

```text
<value> [not] in (<literal> [, ...])
```

It compares exactly, case included, as `==` does. The literals of a list have one type. `x not in ("a")` is `not x in ("a")`.

The events of two types:

```text
events | where type in ("santa_event", "santa_preflight")
```

The events of the machines with one of two tags:

```text
events | where machine.tags[].name in ("build", "ci")
```

The events of the other platforms, and the events without a platform:

```text
events | where machine.platform not in ("MACOS", "IOS")
```

### `contains`

Holds when a string contains another string.

```text
<value> [not] contains <string>
```

It compares exactly, case included, as `==` does. `x not contains "a"` is `not x contains "a"`.

The requests of an agent:

```text
events | where request.user_agent contains "santactl"
```

The other requests:

```text
events | where request.user_agent not contains "santactl"
```

### `startswith`

Holds when a string starts with another string.

```text
<value> [not] startswith <string>
```

It compares exactly, case included, as `==` does. `x not startswith "a"` is `not x startswith "a"`.

The executions in a folder:

```text
events | where type == "santa_event" and payload.file_path startswith "/Applications/"
```

The executions in the other folders:

```text
events | where type == "santa_event" and payload.file_path not startswith "/Applications/"
```

### `endswith`

Holds when a string ends with another string.

```text
<value> [not] endswith <string>
```

It compares exactly, case included, as `==` does. `x not endswith "a"` is `not x endswith "a"`.

The requests for one kind of path:

```text
events | where request.path endswith "/preflight/"
```

The requests for the other paths:

```text
events | where request.path not endswith "/preflight/"
```

### `is null`

Holds when a path selects no value.

```text
<value> is [not] null
```

`is not null` holds when the path selects at least one value. A key that a row does not have and a key with a null value are the same. There is no `null` literal: `x == null` is a syntax error.

The events without a machine:

```text
events | where serial_number is null
```

The events with a decision:

```text
events | where payload.decision is not null
```

### `not`

Holds when a test does not hold.

```text
not <test>
```

A test on a path that selects no value does not hold, so `not` in front of it holds: `not payload.x == "a"` holds for a row without `payload.x`. For the rows that have another value, add `payload.x is not null`.

The events that are not linked to a meta business unit:

```text
events | where not linked(Inventory::MetaBusinessUnit, 4)
```

### `and`

Holds when two tests hold.

```text
<test> and <test>
```

On two paths with `[]`, the two tests can hold for two different elements. For one element, put the test in the brackets: `machine.tags[where name == "x" and id == 5]`.

The failed requests of the last 7 days:

```text
events | where type == "mdm_request" and payload.status == "failure" and created_at > now() - 7d
```

### `or`

Holds when at least one of two tests holds.

```text
<test> or <test>
```

The events linked to one of two objects:

```text
events | where linked(Inventory::MetaBusinessUnit, 3) or linked(Santa::Configuration, 18)
```

### `+`

A datetime plus a duration.

```text
<datetime> + <duration>
```

The left side is a datetime: a function call, a path or an expression in parentheses, and never a literal. The right side is a duration literal.

The events of the first hour after a time that the payload gives:

```text
events | where type == "santa_event" and created_at < datetime(payload.execution_time) + 1h
```

### `-`

A datetime minus a duration.

```text
<datetime> - <duration>
```

The left side is a datetime: a function call, a path or an expression in parentheses, and never a literal. The right side is a duration literal. There is no other arithmetic.

The events of the last 30 minutes:

```text
events | where created_at > now() - 30m
```

## Precedence

| Level | Operators |
| --- | --- |
| 1 | `+` `-` |
| 2 | `in` `contains` `startswith` `endswith` |
| 3 | `==` `!=` `<` `<=` `>` `>=` |
| 4 | `is null` |
| 5 | `not` |
| 6 | `and` |
| 7 | `or` |

Level 1 binds the tightest, and parentheses group. `and`, `or`, `+` and `-` are left-associative: `now() - 7d + 1h` is `(now() - 7d) + 1h`. The levels 2, 3 and 4 do not chain: `a < b < c` is a syntax error. `not` before `in`, `contains`, `startswith` or `endswith` is one operator, at the level of the operator. `is null` binds looser than a comparison: `a == b is null` is `(a == b) is null`.

## Paths

A path selects zero, one or many values of a row. Without `[]`, it selects one value, or none when the row does not have the key.

| Path | Summary |
| --- | --- |
| Keys | A key of a row, then the keys of the objects inside it, separated by dots. |
| `[<index>]` | One element of an array, by its position from 0. |
| `[]` | Every element of an array. |
| `[where <test>]` | The elements of an array that a test holds for. |

### Keys

A key of a row, then the keys of the objects inside it, separated by dots.

```text
<key>.<key>
```

A path has no space. A dot is always a separator: a key in backticks cannot have one. In backticks, the escapes are those of a string, and `` \` `` for a backtick. At the start of a path, `not`, `true`, `false`, `null` and `linked` are not keys without backticks. A source declares the keys of its rows, and a key that it does not declare is an error, with the nearest name. Under a key that the source leaves open, for example the payload, a path that no row has is not an error: it selects no value. A path has at most 32 keys and brackets.

A key of the payload:

```text
events | where payload.decision == "BLOCK_UNKNOWN"
```

After a dot, a word is a key as you write it:

```text
events | where payload.2fa_enabled == true
```

Backticks for a key that is not a word:

```text
events | where machine.`workspace-one`.name == "build-07"
```

A word in backticks is the same key:

```text
events | where `type` == "santa_event"
```

### `[<index>]`

One element of an array, by its position from 0.

```text
<path>[<index>]
```

A number after a dot is a key, and never an index: `machine.tags.0` is the key `0`.

The name of the first tag:

```text
events | where machine.tags[0].name == "build"
```

### `[]`

Every element of an array.

```text
<path>[]
```

A test on a path with `[]` holds when it holds for at least one element.

The events of the machines with a tag:

```text
events | where machine.tags[].name == "build"
```

The events with a tag of the event:

```text
events | where tags[] == "heartbeat"
```

### `[where <test>]`

The elements of an array that a test holds for.

```text
<path>[where <test>]
```

The names in the test are the keys of an element, not the keys of the row. `where` touches the bracket. The path can go on after the bracket: `machine.tags[where id == 5].name`. The path before the bracket has at most 500 characters. A path in the brackets of another one counts with the path before those brackets.

The events of the machines with one tag that has this name and this ID:

```text
events | where machine.tags[where name == "build" and id == 5] is not null
```

## Literals

A literal is a value that the query writes.

| Literal | Summary |
| --- | --- |
| Strings | Characters in double quotes. |
| Datetimes | A string in the form of a date or of a date and a time, beside a datetime. |
| Numbers | An integer or a decimal. |
| Booleans | True or false. |
| Durations | An integer and a unit. |
| Lists | One literal or more, in parentheses. |

### Strings

Characters in double quotes.

```text
"<characters>"
```

The escapes are those of JSON: `\"`, `\\`, `\/`, `\b`, `\f`, `\n`, `\r`, `\t` and `\uXXXX`. A control character, a newline included, is written with an escape.

A string:

```text
events | where type == "santa_event"
```

A string with two double quotes:

```text
events | where payload.file_name == "the \"best\" app"
```

### Datetimes

A string in the form of a date or of a date and a time, beside a datetime.

```text
"<date>[T<time>[<offset>]]"
```

There is no datetime literal of its own: a string is a datetime when the other side of a comparison is one, in the list of an `in` on a datetime, beside a datetime in `coalesce()`, and in `datetime()`. The date is a year of four digits, a month and a day: `"2026-12-01"`, which is midnight. The time is hours and minutes, then seconds, then a fraction of at most 9 digits: `"2026-12-01T10:30"`, `"2026-12-01T10:30:00"`, `"2026-12-01T10:30:00.250"`. A space can replace the `T`. The offset is `Z` or hours and minutes from UTC: `"2026-12-01T10:30:00Z"`, `"2026-12-01T10:30:00+01:00"`, `"2026-12-01T10:30:00-0800"`, `"2026-12-01T10:30+01"`. Without an offset, the time is UTC. A string in another form is an error, and so is a date that does not exist, or a datetime before 1900 or after `"2262-04-11T23:47:16Z"`, the last second that an event store holds.

The events of one day:

```text
events | where created_at >= "2026-12-01" and created_at < "2026-12-02"
```

The events of 90 minutes, with a time in UTC and a time with an offset:

```text
events | where created_at >= "2026-12-01 10:30" and created_at < "2026-12-01T13:00:00+01:00"
```

The events of two exact times:

```text
events | where created_at in ("2026-12-01T10:30:00Z", "2026-12-01T10:30:00.250Z")
```

### Numbers

An integer or a decimal.

```text
[-]<digits>[.<digits>]
```

There is no exponent and no leading zero: `007` is an error. A number without a fraction is a signed or an unsigned 64-bit integer, and a number with a fraction is in the range of a 64-bit float.

An integer and a decimal:

```text
events | where payload.count >= -1 and payload.ratio < 0.5
```

### Booleans

True or false.

```text
true | false
```

There is no `null` literal: use `is null` and `is not null`.

The two booleans:

```text
events | where payload.enabled == true or payload.supervised == false
```

### Durations

An integer and a unit.

```text
<integer><unit>
```

The units are `s` for seconds, `m` for minutes, `h` for hours, `d` for days and `w` for weeks. There is no unit for a month or a year: they do not have one length. The integer has no leading zero, and a duration is at most 9223372036 seconds, about 292 years.

90 seconds:

```text
events | where created_at > now() - 90s
```

Two weeks:

```text
events | where created_at > now() - 2w
```

### Lists

One literal or more, in parentheses.

```text
(<literal> [, ...])
```

A list is the right side of `in` only. It has no trailing comma.

A list of two strings:

```text
events | where machine.platform in ("MACOS", "IOS")
```

## Grammar

The grammar is the file `zentral/core/zql/grammar.lark`. It is a Lark grammar, and Zentral parses with this file.

```lark
// ZQL, the Zentral query language.
//
// A query is a source, then stages separated by "|".
// Load with parser="lalr" (the default lexer is the contextual lexer).
// The contextual lexer emits a keyword only where the grammar accepts one,
// so "by" in "stats count() by by" and in "where by == 1" is a field name.

start: query

query: source ("|" stage)*

source: NAME

?stage: where
      | stats
      | sort
      | limit
      | keep
      | paths

where: _WHERE expr

stats: _STATS aggregation ("," aggregation)* group_by?
// "where" after an aggregate narrows this aggregate only: "count() where a == 1 as n".
aggregation: call condition? alias?
condition: _WHERE expr

paths: _PATHS group_by?

group_by: _BY group_key ("," group_key)*
group_key: expr alias?

alias: _AS IDENTIFIER

sort: _SORT sort_key ("," sort_key)*
sort_key: expr sort_order?
sort_order: ASC | DESC

limit: _LIMIT INT

keep: _KEEP key ("," key)*

// Precedence, loosest first. "or", "and" and the datetime arithmetic are left-associative.
// A comparison, a membership operator and the null test do not chain:
// "a < b < c", "a in (1) in (true)" and "a is null is null" are syntax errors.

?expr: or_expr

?or_expr: and_expr
        | or_expr _OR and_expr -> or_

?and_expr: not_expr
         | and_expr _AND not_expr -> and_

?not_expr: null_test
         | _NOT not_expr -> not_

// As in SQL, the null test binds looser than a comparison: "a == b is null" is "(a == b) is null".
?null_test: comparison
          | comparison _IS _NULL -> is_null
          | comparison _IS _NOT _NULL -> is_not_null

?comparison: membership
           | membership COMPARISON_OPERATOR membership -> compare

?membership: arithmetic
           | arithmetic _IN list -> in_
           | arithmetic _CONTAINS arithmetic -> contains
           | arithmetic _STARTSWITH arithmetic -> startswith
           | arithmetic _ENDSWITH arithmetic -> endswith
           | arithmetic _NOT _IN list -> not_in
           | arithmetic _NOT _CONTAINS arithmetic -> not_contains
           | arithmetic _NOT _STARTSWITH arithmetic -> not_startswith
           | arithmetic _NOT _ENDSWITH arithmetic -> not_endswith

?arithmetic: literal
           | linked
           | datetime

// The only arithmetic: a datetime plus or minus a duration.
// A literal is not a datetime, so "7d + 1d" and a string plus a duration are syntax errors.
?datetime: call
         | path
         | "(" expr ")"
         | datetime ARITHMETIC_OPERATOR DURATION -> datetime_arithmetic

call: IDENTIFIER "(" (expr ("," expr)*)? ")"

// An entity type appears in this production only.
linked: _LINKED "(" (ENTITY_TYPE | STRING) ("," linked_value)+ ")"
?linked_value: STRING | INT

path: (IDENTIFIER | QUOTED_KEY) segment*
segment: _DOT MEMBER_KEY -> member
        | _LSQB INDEX _RSQB -> index
        | _LSQB _RSQB -> flatten
        | _LSQB _ELEMENT_WHERE expr _RSQB_AFTER_EXPR -> filter
?key: NAME | QUOTED_KEY

list: "(" list_item ("," list_item)* ")"
?list_item: STRING | NUMBER | DURATION | boolean

?literal: STRING | NUMBER | DURATION | boolean
boolean: TRUE | FALSE

COMPARISON_OPERATOR: "==" | "!=" | "<=" | ">=" | "<" | ">"
ARITHMETIC_OPERATOR: "+" | "-"

// A keyword stops at the end of the word: "wherea" is not "where a", and "limit10" is not "limit 10".
// A terminal with a leading underscore is not in the parse tree.
_WORD_END: /(?![A-Za-z0-9_])/
_WHERE: "where" _WORD_END
_STATS: "stats" _WORD_END
_PATHS: "paths" _WORD_END
_BY: "by" _WORD_END
_AS: "as" _WORD_END
_SORT: "sort" _WORD_END
ASC: "asc" _WORD_END
DESC: "desc" _WORD_END
_LIMIT: "limit" _WORD_END
_KEEP: "keep" _WORD_END
_OR: "or" _WORD_END
_AND: "and" _WORD_END
_NOT: "not" _WORD_END
_IN: "in" _WORD_END
_CONTAINS: "contains" _WORD_END
_STARTSWITH: "startswith" _WORD_END
_ENDSWITH: "endswith" _WORD_END
_IS: "is" _WORD_END
_NULL: "null" _WORD_END
_LINKED: "linked" _WORD_END
TRUE: "true" _WORD_END
FALSE: "false" _WORD_END

// A path has no space: "a . b" and "tags [0]" are not "a.b" and "tags[0]".
// Each part of a path looks behind and touches the part before it. No part looks ahead,
// so the error for "machine." is the missing key at the end of the query, and not the dot.
_DOT: /(?<=[A-Za-z0-9_`\]])\./
_LSQB: /(?<=[A-Za-z0-9_`\]])\[/
_RSQB: /(?<=[0-9\[])\]/
// The elements of an array where a test holds: "tags[where name == "x" and id == 5]".
// "where" touches the bracket. The test is an expression, and its names are the keys of an element.
_ELEMENT_WHERE: /(?<=\[)where(?![A-Za-z0-9_])/
_RSQB_AFTER_EXPR: "]"
// After a dot, every word is a key as written: "true", "007", "2fa_enabled". Backticks for the rest.
MEMBER_KEY: /(?<=\.)/ (/[A-Za-z0-9_]+/ | _BACKTICKS)
INDEX: /(?<=\[)(0|[1-9][0-9]*)/

NAME: /[A-Za-z_][A-Za-z0-9_]*/
// A name at the start of an expression, and an alias, which a later stage reads as a path.
// The keywords that can start an expression are not names there, so a key named "true" takes backticks
// at the head of a path, and reads as a key after a dot.
// "null" is not a name there either, so "x == null" is a syntax error and not a path that matches nothing.
IDENTIFIER: /(?!(not|true|false|null|linked)(?![A-Za-z0-9_]))[A-Za-z_][A-Za-z0-9_]*/
ENTITY_TYPE: /[A-Za-z_][A-Za-z0-9_]*(::[A-Za-z_][A-Za-z0-9_]*)+/
// A key that is not an identifier: a space, a hyphen, a backtick, no character at all.
// The escapes are those of a string, and "\`". A control character is written with an escape.
// Never a dot, which is always a separator: not as a character, and not as "\u002e".
// A surrogate comes with its pair, as in a string.
QUOTED_KEY: _BACKTICKS
_BACKTICKS: /`([^`.\\\x00-\x1f\ud800-\udfff]|\\([`"\\\/bfnrt]|u(?!002[eE]|[dD][89a-fA-F])[0-9a-fA-F]{4}|u[dD][89abAB][0-9a-fA-F]{2}\\u[dD][c-fC-F][0-9a-fA-F]{2}))*`/
// No leading zero in a number, as in JSON: "007" is not 7.
INT: /0|[1-9][0-9]*/
NUMBER: /-?(0|[1-9][0-9]*)(\.[0-9]+)?(?![A-Za-z0-9_.])/
DURATION: /(0|[1-9][0-9]*)[smhdw](?![A-Za-z0-9_])/
// The JSON escapes. A control character, a newline included, is written with an escape.
// A surrogate is half of a character above U+FFFF, and it comes with its pair: "\ud83d\ude00" is one character.
// A surrogate alone is not a character, as an escape or as it is, and no store has a value to compare it with.
STRING: /"([^"\\\x00-\x1f\ud800-\udfff]|\\(["\\\/bfnrt]|u(?![dD][89a-fA-F])[0-9a-fA-F]{4}|u[dD][89abAB][0-9a-fA-F]{2}\\u[dD][c-fC-F][0-9a-fA-F]{2}))*"/

COMMENT: /\/\/[^\n]*/
// A no-break space is a space: a query pasted from a web page or a chat can have one, and it does not show.
WS: /[ \t\f\r\n\u00a0]+/
%ignore WS
%ignore COMMENT
```
