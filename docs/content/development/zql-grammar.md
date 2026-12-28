---
title: ZQL grammar
weight: 315
---

ZQL is the Zentral query language for events. A query is a source, then stages separated by `|`:

```text
events
| where created_at > now() - 7d and type == "santa_event"
| where payload.decision == "BLOCK_UNKNOWN"
| stats count() as n by serial_number
| sort n desc
| limit 20
```

This page publishes the grammar of the language. No Zentral endpoint runs ZQL queries yet: the grammar is the first part, and the parts that check, authorize and run a query follow it.

The [ZQL reference](zql-reference.md) describes each stage, aggregate, function and operator of the language, with its syntax and examples.

The grammar is the file `zentral/core/zql/grammar.lark`. It is a [Lark](https://lark-parser.readthedocs.io/) grammar, and Zentral parses with it: the specification and the parser are the same file. The grammar at the end of this page is a copy of the file. The Docs workflow of the repository compares the copy with the file, and fails if they are different. The documentation build does not compare them.

## Read the grammar

- A rule name starts with a lowercase letter. A terminal name (a token) is in uppercase.
- A quoted string in a rule, for example `"|"`, is a punctuation mark.
- A keyword is a terminal, for example `_WHERE`. A terminal with a leading underscore is not in the parse tree.
- `?rule` removes the rule from the parse tree when it has one child. `-> name` gives a name to the tree node of an alternative.
- `x*` is zero or more `x`, `x+` is one or more, and `x?` is optional.

## Stages

| Stage | What it gives |
| --- | --- |
| `where` | the rows that a test holds for |
| `stats` | one row for each group, with the aggregates that you name |
| `sort` | the rows in order |
| `limit` | the first rows |
| `keep` | the rows, with only the top-level keys that you name |
| `paths` | one row for each path that the rows have |

## Paths and tests

A path selects zero, one or many values of a row. `payload.decision` selects one value, or none if the row does not have this key. `machine.tags[].name` selects the name of each tag.

A test holds when it holds for at least one of the values that its path selects:

```text
events | where machine.tags[].name == "build"
events | where machine.tags[].name in ("build", "ci")
```

`is null` holds when the path selects no value, and `is not null` when it selects at least one. There is no operator for arrays.

A negated operator is `not` in front of its test: `a != "x"` is `not a == "x"`, and `a not in ("x")` is `not a in ("x")`. So `machine.tags[].name != "build"` holds when no tag is named `build`.

`not` in front of a test holds when the test does not hold, also when its path selects no value. So `payload.decision != "ALLOW"` holds for a row that has no `payload.decision`. For the rows that have another decision, write `payload.decision is not null and payload.decision != "ALLOW"`.

## `where`

`where` introduces a test, and keeps what the test holds for. It has three places:

- **As a stage**, it keeps rows: `| where type == "santa_event"`.
- **After an aggregate**, it keeps the rows that this aggregate reads. The other aggregates of the stage read every row. It comes before `as`:

  ```text
  events
  | stats count() as requests,
          count() where payload.status == "failure" as failures
    by serial_number
  ```

- **In the brackets of a path**, it keeps the elements of an array. The names in the test are the keys of an element, and `where` touches the bracket:

  ```text
  events | where machine.tags[where name == "build" and id == 5] is not null
  ```

## Precedence

From the tightest to the loosest. Parentheses group:

| Level | Operators |
| --- | --- |
| 1 | `+` `-`: a datetime plus or minus a duration |
| 2 | `in`, `contains`, `startswith`, `endswith`, each one also with `not` before it |
| 3 | `==` `!=` `<` `<=` `>` `>=` |
| 4 | `is null`, `is not null` |
| 5 | `not` |
| 6 | `and` |
| 7 | `or` |

`and`, `or` and the datetime arithmetic are left-associative: `now() - 7d + 1h` is `(now() - 7d) + 1h`. The levels 2, 3 and 4 do not chain: `a < b < c`, `a in ("x") in (true)` and `a is null is null` are syntax errors.

`is null` binds looser than a comparison, as in SQL: `a == b is null` is `(a == b) is null`. A null test is not the side of a comparison: `a is null == true` is a syntax error, and `(a is null) == true` is not.

`not` before `in`, `contains`, `startswith` or `endswith` is one operator: `type not in ("a", "b")` is the same filter as `not type in ("a", "b")`. Before another operator it is a syntax error: write `not a == 1` or `a != 1`, and `a is not null`.

The only arithmetic is a datetime plus or minus a duration. The right side of `+` and `-` is a duration literal. The left side is a function call, a path or an expression in parentheses. A literal is not a datetime, so `"2026-12-01" + 1d` and `7d + 1d` are syntax errors. The grammar does not look at the type of the left side: `payload.count + 1d` and `("2026-12-01") + 1d` parse, and the part that checks a query refuses them.

## Lexical rules

- **Spaces**, tabs and line breaks separate the words, and a query can have as many as you want between two of them. A no-break space is a space: a query that you paste from a web page can have one.
- **Comments** start with `//` and stop at the end of the line.
- **Strings** are in double quotes. The escapes are the JSON escapes: `\"`, `\\`, `\/`, `\b`, `\f`, `\n`, `\r`, `\t` and `\uXXXX`. Another escape is an error. A character above U+FFFF is two `\uXXXX` escapes, a pair of surrogates: `\ud83d\ude00` is one character. A surrogate without its pair is an error. A control character, a newline included, is an error in a string: write it with an escape.
- **Numbers** are an integer or a decimal, with an optional leading `-`. There is no exponent and no leading zero: `007` is an error.
- **Durations** are an integer and a unit: `s`, `m` (minutes), `h`, `d` or `w`. For example `7d`. The integer has no leading zero: `07d` is an error.
- **`limit` and an index** take an integer with no sign and no leading zero: `limit 007` and `machine.tags[01]` are errors.
- **Booleans** are `true` and `false`. There is no `null` literal: use `is null` and `is not null`.
- **Lists** are one or more literals in parentheses, with no trailing comma. A list is the right side of `in` only.
- **Paths** select keys with dots and array elements with brackets. `machine.tags[0].name` selects element 0, `machine.tags[].name` selects every element, `machine.tags[where id == 5].name` selects the elements that the test holds for, and `machine.tags.0` selects a key named `0`. After a dot, every word is a key as you write it: `payload.true` selects the key `true`, `machine.tags.007` the key `007` and `payload.2fa_enabled` the key `2fa_enabled`. A path has no space: `machine . platform`, `machine.tags [0]` and `machine.tags[ where id == 5]` are errors. The test after `where` is an expression, with spaces as you want.
- **Backticks** quote a key that is not a word, for example ``machine.`workspace-one`.name``. Between the backticks, the escapes are the escapes of a string, and `` \` `` for a backtick: `` payload.`a\`b` `` selects the key ``a`b``, and `` payload.`C:\\Users` `` the key `C:\Users`. Another escape is an error. A control character is an error: write it with an escape, for example `` payload.`a\tb` ``. Two backticks with nothing between them select the key with an empty name: ``` payload.`` ```. A key in backticks cannot contain a dot, and `\u002e` is an error too: a dot is always a separator.
- **Keywords** are lowercase, and the language is case-sensitive. A keyword stops at the end of the word: `wherea` and `limit10` are errors.
- A keyword is a keyword only where the grammar accepts one. `stats count() by by` groups on a field named `by`, and `where by == "x"` filters on it.
- At the start of an expression, and in an alias, `not`, `true`, `false`, `null` and `linked` are not names. To select a key with one of these names at the start of a path, use backticks: `` `true` ``. After a dot, no word is a keyword.
- An entity type, for example `Santa::Configuration`, is only the first argument of `linked()`. The other arguments are strings and integers.

## Length

A query has at most 65536 characters, and the spaces and the comments count. The parser refuses a longer query before it reads it: the syntax error gives the place of the first character past the limit.

## Depth

A query nests at most 32 levels. The query is the first level, and a stage is the second. An operator, a function call, a path, a part of a path and a literal are one level each, inside the construct that holds them: `events | where not a.b` has 5 levels, for the query, the stage, `not`, the path and its key `b`. A chain of `and` or of `or` is one level, whatever its length, and parentheses add none. A negated operator is two levels, for `not` and for its test: `events | where a != 1` has 5 levels, and `events | where a == 1` has 4.

The grammar accepts any depth. The parser counts the levels after it, and a deeper query is a syntax error.

## Ranges

The grammar accepts an integer of any size. The parser refuses, as a syntax error, a value that an event store cannot hold or cannot compute with:

| Literal | Accepted |
|---|---|
| A number without a fraction | `-9223372036854775808` to `18446744073709551615`: a signed or an unsigned 64-bit integer |
| A number with a fraction | The range of a 64-bit float, with as many digits as you want |
| A duration | At most 9223372036 seconds, about 292 years: `15250w`, `106751d`, `2562047h` |
| `limit` | `1` to `9223372036854775807` |
| An index, and an integer argument of `linked()` | `0` to `9223372036854775807` |

`limit 0` is an error. It would give no row for a query that matches events. To know if a query matches, use `limit 1`, and to know how many events match, use `stats count()`.

## The grammar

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
