from datetime import datetime, timezone
from django.test import SimpleTestCase
from zentral.core.zql.datetimes import DATETIME_EXAMPLES, MAX_NANOSECONDS, MIN_NANOSECONDS, read_datetime


def nanoseconds(*args):
    return int(datetime(*args, tzinfo=timezone.utc).timestamp()) * 10**9


READ = (
    ("2026-12-01", nanoseconds(2026, 12, 1)),
    ("2026-12-01 10:30", nanoseconds(2026, 12, 1, 10, 30)),
    ("2026-12-01T10:30", nanoseconds(2026, 12, 1, 10, 30)),
    ("2026-12-01T10:30:15", nanoseconds(2026, 12, 1, 10, 30, 15)),
    ("2026-12-01T10:30:15Z", nanoseconds(2026, 12, 1, 10, 30, 15)),
    ("2026-12-01T10:30Z", nanoseconds(2026, 12, 1, 10, 30)),
    ("2026-12-01 10:30:15.5", nanoseconds(2026, 12, 1, 10, 30, 15) + 500_000_000),
    ("2026-12-01T10:30:15.123456", nanoseconds(2026, 12, 1, 10, 30, 15) + 123_456_000),
    ("2026-12-01T10:30:15.123456789Z", nanoseconds(2026, 12, 1, 10, 30, 15) + 123_456_789),
    ("2026-12-01T10:30:15.000000001", nanoseconds(2026, 12, 1, 10, 30, 15) + 1),
    ("2026-12-01T10:30:15+00:00", nanoseconds(2026, 12, 1, 10, 30, 15)),
    ("2026-12-01T10:30:15+02:00", nanoseconds(2026, 12, 1, 8, 30, 15)),
    ("2026-12-01T10:30:15+0200", nanoseconds(2026, 12, 1, 8, 30, 15)),
    ("2026-12-01T10:30:15+02", nanoseconds(2026, 12, 1, 8, 30, 15)),
    ("2026-12-01T10:30:15-05:30", nanoseconds(2026, 12, 1, 16, 0, 15)),
    ("2026-12-01T00:30-01:00", nanoseconds(2026, 12, 1, 1, 30)),
    ("2026-12-01T10:30:15.25+23:59", nanoseconds(2026, 11, 30, 10, 31, 15) + 250_000_000),
    ("2028-02-29", nanoseconds(2028, 2, 29)),
    ("1970-01-01", 0),
    ("1969-12-31T23:59:59.999999999", -1),
    ("1900-01-01", MIN_NANOSECONDS),
    ("1900-01-01T01:00+01:00", MIN_NANOSECONDS),
    ("2262-04-11T23:47:16.854775807", MAX_NANOSECONDS),
    ("2262-04-12T01:47:16.854775807+02:00", MAX_NANOSECONDS),
)

NOT_READ = (
    "",
    "banana",
    "2026",
    "2026-12",
    "2026-12-1",
    "26-12-01",
    "2026/12/01",
    "01/12/2026",
    "20261201",
    "20261201T103000Z",
    "2026-12-01T",
    "2026-12-01T10",
    "2026-12-01T1030",
    "2026-12-01 10:30:",
    "2026-12-01T10:30:15.",
    "2026-12-01T10:30:15.1234567890",
    "2026-12-01T10:30:15,5",
    "2026-12-01Z",
    "2026-12-01+02:00",
    "2026-12-01T10:30 UTC",
    "2026-12-01T10:30:15 Z",
    "2026-12-01T10:30:15z",
    "2026-12-01t10:30:15",
    "2026-12-01T10:30:15+2",
    "2026-12-01T10:30:15+02:0",
    "2026-12-01T10:30:15+24:00",
    "2026-12-01T10:30:15+02:60",
    "2026-12-01T10:30:15[Europe/Paris]",
    "2026-12-01T10:30:15 CET",
    " 2026-12-01",
    "2026-12-01 ",
    "2026-12-01\n",
    "2026-12-01  10:30",
    "2026-13-01",
    "2026-00-01",
    "2026-02-30",
    "2027-02-29",
    "2026-12-01T24:00",
    "2026-12-01T10:60",
    "2026-12-01T10:30:60",
    "0000-01-01",
    "1899-12-31T23:59:59.999999999",
    "1900-01-01T00:00+00:01",
    "2262-04-11T23:47:16.854775808",
    "2262-04-12",
    "9999-12-31",
    "９９９９-12-31",
    "2026-12-0١",
    "1764547200",
    "Sun, 01 Nov 2026 10:00:00 GMT",
    "now",
)


class ZQLDatetimesTestCase(SimpleTestCase):
    def test_read(self):
        for text, expected in READ:
            with self.subTest(text=text):
                self.assertEqual(read_datetime(text), expected)

    def test_not_read(self):
        for text in NOT_READ:
            with self.subTest(text=text):
                self.assertIsNone(read_datetime(text))

    def test_range(self):
        self.assertEqual(MIN_NANOSECONDS, -2208988800 * 10**9)
        self.assertEqual(MAX_NANOSECONDS, 2**63 - 1)

    def test_examples(self):
        for text in DATETIME_EXAMPLES.replace(" or ", ", ").split(", "):
            with self.subTest(text=text):
                self.assertIsNotNone(read_datetime(text.strip('"')))

    def test_isoformat(self):
        for value in (
            datetime(2026, 12, 1, 10, 30, 15),
            datetime(2026, 12, 1, 10, 30, 15, 123456),
            datetime(2026, 12, 1, 10, 30, 15, tzinfo=timezone.utc),
            datetime(2026, 12, 1, 10, 30, 15, 123456, tzinfo=timezone.utc),
        ):
            with self.subTest(value=value):
                expected = int(value.replace(tzinfo=timezone.utc).timestamp()) * 10**9 + value.microsecond * 1000
                self.assertEqual(read_datetime(value.isoformat()), expected)
                self.assertEqual(read_datetime(value.isoformat(sep=" ")), expected)
