from datetime import datetime, timedelta
import logging
import re

from django.utils import timezone
from rest_framework import serializers

from ..models import ScheduleMode
from . import CommandBackend
from .base import Artifact, BaseCommand


logger = logging.getLogger("zentral.contrib.turbo.command_backends.os_log")


MAX_PREDICATE_LENGTH = 2048
# The UNCOMPRESSED size. The NDJSON of `log show` compresses about 20 times, so 1 GiB gives a zip
# archive of approximately 50 MB.
DEFAULT_MAX_SIZE = 2**30
MIN_MAX_SIZE = 2**20
# The presigned upload limit of the deployment, PRESIGNED_UPLOAD_MAX_SIZE. The archive is far smaller.
MAX_MAX_SIZE = 2 * 2**30
LEVELS = ("default", "info", "debug")
MAX_DATE_AGE = timedelta(days=3653)
MAX_DATE_LEAD = timedelta(days=1)
# `log show` accepts a window of one second. A shorter window than this is more likely a mistake.
MIN_DURATION = timedelta(seconds=10)
# The `log show --last` syntax, without the forms that it also tolerates: a leading + or a leading
# 0, and boot in another case. A number without a unit is a number of seconds.
LAST_RE = re.compile(r"(?:(?P<number>[1-9][0-9]{0,9})(?P<unit>[smhd]?)|boot)")
LAST_UNIT_SECONDS = {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}


class DateTimeStringSecondPrecisionField(serializers.DateTimeField):
    # backend_kwargs is a JSONField, so the value is stored as the string that the API returns.
    # `log show` takes whole seconds.
    def to_internal_value(self, value):
        try:
            value = super().to_internal_value(value)
        except OverflowError:
            # with USE_TZ = False, DRF converts an aware value to naive UTC without catching the overflow
            self.fail("overflow")
        return self.to_representation(value.replace(microsecond=0))


def validate_last(value):
    match = LAST_RE.fullmatch(value)
    if not match:
        raise serializers.ValidationError("Must be a number with an optional s, m, h or d unit, or boot")
    number = match.group("number")
    if number is not None:
        # in seconds, because a timedelta of 9999999999 days overflows
        seconds = int(number) * LAST_UNIT_SECONDS[match.group("unit")]
        if seconds < MIN_DURATION.total_seconds():
            raise serializers.ValidationError("Must be at least 10 seconds")
        if seconds > MAX_DATE_AGE.total_seconds():
            raise serializers.ValidationError("Must be at most 10 years")
    return value


def validate_os_log_kwargs(kwargs):
    # No unbounded dump of the whole log store
    if all(kwargs.get(key) is None for key in ("predicate", "start", "last")):
        raise serializers.ValidationError("Set a predicate, a start, or a last")
    # naive UTC, like the stored values: USE_TZ = False and TIME_ZONE = "UTC"
    now = timezone.now()
    dates = {}
    errors = {}
    for key in ("start", "end"):
        value = kwargs.get(key)
        if value is None:
            continue
        value = dates[key] = datetime.fromisoformat(value)
        if value < now - MAX_DATE_AGE:
            errors[key] = "Must be less than 10 years ago"
        elif value > now + MAX_DATE_LEAD:
            errors[key] = "Must be less than 1 day in the future"
    if not errors and len(dates) == 2 and dates["end"] - dates["start"] < MIN_DURATION:
        errors["end"] = "Must be at least 10 seconds after start"
    if errors:
        raise serializers.ValidationError(errors)


class OSLogKwargsSerializer(serializers.Serializer):
    # The agent gives the options to `log show`.
    # The predicate is not validated: `log show` reports a bad predicate in the run result.
    predicate = serializers.CharField(max_length=MAX_PREDICATE_LENGTH, required=False, allow_null=True,
                                      default=None)
    start = DateTimeStringSecondPrecisionField(required=False, allow_null=True, default=None)
    end = DateTimeStringSecondPrecisionField(required=False, allow_null=True, default=None)
    # The agent gives it to `log show --last` as it is, and `log show` applies its own rules when it overlaps
    # with `start` or `end`.
    last = serializers.CharField(validators=[validate_last], required=False, allow_null=True, default=None)
    # default: no flag, info: `--info`, debug: `--info --debug`
    level = serializers.ChoiceField(choices=LEVELS, default="default")
    # The agent stops `log show` before the next line goes over it
    max_size = serializers.IntegerField(min_value=MIN_MAX_SIZE, max_value=MAX_MAX_SIZE, default=DEFAULT_MAX_SIZE)

    def validate(self, data):
        validate_os_log_kwargs(data)
        return data


class OSLogBackend(BaseCommand):
    kind = CommandBackend.OS_LOG
    kwargs_keys = ("predicate", "start", "end", "last", "level", "max_size")
    kwargs_serializer = OSLogKwargsSerializer
    allowed_modes = frozenset([ScheduleMode.ONE_TIME])
    requires_upload = True
    artifacts = (
        # The agent zips the NDJSON file of `log show`
        Artifact(name="archive", stem="os_log", extension=".zip", content_type="application/zip"),
    )

    def wire_payload(self):
        payload = {"level": self.level, "max_size": self.max_size}
        for key in ("predicate", "last"):
            value = getattr(self, key)
            if value is not None:
                payload[key] = value
        # UTC with an offset, like the other dates that the agent reads
        for key in ("start", "end"):
            value = getattr(self, key)
            if value is not None:
                payload[key] = f"{value}+00:00"
        return payload
