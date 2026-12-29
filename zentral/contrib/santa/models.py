import logging
import random
import re
import uuid
from collections import namedtuple

from django.contrib.postgres.expressions import ArraySubquery
from django.contrib.postgres.fields import ArrayField
from django.core.exceptions import ValidationError
from django.core.validators import (
    MaxValueValidator,
    MinLengthValidator,
    MinValueValidator,
)
from django.db import connection, models
from django.db.models import Case, Count, Exists, F, IntegerField, OuterRef, Q, Value, When
from django.urls import reverse
from django.utils.crypto import get_random_string
from django.utils.functional import cached_property
from django.utils.http import urlencode
from django.utils.translation import gettext_lazy as _
from realms.models import Realm, RealmGroup, RealmUser

from zentral.conf import api_base_url, settings
from zentral.contrib.inventory.models import BaseEnrollment, Certificate, File, MachineTag, MetaMachine, Tag
from zentral.core.incidents.models import Severity
from zentral.utils.text import shard

logger = logging.getLogger("zentral.contrib.santa.models")


# Targets


class TargetManager(models.Manager):
    def summary(self):
        query = (
            "with collected_files as ("
            "  select f.cdhash, f.sha_256, f.signed_by_id, f.signing_id, f.name"
            "  from inventory_file as f"
            "  join inventory_source as s on (f.source_id = s.id)"
            "  where s.module = 'zentral.contrib.santa' and s.name = 'Santa events'"
            "  group by f.cdhash, f.sha_256, f.signed_by_id, f.signing_id, f.name"
            "), collected_certificates as ("
            "  select c.sha_256, c.common_name"
            "  from inventory_certificate as c"
            "  join collected_files as f on (c.id = f.signed_by_id)"
            "  group by c.sha_256, c.common_name"
            "), collected_team_ids as ("
            "  select c.organizational_unit, c.organization"
            "  from inventory_certificate as c"
            "  join collected_files as f on (c.id = f.signed_by_id)"
            "  where c.organizational_unit ~ '[A-Z0-9]{10}'"
            "  group by c.organizational_unit, c.organization"
            ") "
            "select 'cdhash' as target_type,"
            "count(distinct cdhash) as target_count,"
            "(select count(distinct t.id)"
            " from santa_target as t"
            " join collected_files as f on (t.type = 'CDHASH' and t.identifier=f.cdhash)"
            " join santa_rule as r on (t.id = r.target_id)) as rule_count "
            "from collected_files "
            "where cdhash is not null "
            "union "
            "select 'binary' as target_type,"
            "count(*) as target_count,"
            "(select count(distinct t.id)"
            " from santa_target as t"
            " join collected_files as f on (t.type = 'BINARY' and t.identifier=f.sha_256)"
            " join santa_rule as r on (t.id = r.target_id)) as rule_count "
            "from collected_files "
            "union "
            "select 'certificate' as target_type,"
            "count(*) as target_count,"
            "(select count(distinct t.id)"
            " from santa_target as t"
            " join collected_certificates as c on (t.type = 'CERTIFICATE' and t.identifier=c.sha_256)"
            " join santa_rule as r on (t.id = r.target_id)) as rule_count "
            "from collected_certificates "
            "union "
            "select 'teamid' as target_type,"
            "count(*) as target_count,"
            "(select count(distinct t.id)"
            " from santa_target as t"
            " join collected_team_ids as i on (t.type = 'TEAMID' and t.identifier=i.organizational_unit)"
            " join santa_rule as r on (t.id = r.target_id)) as rule_count "
            "from collected_team_ids "
            "union "
            "select 'signingid' as target_type,"
            "count(distinct signing_id) as target_count,"
            "(select count(distinct t.id)"
            " from santa_target as t"
            " join collected_files as f on (t.type = 'SIGNINGID' and t.identifier=f.signing_id)"
            " join santa_rule as r on (t.id = r.target_id)) as rule_count "
            "from collected_files "
            "where signing_id is not null "
            "union "
            "select 'bundle' as target_type,"
            "count(*) as target_count,"
            "(select count(distinct b.id)"
            " from santa_bundle as b"
            " join santa_rule as r on (b.target_id = r.target_id)) as rule_count "
            "from santa_bundle "
            "union "
            "select 'metabundle' as target_type,"
            "count(*) as target_count,"
            "(select count(distinct mb.id)"
            " from santa_metabundle as mb"
            " join santa_rule as r on (mb.target_id = r.target_id)) as rule_count "
            "from santa_metabundle"
        )
        cursor = connection.cursor()
        cursor.execute(query)
        summary = {"total": 0}
        for target_type, target_count, rule_count in cursor.fetchall():
            summary[target_type.lower()] = {"count": target_count, "rule_count": rule_count}
            summary["total"] += target_count
        return summary

    def get_teamid_objects(self, identifier):
        query = (
            "select c.organizational_unit, c.organization "
            "from inventory_certificate as c "
            "join inventory_file as f on (f.signed_by_id = c.id) "
            "join inventory_source as s on (s.id = f.source_id) "
            "where s.module = 'zentral.contrib.santa' and s.name = 'Santa events' "
            "and c.organizational_unit = %s "
            "group by c.organizational_unit, c.organization "
            "order by c.organization, c.organizational_unit"
        )
        cursor = connection.cursor()
        cursor.execute(query, [identifier])
        nt_teamid = namedtuple('TeamID', [col[0] for col in cursor.description])
        return [nt_teamid(*row) for row in cursor.fetchall()]

    def search_teamid_objects(self, **kwargs):
        q = kwargs.get("query")
        if not q:
            return []
        q = "%{}%".format(connection.ops.prep_for_like_query(q))
        query = (
            "select c.organizational_unit, c.organization "
            "from inventory_certificate as c "
            "join inventory_file as f on (f.signed_by_id = c.id) "
            "join inventory_source as s on (s.id = f.source_id) "
            "where s.module = 'zentral.contrib.santa' and s.name = 'Santa events' "
            "and ("
            "  upper(c.organizational_unit) like upper(%s)"
            "  or upper(c.organization) like upper(%s)"
            ") "
            "group by c.organizational_unit, c.organization "
            "order by c.organization, c.organizational_unit"
        )
        cursor = connection.cursor()
        cursor.execute(query, [q, q])
        nt_teamid = namedtuple('TeamID', [col[0] for col in cursor.description])
        return [nt_teamid(*row) for row in cursor.fetchall()]

    def get_cdhash_objects(self, identifier):
        query = (
            "select f.cdhash "
            "from inventory_file as f "
            "join inventory_source as s on (s.id = f.source_id) "
            "where s.module = 'zentral.contrib.santa' and s.name = 'Santa events' "
            "and f.cdhash = %s "
            "group by f.cdhash "
            "order by f.cdhash"
        )
        cursor = connection.cursor()
        cursor.execute(query, [identifier])
        nt_cdhash = namedtuple('CDHash', [col[0] for col in cursor.description])
        return [nt_cdhash(*row) for row in cursor.fetchall()]

    def search_cdhash_objects(self, **kwargs):
        q = kwargs.get("query")
        if not q:
            return []
        q = "%{}%".format(connection.ops.prep_for_like_query(q))
        query = (
            "select f.cdhash "
            "from inventory_file as f "
            "join inventory_source as s on (s.id = f.source_id) "
            "where s.module = 'zentral.contrib.santa' and s.name = 'Santa events' "
            "and upper(f.cdhash) like upper(%s) "
            "group by f.cdhash "
            "order by f.cdhash"
        )
        cursor = connection.cursor()
        cursor.execute(query, [q])
        nt_cdhash = namedtuple('CDHash', [col[0] for col in cursor.description])
        return [nt_cdhash(*row) for row in cursor.fetchall()]

    def get_signingid_objects(self, identifier):
        query = (
            "select f.signing_id "
            "from inventory_file as f "
            "join inventory_source as s on (s.id = f.source_id) "
            "where s.module = 'zentral.contrib.santa' and s.name = 'Santa events' "
            "and f.signing_id = %s "
            "group by f.signing_id "
            "order by f.signing_id"
        )
        cursor = connection.cursor()
        cursor.execute(query, [identifier])
        nt_signingid = namedtuple('SigningID', [col[0] for col in cursor.description])
        return [nt_signingid(*row) for row in cursor.fetchall()]

    def search_signingid_objects(self, **kwargs):
        q = kwargs.get("query")
        if not q:
            return []
        q = "%{}%".format(connection.ops.prep_for_like_query(q))
        query = (
            "select f.signing_id "
            "from inventory_file as f "
            "join inventory_source as s on (s.id = f.source_id) "
            "where s.module = 'zentral.contrib.santa' and s.name = 'Santa events' "
            "and upper(f.signing_id) like upper(%s) "
            "group by f.signing_id "
            "order by f.signing_id"
        )
        cursor = connection.cursor()
        cursor.execute(query, [q])
        nt_signingid = namedtuple('SigningID', [col[0] for col in cursor.description])
        return [nt_signingid(*row) for row in cursor.fetchall()]

    def get_targets_display_strings(self, targets):
        queries = {
            "CDHASH": "select f.name display_str, f.cdhash identifier "
                      "from inventory_file f "
                      "join inventory_source s on (f.source_id = s.id) "
                      "where s.module = 'zentral.contrib.santa' and s.name = 'Santa events' "
                      "and cdhash in %(CDHASH)s",
            "BINARY": "select f.name display_str, f.sha_256 identifier "
                      "from inventory_file f "
                      "join inventory_source s on (f.source_id = s.id) "
                      "where s.module = 'zentral.contrib.santa' and s.name = 'Santa events' "
                      "and sha_256 in %(BINARY)s",
            "SIGNINGID": "select f.name display_str, f.signing_id identifier "
                         "from inventory_file f "
                         "join inventory_source s on (f.source_id = s.id) "
                         "where s.module = 'zentral.contrib.santa' and s.name = 'Santa events' "
                         "and signing_id in %(SIGNINGID)s",
            "BUNDLE": "select b.name || ' ' || b.version display_str, t.identifier "
                      "from santa_bundle b "
                      "join santa_target t on (b.target_id = t.id) "
                      "and t.identifier in %(BUNDLE)s",
            "CERTIFICATE": "select c.organization display_str, c.sha_256 identifier "
                           "from inventory_certificate c "
                           "where c.sha_256 in %(CERTIFICATE)s",
            "TEAMID": "select c.organization display_str, c.organizational_unit identifier "
                      "from inventory_certificate c "
                      "where c.organizational_unit in %(TEAMID)s",
            "METABUNDLE": "select max(b.name) display_str, t.identifier "
                          "from santa_metabundle mb "
                          "join santa_bundle b on (b.metabundle_id = mb.id) "
                          "join santa_target t on (mb.target_id = t.id) "
                          "where t.identifier in %(METABUNDLE)s "
                          "group by t.identifier",
        }
        kwargs = {}
        query_keys = set()
        for target_type, target_identifier in targets:
            query_keys.add(target_type.value)
            kwargs.setdefault(target_type, set()).add(target_identifier)
        query = " UNION ".join(queries[key] for key in query_keys)
        found_targets = {}
        if not query:
            return found_targets
        with connection.cursor() as cursor:
            cursor.execute(query, {k: tuple(v) for k, v in kwargs.items()})
            columns = [c.name for c in cursor.description]
            for row in cursor.fetchall():
                result = dict(zip(columns, row))
                for target_type, target_identifier in targets:
                    if target_identifier == result["identifier"]:
                        found_targets[(target_type, target_identifier)] = result["display_str"]
                        break
        return found_targets


class Target(models.Model):
    class Type(models.TextChoices):
        TEAM_ID = "TEAMID", _("Team ID")
        CERTIFICATE = "CERTIFICATE", _("Certificate")
        METABUNDLE = "METABUNDLE", _("MetaBundle")
        BUNDLE = "BUNDLE", _("Bundle")
        SIGNING_ID = "SIGNINGID", _("Signing ID")
        BINARY = "BINARY", _("Binary")
        CDHASH = "CDHASH", _("cdhash")

        @property
        def has_sha256_identifier(self):
            return self.value in (self.BINARY, self.BUNDLE, self.CERTIFICATE, self.METABUNDLE)

        @property
        def is_native(self):
            # BUNDLE and METABUNDLE are only intended to use on the server side
            return self.value not in (self.BUNDLE, self.METABUNDLE)

        @classmethod
        def rule_choices(cls):
            return [(member.value, member.label) for member in cls if member.is_native]

        @classmethod
        def rule_order(cls):
            """The order the client reads the types in, narrowest first.

            The Rules tab of a machine lists them in it, so a page reads like the precedence: a
            cdhash rule answers before the Team ID rule of the same binary.
            """
            return [cls.CDHASH, cls.BINARY, cls.SIGNING_ID, cls.CERTIFICATE, cls.TEAM_ID]

        @property
        def compatible_with_compiler_policy(self):
            # the client only accepts the compiler state on these rule types
            return self.value in (self.SIGNING_ID, self.BINARY, self.CDHASH)

        @classmethod
        def compiler_policy_error(cls):
            return "Only available for {} targets".format(
                ", ".join(member.value for member in cls if member.compatible_with_compiler_policy)
            )

        @property
        def url_name(self):
            return f"santa:{self.value.lower()}"

    id = models.BigAutoField(primary_key=True)
    type = models.CharField(choices=Type.choices, max_length=16)
    identifier = models.CharField(max_length=256)
    created_at = models.DateTimeField(auto_now_add=True)

    objects = TargetManager()

    class Meta:
        unique_together = (("type", "identifier"),)

    def get_absolute_url(self):
        target_type = self.Type(self.type)
        return reverse(target_type.url_name, args=(self.identifier,))

    @cached_property
    def team_id(self):
        if self.type == self.Type.SIGNING_ID:
            return self.identifier.split(":")[0]
        elif self.type == self.Type.TEAM_ID:
            return self.identifier

    @cached_property
    def files(self):
        qs = File.objects.select_related("bundle").filter(
            source__module="zentral.contrib.santa",
            source__name="Santa events"
        )
        if self.type == self.Type.BINARY:
            return list(qs.filter(sha_256=self.identifier))
        elif self.type == self.Type.CDHASH:
            return list(qs.filter(cdhash=self.identifier))
        elif self.type == self.Type.SIGNING_ID:
            return list(qs.filter(signing_id=self.identifier))
        else:
            return []

    @cached_property
    def certificates(self):
        if self.type == self.Type.CERTIFICATE:
            return list(Certificate.objects.filter(sha_256=self.identifier))
        else:
            return []

    @cached_property
    def team_ids(self):
        if self.team_id:
            return Target.objects.get_teamid_objects(self.team_id)
        else:
            return []

    def serialize_for_event(self):
        d = {"type": self.type}
        if self.type == self.Type.CDHASH:
            d["cdhash"] = self.identifier
        elif self.type == self.Type.SIGNING_ID:
            d["signing_id"] = self.identifier
        elif self.type == self.Type.TEAM_ID:
            d["team_id"] = self.identifier
        else:
            d["sha256"] = self.identifier
        return d


class TargetCounter(models.Model):
    id = models.BigAutoField(primary_key=True)
    target = models.ForeignKey(Target, on_delete=models.CASCADE)
    configuration = models.ForeignKey("santa.Configuration", on_delete=models.CASCADE)
    blocked_count = models.IntegerField(default=0)
    collected_count = models.IntegerField(default=0)
    executed_count = models.IntegerField(default=0)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        unique_together = (("target", "configuration"),)


class TargetState(models.Model):
    class State(models.IntegerChoices):
        BANNED = -100
        SUSPECT = -50
        UNTRUSTED = 0
        PARTIALLY_ALLOWLISTED = 50
        GLOBALLY_ALLOWLISTED = 100

    target = models.ForeignKey(Target, on_delete=models.CASCADE)
    configuration = models.ForeignKey("santa.Configuration", on_delete=models.CASCADE)
    flagged = models.BooleanField(default=False)
    state = models.IntegerField(choices=State.choices, default=State.UNTRUSTED)
    score = models.IntegerField(default=0)
    reset_at = models.DateTimeField(null=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        unique_together = (("target", "configuration"),)

    def serialize_for_event(self):
        state = self.State(self.state)
        return {
            "target": self.target.serialize_for_event(),
            "configuration": self.configuration.serialize_for_event(keys_only=True),
            "flagged": self.flagged,
            "state": state.value,
            "state_display": state.name,
            "score": self.score,
            "reset_at": self.reset_at.isoformat() if self.reset_at else None,
            "created_at": self.created_at.isoformat(),
            "updated_at": self.updated_at.isoformat(),
        }


class MetaBundle(models.Model):
    target = models.OneToOneField(Target, on_delete=models.PROTECT)
    signing_id_targets = models.ManyToManyField(Target, related_name="parent_metabundle")
    created_at = models.DateTimeField(auto_now_add=True)

    @cached_property
    def signing_ids(self):
        return [sit.identifier for sit in self.signing_id_targets.all().order_by("identifier")]


class BundleManager(models.Manager):
    def search(self, **kwargs):
        name = kwargs.get("name")
        if name:
            qs = self.filter(Q(name__icontains=name) | Q(bundle_id__icontains=name))
            return (
                qs.select_related("target")
                  .annotate(binary_target_count=Count("binary_targets"))
                  .order_by("name")
            )
        else:
            return []


class Bundle(models.Model):
    target = models.OneToOneField(Target, on_delete=models.PROTECT)

    path = models.TextField()
    executable_rel_path = models.TextField()
    bundle_id = models.TextField()
    name = models.TextField()
    version = models.TextField()
    version_str = models.TextField()

    binary_count = models.PositiveIntegerField()
    binary_targets = models.ManyToManyField(Target, related_name="parent_bundle")
    uploaded_at = models.DateTimeField(null=True)

    metabundle = models.ForeignKey(MetaBundle, on_delete=models.SET_NULL, null=True)

    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    objects = BundleManager()

    def __str__(self):
        return f"{self.bundle_id} {self.version_str}"

    def get_absolute_url(self):
        return reverse("santa:bundle", args=(self.target.identifier,))

    def files(self):
        return File.objects.filter(
            source__module="zentral.contrib.santa",
            source__name="Santa events",
            sha_256__in=self.binary_targets.values_list("identifier", flat=True)
        ).order_by("name")


# Configuration / Enrollment


class ConfigurationManager(models.Manager):
    def summary(self):
        query = (
            "select c.id as pk, c.name, c.created_at,"
            "(select count(*) from santa_enrollment where configuration_id = c.id) as enrollment_count,"
            # distinct: a machine that enrolled twice is one machine, and the count links to
            # the machine list, which gives one row per serial number
            "(select count(distinct m.serial_number) from santa_enrolledmachine as m "
            " join santa_enrollment as e on (m.enrollment_id = e.id) "
            " where e.configuration_id = c.id) as machine_count,"
            "(select count(*) from santa_rule where configuration_id = c.id) as rule_count "
            "from santa_configuration as c "
            "order by c.name, c.created_at"
        )
        cursor = connection.cursor()
        cursor.execute(query)
        columns = [c.name for c in cursor.description]
        return [dict(zip(columns, row)) for row in cursor.fetchall()]

    def for_deletion(self):
        return self.annotate(
            # no enrollments
            enrollment_count=Count("enrollment")
        ).filter(
            enrollment_count=0
        )


def voting_portal_event_detail_url(realm):
    if not realm or not realm.user_portal:
        return None
    if not settings["apps"]["zentral.contrib.santa"].get("user_portal"):
        return None
    path = reverse("realms_public:santa_up:event_detail", args=(realm.pk,))
    params = ("bofid=%bundle_or_file_identifier%&fid=%file_identifier%"
              "&mid=%machine_id%&tid=%team_id%&sid=%signing_id%&cdh=%cdhash%")
    return f"{api_base_url()}{path}?{params}"


class Configuration(models.Model):
    class EventDetailSource(models.TextChoices):
        LOCAL = "LOCAL", _("Local configuration")
        VOTING_PORTAL = "VOTING_PORTAL", _("Voting portal")
        CUSTOM = "CUSTOM", _("Custom")
        NONE = "NONE", _("None")

    MONITOR_MODE = 1
    LOCKDOWN_MODE = 2
    CLIENT_MODE_CHOICES = (
        (MONITOR_MODE, "Monitor"),
        (LOCKDOWN_MODE, "Lockdown"),
    )
    PREFLIGHT_MONITOR_MODE = "MONITOR"
    PREFLIGHT_LOCKDOWN_MODE = "LOCKDOWN"
    DEFAULT_BATCH_SIZE = 50
    DEFAULT_FULL_SYNC_INTERVAL = 600
    MIN_FULL_SYNC_INTERVAL = 60
    FULL_SYNC_INTERVAL_JITTER = 0.15
    DEFAULT_EVENT_DETAIL_TEXT = "More info"
    # Santa suppresses the block notification button when the URL is this exact string.
    NO_EVENT_DETAIL_URL = "null"
    # The preflight path regex fields have explicit presence: omitting one leaves the pattern the
    # client already persisted in place, so an emptied regex has to be overwritten with a pattern
    # that cannot match. Not an empty string: ICU rejects it, which clears the sync state key and
    # lets a regex still set in the configuration profile take over again. Not a placeholder path
    # either, which would be the same known allow rule in every deployment. A failing lookahead
    # matches nothing, anchored or not, and stays byte for byte the same between preflights.
    NON_MATCHING_PATH_REGEX = "(?!)"
    SYNC_SERVER_CONFIGURATION_ATTRIBUTES = {
        # 'client_mode', has to be translated to a string value
        # 'clean_sync' managed dynamically
        'batch_size',
        # 'upload_logs_url' not used
        'allowed_path_regex',
        'blocked_path_regex',
        # 'full_sync_interval' jittered
        # 'fcm_token' cannot be used
        # 'fcm_full_sync_interval' cannot be used
        # 'fcm_global_rule_sync_deadline' cannot be used
        'enable_bundles',
        'enable_transitive_rules',
        # 'enable_all_event_upload' sharded
        'block_usb_mount',
        'remount_usb_mode',
    }

    name = models.CharField(max_length=256, unique=True)

    client_mode = models.IntegerField(choices=CLIENT_MODE_CHOICES, default=MONITOR_MODE)

    client_certificate_auth = models.BooleanField(
        "Client certificate authentication",
        default=False,
        help_text="If set, a client certificate will be required for sync authentication. "
                  "Santa will automatically look for a matching certificate "
                  "and its private key in the System keychain, "
                  "if the TLS server advertises the accepted CA certificates. "
                  "If the CA certificates are not sent to the client, "
                  "use the Client Auth Certificate Issuer CN setting in the configuration profile."
    )
    batch_size = models.IntegerField(
        default=DEFAULT_BATCH_SIZE,
        validators=[MinValueValidator(5), MaxValueValidator(100)],
        help_text="The number of rules to download or events to upload per request. "
                  "Multiple requests will be made if there is more work than can fit in single request."
    )
    full_sync_interval = models.IntegerField(
        default=DEFAULT_FULL_SYNC_INTERVAL,
        validators=[MinValueValidator(MIN_FULL_SYNC_INTERVAL), MaxValueValidator(86400)],
        help_text="The average time to wait in seconds before performing a full sync with the server. "
                  f"A random variation of ±{FULL_SYNC_INTERVAL_JITTER:.0%} is applied for each sync. "
                  f"Minimum: {MIN_FULL_SYNC_INTERVAL}s, hardcoded in Santa."
    )
    enable_bundles = models.BooleanField(
        default=False,
        help_text="If set, the bundle scanning feature is enabled."
    )
    enable_transitive_rules = models.BooleanField(
        default=False,
        help_text="If set, the transitive rule feature is enabled."
    )

    # Paths regular expressions

    allowed_path_regex = models.TextField(
        blank=True,
        help_text="Matching binaries will be allowed to run, in both modes."
                  "Events will be logged with the 'ALLOW_SCOPE' decision."
    )
    blocked_path_regex = models.TextField(
        blank=True,
        help_text="In Monitor mode, executables whose paths are matched by this regex will be blocked."
    )

    # Block notification button

    event_detail_source = models.CharField(
        max_length=16,
        choices=EventDetailSource.choices,
        default=EventDetailSource.LOCAL,
        help_text="Where the block notification button comes from. Local configuration sends nothing, and "
                  "leaves the button to the configuration profile. Switching back to it does not remove a "
                  "button already sent to a machine: force a clean sync to do that. If the voting portal "
                  "becomes unavailable, Zentral removes the button."
    )
    event_detail_url = models.URLField(
        blank=True, max_length=1024,
        help_text="Custom URL of the block notification button. The following sequences are replaced: "
                  "%file_identifier%, %bundle_or_file_identifier%, %file_bundle_id%, %team_id%, %signing_id%, "
                  "%cdhash%, %username%, %machine_id%, %hostname%, %uuid%, %serial%."
    )
    event_detail_text = models.TextField(
        blank=True,
        help_text="Label of the block notification button."
    )

    # USB

    block_usb_mount = models.BooleanField(
        default=False,
        help_text="If set, USB mass storage devices will be blocked or remounted.",
        verbose_name="Block USB mount",
    )
    remount_usb_mode = ArrayField(
        models.CharField(max_length=16, validators=[MinLengthValidator(2)]),
        blank=True,
        default=list,
        help_text="Comma separated list of mount options used to remount the USB mass storage devices. "
                  "If left empty, the devices will not be remounted. "
                  "Only available if Block USB Mount is set.",
        verbose_name="Remount USB mode",
    )

    # Voting

    voting_realm = models.ForeignKey(
        Realm, on_delete=models.SET_NULL, blank=True, null=True,
        help_text="Realm used to authenticate the users of the exception portal"
    )
    default_voting_weight = models.PositiveIntegerField(
        blank=True, default=0,
        help_text="Default users voting weight"
    )
    default_ballot_target_types = ArrayField(
        models.CharField(max_length=16, choices=Target.Type.choices),
        blank=True, default=list,
        help_text="List of the target types users have the permission to vote on by default"
    )
    banned_threshold = models.IntegerField(
        validators=[MinValueValidator(-1000), MaxValueValidator(-1)],
        blank=True, default=-26,
        help_text="Voting score (-1000 → -1) at which a target is banned"
    )
    partially_allowlisted_threshold = models.IntegerField(
        validators=[MinValueValidator(1), MaxValueValidator(1000)],
        blank=True, default=5,
        help_text="Voting score (1 → 1000) at which a target is allowlisted "
                  "for the users having requested an exception"
    )
    globally_allowlisted_threshold = models.IntegerField(
        validators=[MinValueValidator(1), MaxValueValidator(1000)],
        blank=True, default=50,
        help_text="Voting score (1 → 1000) at which a target is allowlisted "
                  "for all the devices enrolled in the configuration"
    )

    # Zentral options

    allow_unknown_shard = models.IntegerField(
        validators=[MinValueValidator(0), MaxValueValidator(100)],
        default=100,
        help_text="Restrict the reporting of 'Allow Unknown' events to a percentage (0-100) of hosts"
    )
    enable_all_event_upload_shard = models.IntegerField(
        validators=[MinValueValidator(0), MaxValueValidator(100)],
        default=0,
        help_text="Restrict the upload of all execution events to Zentral, including those that were "
                  "explicitly allowed, to a percentage (0-100) of hosts"
    )
    sync_incident_severity = models.IntegerField(
        choices=Severity.choices(include_none=True), default=Severity.NONE.value,
        help_text="If not 'None', incidents will be automatically opened and closed when the santa agent "
                  "rules are out of sync."
    )

    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    objects = ConfigurationManager()

    def __str__(self):
        return self.name

    def get_absolute_url(self):
        return reverse("santa:configuration", args=(self.pk,))

    def get_sync_incident_severity(self):
        try:
            return Severity(self.sync_incident_severity)
        except ValueError:
            logger.error("Configuration %s: unknown sync incident severity %s",
                         self.pk, self.sync_incident_severity)
            return Severity.NONE

    def get_preflight_client_mode(self, client_mode):
        if client_mode == self.MONITOR_MODE:
            return self.PREFLIGHT_MONITOR_MODE
        elif client_mode == self.LOCKDOWN_MODE:
            return self.PREFLIGHT_LOCKDOWN_MODE
        else:
            raise ValueError(f"Unknown santa client mode: {client_mode}")

    def is_monitor_mode(self):
        return self.client_mode == self.MONITOR_MODE

    def get_event_detail(self):
        """The (url, text) to distribute, or (None, None) to distribute nothing."""
        if self.event_detail_source == self.EventDetailSource.LOCAL:
            return None, None
        if self.event_detail_source == self.EventDetailSource.NONE:
            return self.NO_EVENT_DETAIL_URL, None
        if self.event_detail_source == self.EventDetailSource.VOTING_PORTAL:
            url = voting_portal_event_detail_url(self.voting_realm)
            if not url:
                # the user portal was switched off after the configuration was saved. Removing the
                # button is better than leaving the machines with one that points at nothing.
                logger.error("Configuration %s: voting portal event detail URL unavailable", self.pk)
                return self.NO_EVENT_DETAIL_URL, None
            return url, self.event_detail_text or self.DEFAULT_EVENT_DETAIL_TEXT
        return self.event_detail_url, self.event_detail_text

    def get_event_detail_button(self):
        """The (url, text) of the button the user sees, or (None, None) when there is none."""
        url, text = self.get_event_detail()
        if not url or url == self.NO_EVENT_DETAIL_URL:
            return None, None
        return url, text

    @staticmethod
    def resolve_scoped_client_mode(scoped_client_modes):
        # the level that decided, then Lockdown (False sorts first). One entry per mode and
        # configuration, so two candidates never tie.
        ranked = sorted(
            scoped_client_modes,
            key=lambda m: (m.match_rank, m.client_mode != Configuration.LOCKDOWN_MODE),
        )
        return ranked[0] if ranked else None

    @staticmethod
    def resolve_scoped_path_regexes(scoped_path_regexes):
        """One entry per pattern, in the alphabetical order of the names.

        Two entries with the same pattern are two statements about one path, like two rules for
        one binary: the level that decided, then Block before Allow. One entry per pattern and
        policy, so two candidates never tie. Without this step a pattern present under both
        policies reaches the client in both of its regexes, and the client checks the block one
        first, whatever the entry that matched the machine most precisely said.

        The order of the names keeps the composed pattern byte for byte the same between two
        preflights. Without it, the client flushes all its decision caches.
        """
        winners = {}
        for spr in sorted(scoped_path_regexes,
                          key=lambda e: (e.match_rank, e.policy != ScopedPathRegex.Policy.BLOCK)):
            winners.setdefault(spr.regex, spr)
        return sorted(winners.values(), key=lambda e: e.name)

    def compose_path_regex(self, baseline, patterns):
        """The single pattern Santa gets for one policy, from the configuration's own and the entries.

        Anchored once, around the whole alternation: Santa prepends ^ to a pattern that lacks one,
        and a bare ^(?:a)|(?:b) would leave b unanchored. Each part is stripped of its own ^ and
        wrapped, so an entry matches what it would match alone. An empty part is dropped, because
        ICU compiles (?:) and it matches every path.
        """
        parts = [stripped for stripped in
                 (p.removeprefix("^") for p in ([baseline] + patterns) if p)
                 if stripped]
        if not parts:
            return self.NON_MATCHING_PATH_REGEX
        composed = "^(?:" + "|".join(f"(?:{p})" for p in parts) + ")"
        try:
            re.compile(composed)
        except re.error:
            # The entries are validated when they are saved, so the pattern of the configuration
            # is the one that can be valid ICU and not valid here - nothing validated it before
            # the composition. Send it alone, which is what this configuration enforced until
            # now. A pattern that cannot match would end a block that works today, and the sync
            # state has priority over the configuration profile, so nothing would take over.
            logger.error("Configuration %s: could not compile the composed path regex", self.pk)
            return baseline or self.NON_MATCHING_PATH_REGEX
        return composed

    def _has_scoped_items(self, model, annotation, enrolled_machine):
        # an optimisation: without the annotation, the method asks
        has_items = getattr(enrolled_machine, annotation, None)
        if has_items is None:
            has_items = model.objects.filter(configuration=self).exists()
        return has_items

    @staticmethod
    def _machine_tag_ids(enrolled_machine):
        # an enrollment builds the machine without the annotations, and it applies the tags
        # of the enrollment secret, which the first preflight must already match
        tag_ids = getattr(enrolled_machine, "tag_ids", None)
        if tag_ids is None:
            tag_ids = list(MachineTag.objects.filter(serial_number=enrolled_machine.serial_number)
                                             .values_list("tag_id", flat=True))
        return tag_ids

    def get_jittered_full_sync_interval(self):
        # The client re-arms its full sync timer with this value after each preflight, with no jitter
        # of its own, so machines that synced together once would keep doing it. The result stays
        # at or above the minimum of the client, and under the heartbeat timeout, twice the interval.
        jitter = random.uniform(-self.FULL_SYNC_INTERVAL_JITTER, self.FULL_SYNC_INTERVAL_JITTER)
        return max(self.MIN_FULL_SYNC_INTERVAL, round(self.full_sync_interval * (1 + jitter)))

    def get_sync_server_config(self, enrolled_machine, comparable_santa_version):
        config = {k: getattr(self, k)
                  for k in self.SYNC_SERVER_CONFIGURATION_ATTRIBUTES}
        config["full_sync_interval"] = self.get_jittered_full_sync_interval()

        has_client_modes = self._has_scoped_items(ScopedClientMode, "has_scoped_client_modes",
                                                  enrolled_machine)
        has_path_regexes = self._has_scoped_items(ScopedPathRegex, "has_scoped_path_regexes",
                                                  enrolled_machine)
        tag_ids = self._machine_tag_ids(enrolled_machine) if has_client_modes or has_path_regexes else None

        scoped_client_mode = None
        if has_client_modes:
            scoped_client_mode = self.resolve_scoped_client_mode(
                ScopedClientMode.objects.for_machine(self,
                                                     enrolled_machine.serial_number,
                                                     enrolled_machine.primary_user,
                                                     tag_ids)
            )
        client_mode = scoped_client_mode.client_mode if scoped_client_mode else self.client_mode

        scoped_path_regexes = []
        if has_path_regexes:
            scoped_path_regexes = self.resolve_scoped_path_regexes(
                ScopedPathRegex.objects.for_machine(self,
                                                    enrolled_machine.serial_number,
                                                    enrolled_machine.primary_user,
                                                    tag_ids)
            )

        # the voting portal URL is computed, not stored, so INHERIT resolves the one of the
        # configuration instead of copying its fields
        if (scoped_client_mode is not None
                and scoped_client_mode.event_detail_source != ScopedClientMode.EventDetailSource.INHERIT):
            event_detail_url, event_detail_text = scoped_client_mode.get_event_detail(self)
        else:
            event_detail_url, event_detail_text = self.get_event_detail()

        # translate client mode
        config['client_mode'] = self.get_preflight_client_mode(client_mode)

        # compose the path regexes. The configuration's own pattern is a part that always matches,
        # so it keeps applying, anchored like every other part.
        for attr, policy in (("allowed_path_regex", ScopedPathRegex.Policy.ALLOW),
                             ("blocked_path_regex", ScopedPathRegex.Policy.BLOCK)):
            config[attr] = self.compose_path_regex(
                config.get(attr),
                [spr.regex for spr in scoped_path_regexes if spr.policy == policy]
            )

        # enable_all_event_upload
        config["enable_all_event_upload"] = (
            self.enable_all_event_upload_shard > 0 and
            (self.enable_all_event_upload_shard == 100 or
             shard(enrolled_machine.serial_number, self.pk) <= self.enable_all_event_upload_shard)
        )

        # block notification button. An omitted key leaves the value the client has persisted,
        # which is what makes the local configuration source a no-op. An empty string would not:
        # the client prefers an empty synced value over the one in the configuration profile.
        if event_detail_url:
            config["event_detail_url"] = event_detail_url
        if event_detail_text:
            config["event_detail_text"] = event_detail_text

        return config

    def get_local_config(self):
        config = {
            "ClientMode": self.client_mode,
        }
        if self.allowed_path_regex:
            config["AllowedPathRegex"] = self.allowed_path_regex
        if self.blocked_path_regex:
            config["BlockedPathRegex"] = self.blocked_path_regex
        event_detail_url, event_detail_text = self.get_event_detail()
        if event_detail_url:
            config["EventDetailURL"] = event_detail_url
        if event_detail_text:
            config["EventDetailText"] = event_detail_text
        return config

    def save(self, *args, **kwargs):
        super().save(*args, **kwargs)
        for enrollment in self.enrollment_set.all():
            # per default, will bump the enrollment version
            # and notify their distributors
            enrollment.save()

    def serialize_for_event(self, keys_only=False):
        d = {"pk": self.pk, "name": self.name}
        if keys_only:
            return d
        d.update({
            "client_mode": self.get_client_mode_display(),
            "client_certificate_auth": self.client_certificate_auth,
            "batch_size": self.batch_size,
            "full_sync_interval": self.full_sync_interval,
            "enable_bundles": self.enable_bundles,
            "enable_transitive_rules": self.enable_transitive_rules,
            # Regexes
            "allowed_path_regex": self.allowed_path_regex,
            "blocked_path_regex": self.blocked_path_regex,
            # Block notification button
            "event_detail_source": self.event_detail_source,
            "event_detail_url": self.event_detail_url,
            "event_detail_text": self.event_detail_text,
            # Voting
            "voting_realm": self.voting_realm.serialize_for_event(keys_only=True) if self.voting_realm else None,
            "default_voting_weight": self.default_voting_weight,
            "default_ballot_target_types": sorted(self.default_ballot_target_types),
            "banned_threshold": self.banned_threshold,
            "partially_allowlisted_threshold": self.partially_allowlisted_threshold,
            "globally_allowlisted_threshold": self.globally_allowlisted_threshold,
            # USB
            "block_usb_mount": self.block_usb_mount,
            "remount_usb_mode": self.remount_usb_mode,
            # Zentral options
            "allow_unknown_shard": self.allow_unknown_shard,
            "enable_all_event_upload_shard": self.enable_all_event_upload_shard,
            "sync_incident_severity": self.sync_incident_severity,
            "created_at": self.created_at.isoformat(),
            "updated_at": self.updated_at.isoformat()
        })
        return d

    def can_be_deleted(self):
        return Configuration.objects.for_deletion().filter(pk=self.pk).exists()


class ScopedConfigurationItemQuerySet(models.QuerySet):
    def _tags(self, field, **filters):
        # a subquery: an OR across the many-to-many join would duplicate the rows
        through = getattr(self.model, field).through
        return Exists(
            through.objects.filter(**{f"{self.model._meta.model_name}_id": OuterRef("pk")}, **filters)
        )

    def for_machine(self, configuration, serial_number, primary_user, tag_ids):
        """The entries in scope for the machine, with the level that decided as match_rank.

        The first level that matches the machine decides: serial number, then primary user, then
        tags. Matched by the scope field, the entry is in scope with the rank of the level. Matched by
        the exclusion field, it is out. At the tag level the machine can carry a tag of each field,
        and the exclusion wins. An entry with no scope field matches every machine its exclusions do
        not. A machine that reports no primary user is not matched by the primary user fields.
        """
        model = self.model
        out = Value(None, output_field=IntegerField())
        whens = [
            When(serial_numbers__contains=[serial_number], then=Value(model.RANK_SERIAL)),
            When(excluded_serial_numbers__contains=[serial_number], then=out),
        ]
        if primary_user:
            whens.extend([
                When(primary_users__contains=[primary_user], then=Value(model.RANK_USER)),
                When(excluded_primary_users__contains=[primary_user], then=out),
            ])
        if tag_ids:
            whens.extend([
                When(self._tags("excluded_tags", tag_id__in=tag_ids), then=out),
                When(self._tags("tags", tag_id__in=tag_ids), then=Value(model.RANK_TAG)),
            ])
        whens.append(
            When(serial_numbers__len=0, primary_users__len=0, has_tags=False, then=Value(model.RANK_ALL))
        )
        return (
            self.filter(configuration=configuration)
                .annotate(has_tags=self._tags("tags"))
                .annotate(match_rank=Case(*whens, default=out, output_field=IntegerField()))
                .filter(match_rank__isnull=False)
        )


class ScopedConfigurationItem(models.Model):
    RANK_SERIAL, RANK_USER, RANK_TAG, RANK_ALL = range(4)

    configuration = models.ForeignKey(Configuration, on_delete=models.CASCADE)
    name = models.CharField(max_length=256)
    description = models.TextField(blank=True)

    serial_numbers = ArrayField(models.TextField(), blank=True, default=list)
    excluded_serial_numbers = ArrayField(models.TextField(), blank=True, default=list)
    primary_users = ArrayField(models.TextField(), blank=True, default=list)
    excluded_primary_users = ArrayField(models.TextField(), blank=True, default=list)
    tags = models.ManyToManyField(Tag, blank=True, related_name="+")
    excluded_tags = models.ManyToManyField(Tag, blank=True, related_name="+")

    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    objects = ScopedConfigurationItemQuerySet.as_manager()

    class Meta:
        abstract = True

    def __str__(self):
        return self.name

    def serialize_scope_for_event(self):
        d = {}
        for attr in ("serial_numbers", "excluded_serial_numbers",
                     "primary_users", "excluded_primary_users"):
            value = getattr(self, attr)
            if value:
                d[attr] = sorted(value)
        for attr in ("tags", "excluded_tags"):
            tags = list(getattr(self, attr).all().order_by("pk"))
            if tags:
                d[attr] = [t.serialize_for_event(keys_only=True) for t in tags]
        return d


class ScopedClientMode(ScopedConfigurationItem):
    # no LOCAL: an entry that says nothing means INHERIT, not "leave it to the profile"
    class EventDetailSource(models.TextChoices):
        INHERIT = "INHERIT", _("Inherit")
        VOTING_PORTAL = "VOTING_PORTAL", _("Voting portal")
        CUSTOM = "CUSTOM", _("Custom")
        NONE = "NONE", _("None")

    client_mode = models.IntegerField(choices=Configuration.CLIENT_MODE_CHOICES)
    event_detail_source = models.CharField(
        max_length=16,
        choices=EventDetailSource.choices,
        default=EventDetailSource.INHERIT,
        help_text="Where the block notification button of the machines in scope comes from. "
                  "Inherit takes the one of the configuration."
    )
    event_detail_url = models.URLField(
        blank=True, max_length=1024,
        help_text="Custom URL of the block notification button. The following sequences are replaced: "
                  "%file_identifier%, %bundle_or_file_identifier%, %file_bundle_id%, %team_id%, %signing_id%, "
                  "%cdhash%, %username%, %machine_id%, %hostname%, %uuid%, %serial%."
    )
    event_detail_text = models.TextField(
        blank=True,
        help_text="Label of the block notification button."
    )

    class Meta:
        unique_together = (("configuration", "name"),)
        constraints = [
            models.UniqueConstraint(fields=["configuration", "client_mode"],
                                    name="santa_scopedclientmode_one_per_mode"),
        ]

    def get_absolute_url(self):
        # a search and not an anchor, because the tab is paginated. The mode finds one entry
        return (reverse("santa:configuration_scoped_client_modes", args=(self.configuration_id,))
                + "?" + urlencode({"client_mode": self.client_mode}))

    def get_event_detail(self, configuration):
        if self.event_detail_source == self.EventDetailSource.NONE:
            return Configuration.NO_EVENT_DETAIL_URL, None
        if self.event_detail_source == self.EventDetailSource.VOTING_PORTAL:
            url = voting_portal_event_detail_url(configuration.voting_realm)
            if not url:
                logger.error("Scoped client mode %s: voting portal event detail URL unavailable", self.pk)
                return Configuration.NO_EVENT_DETAIL_URL, None
            return url, self.event_detail_text or Configuration.DEFAULT_EVENT_DETAIL_TEXT
        return self.event_detail_url, self.event_detail_text

    def serialize_for_event(self, keys_only=False):
        d = {"pk": self.pk, "name": self.name}
        if keys_only:
            return d
        d.update({
            "configuration": self.configuration.serialize_for_event(keys_only=True),
            "description": self.description,
            "client_mode": self.get_client_mode_display(),
            "event_detail_source": self.event_detail_source,
            "event_detail_url": self.event_detail_url,
            "event_detail_text": self.event_detail_text,
            "created_at": self.created_at.isoformat(),
            "updated_at": self.updated_at.isoformat(),
        })
        d.update(self.serialize_scope_for_event())
        return d

    def linked_objects_keys_for_event(self):
        return {"santa_configuration": ((self.configuration.pk,),)}


class ScopedPathRegex(ScopedConfigurationItem):
    class Policy(models.TextChoices):
        ALLOW = "ALLOW", _("Allow")
        BLOCK = "BLOCK", _("Block")

    policy = models.CharField(
        max_length=16,
        choices=Policy.choices,
        help_text="Santa evaluates the block regex before the allow regex, so a path matched by "
                  "both is blocked. In Monitor mode an allow entry grants nothing, and it stops "
                  "the executions it matches from being reported."
    )
    # the pattern is in a unique index, and a btree row holds about 2700 bytes: 512 characters of
    # 4 bytes each stay under it with the other columns of the index
    regex = models.CharField(
        max_length=512,
        help_text="ICU pattern, matched against the path of the executable. It is anchored at the "
                  "start of the path: use a leading .* to match anywhere. Capture groups are not "
                  "allowed, because the entries of a policy are combined into one pattern. "
                  "At most 512 characters."
    )

    class Meta:
        unique_together = (("configuration", "name"),)
        constraints = [
            models.UniqueConstraint(fields=["configuration", "regex", "policy"],
                                    name="santa_scopedpathregex_one_per_pattern_and_policy"),
        ]

    def get_absolute_url(self):
        # a search and not an anchor, because the tab is paginated
        return (reverse("santa:configuration_scoped_path_regexes", args=(self.configuration_id,))
                + "?" + urlencode({"policy": self.policy, "q": self.name}))

    def serialize_for_event(self, keys_only=False):
        d = {"pk": self.pk, "name": self.name}
        if keys_only:
            return d
        d.update({
            "configuration": self.configuration.serialize_for_event(keys_only=True),
            "description": self.description,
            "policy": self.policy,
            "regex": self.regex,
            "created_at": self.created_at.isoformat(),
            "updated_at": self.updated_at.isoformat(),
        })
        d.update(self.serialize_scope_for_event())
        return d

    def linked_objects_keys_for_event(self):
        return {"santa_configuration": ((self.configuration.pk,),)}


class VotingGroup(models.Model):
    configuration = models.ForeignKey(Configuration, on_delete=models.CASCADE)
    realm_group = models.ForeignKey(RealmGroup, on_delete=models.CASCADE)
    can_unflag_target = models.BooleanField(default=False)
    can_mark_malware = models.BooleanField(default=False)
    can_reset_target = models.BooleanField(default=False)
    ballot_target_types = ArrayField(models.CharField(max_length=16, choices=Target.Type.choices))
    voting_weight = models.PositiveIntegerField(default=1)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        unique_together = (("configuration", "realm_group"),)

    def get_absolute_url(self):
        return f"{self.configuration.get_absolute_url()}#vg-{self.pk}"

    def serialize_for_event(self, keys_only=False):
        d = {"pk": self.pk,
             "configuration": self.configuration.serialize_for_event(keys_only=True),
             "realm_group": self.realm_group.serialize_for_event(keys_only=True)}
        if keys_only:
            return d
        d.update({
            "can_unflag_target": self.can_unflag_target,
            "can_mark_malware": self.can_mark_malware,
            "can_reset_target": self.can_reset_target,
            "ballot_target_types": sorted(self.ballot_target_types),
            "voting_weight": self.voting_weight,
            "created_at": self.created_at.isoformat(),
            "updated_at": self.updated_at.isoformat(),
        })
        return d

    def linked_objects_keys_for_event(self):
        return {"santa_configuration": ((self.configuration.pk,),)}


class Enrollment(BaseEnrollment):
    configuration = models.ForeignKey(Configuration, on_delete=models.CASCADE)

    def get_description_for_distributor(self):
        return "Santa configuration: {}".format(self.configuration)

    def get_absolute_url(self):
        return "{}#enrollment_{}".format(reverse("santa:configuration", args=(self.configuration.pk,)), self.pk)

    def serialize_for_event(self):
        enrollment_dict = super().serialize_for_event()
        enrollment_dict["configuration"] = self.configuration.serialize_for_event(keys_only=True)
        return enrollment_dict

    def linked_objects_keys_for_event(self):
        return {"santa_configuration": ((self.configuration.pk,),),
                **super().linked_objects_keys_for_event()}


def comparable_santa_version(santa_version):
    try:
        return tuple(int(i) for i in santa_version.split("."))
    except ValueError:
        return ()


class EnrolledMachineManager(models.Manager):
    def for_sync(self):
        """The enrolled machine as the sync views read it."""
        return self.select_related(
            "enrollment__secret",
            "enrollment__configuration"
        ).annotate(
            # only the rule download scopes on the tags, but they are one index scan in the
            # round trip that reads the machine anyway
            tag_ids=ArraySubquery(
                MachineTag.objects.filter(serial_number=OuterRef("serial_number")).values("tag_id")
            ),
            # most configurations have no entry, and then the queries can only come back empty
            has_scoped_client_modes=Exists(
                ScopedClientMode.objects.filter(configuration=OuterRef("enrollment__configuration"))
            ),
            has_scoped_path_regexes=Exists(
                ScopedPathRegex.objects.filter(configuration=OuterRef("enrollment__configuration"))
            ),
        )

    @staticmethod
    def _current_first():
        """The order that puts the row the device talks to first.

        The last preflight is the last time a device spoke to the server through that row. Nulls
        last: the column arrived without a backfill, so a row that never preflighted since is
        stale. Not updated_at, which is auto_now: queueing a clean sync on a stale row would make
        it the current one.
        """
        return (F("last_preflight_at").desc(nulls_last=True), "-created_at", "-pk")

    def for_serial_number(self, serial_number):
        """The enrollments of a serial number, current first. The others are its history."""
        return (self.select_related("enrollment__configuration")
                    .filter(serial_number=serial_number)
                    .order_by(*self._current_first()))

    def current_for_serial_number(self, serial_number):
        return self.for_serial_number(serial_number).first()

    def current_for_serial_numbers(self):
        """One row per serial number, its current enrollment: a machine is a serial number.

        A DISTINCT ON cuts before a filter, so the rows come back through a subquery. A filter and
        an order on the result then apply to the current rows only, and a stale row never matches.
        """
        current_pks = (self.order_by("serial_number", *self._current_first())
                           .distinct("serial_number")
                           .values("pk"))
        return self.filter(pk__in=current_pks)

    def current_for_primary_user(self, primary_user, max_age_days=90):
        query = (
            "with ranked_enrolled_machines as ("
            "  select em.id, cms.last_seen,"
            "  rank() over (partition by (em.serial_number, em.enrollment_id) order by em.id desc) rank"
            "  from santa_enrolledmachine em"
            "  join inventory_currentmachinesnapshot cms on (em.serial_number = cms.serial_number)"
            "  join inventory_source s on (cms.source_id = s.id)"
            "  where s.module = 'zentral.contrib.santa' and s.name = 'Santa'"
            "  and cms.last_seen > now() - interval '%s days'"
            "  and em.primary_user = %s"
            ") "
            "select id, last_seen from ranked_enrolled_machines where rank = 1"
        )
        with connection.cursor() as cursor:
            cursor.execute(query, [max_age_days, primary_user])
            enrolled_machine_pks = {em_id: last_seen for em_id, last_seen in cursor.fetchall()}
        enrolled_machines = []
        for enrolled_machine in (
            self.select_related("enrollment__configuration__voting_realm")
                .filter(pk__in=enrolled_machine_pks.keys())
        ):
            enrolled_machines.append((enrolled_machine, enrolled_machine_pks[enrolled_machine.pk]))
        return enrolled_machines


class EnrolledMachine(models.Model):
    class SyncType(models.TextChoices):
        NORMAL = "NORMAL", _("Normal")
        CLEAN = "CLEAN", _("Clean")
        CLEAN_ALL = "CLEAN_ALL", _("Clean all")

        @property
        def is_clean(self):
            # CLEAN_STANDALONE, CLEAN_RULES and CLEAN_FILE_ACCESS_RULES are left out on purpose:
            # santa declares them in the sync protocol, but its preflight response handler only
            # ever maps CLEAN and CLEAN_ALL, and answering any of the others is a normal sync
            return self.value != self.NORMAL

        @classmethod
        def forced_choices(cls):
            # a queued NORMAL would mean nothing, a null forced_sync_type already says that
            return [(member.value, member.label) for member in cls if member.is_clean]

        @classmethod
        def clean_values(cls):
            return frozenset(member.value for member in cls if member.is_clean)

    enrollment = models.ForeignKey(Enrollment, on_delete=models.CASCADE)

    hardware_uuid = models.UUIDField()  # DB index?
    serial_number = models.TextField(db_index=True)

    primary_user = models.TextField(null=True)
    client_mode = models.IntegerField(choices=Configuration.CLIENT_MODE_CHOICES)
    santa_version = models.TextField()

    binary_rule_count = models.IntegerField(null=True)
    cdhash_rule_count = models.IntegerField(null=True)
    certificate_rule_count = models.IntegerField(null=True)
    compiler_rule_count = models.IntegerField(null=True)
    signingid_rule_count = models.IntegerField(null=True)
    transitive_rule_count = models.IntegerField(null=True)
    teamid_rule_count = models.IntegerField(null=True)

    # the result of the last rule comparison, written by every preflight. Null means that the
    # state of the client rule database is unknown, not that it disagrees
    last_sync_ok = models.BooleanField(null=True)
    # the severity of the last sync incident update posted for the machine. Null means that none
    # was ever posted. Not last_sync_ok: an incident that was never opened has to be opened when
    # the configuration starts asking for them, whatever the machine reported until then
    reported_sync_incident_severity = models.IntegerField(null=True)

    # the machine rules of the current sync session are only committed once the postflight
    # confirms that the client wrote them to its own rule database
    sync_session = models.CharField(max_length=8, null=True)
    sync_session_clean = models.BooleanField(default=False)

    # the clean sync an operator queued for the next preflight. Null means that none is queued.
    # It is consumed by the first clean sync the machine is answered, whatever asked for it
    forced_sync_type = models.CharField(max_length=9, choices=SyncType.forced_choices(), null=True)
    forced_sync_type_at = models.DateTimeField(null=True)

    # one timestamp per sync stage. updated_at is auto_now, it moves on any save and cannot say
    # how recently a machine reported. A machine that preflights forever without ever sending a
    # postflight is not visible at the inventory source grain either: the preflight is what commits
    # the machine snapshot.
    last_preflight_at = models.DateTimeField(null=True)
    last_postflight_at = models.DateTimeField(null=True)

    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    objects = EnrolledMachineManager()

    class Meta:
        unique_together = ("enrollment", "hardware_uuid")
        indexes = [
            models.Index(fields=["last_preflight_at"]),
            models.Index(fields=["last_postflight_at"]),
        ]

    def serialize_for_event(self, keys_only=False):
        d = {"pk": self.pk,
             "hardware_uuid": str(self.hardware_uuid),
             "serial_number": self.serial_number}
        if keys_only:
            return d
        d.update({
            "configuration": self.enrollment.configuration.serialize_for_event(keys_only=True),
            "primary_user": self.primary_user,
            "client_mode": self.get_client_mode_display(),
            "santa_version": self.santa_version,
            "binary_rule_count": self.binary_rule_count,
            "cdhash_rule_count": self.cdhash_rule_count,
            "certificate_rule_count": self.certificate_rule_count,
            "compiler_rule_count": self.compiler_rule_count,
            "signingid_rule_count": self.signingid_rule_count,
            "transitive_rule_count": self.transitive_rule_count,
            "teamid_rule_count": self.teamid_rule_count,
            "last_sync_ok": self.last_sync_ok,
            "forced_sync_type": self.forced_sync_type,
            "forced_sync_type_at": (self.forced_sync_type_at.isoformat()
                                    if self.forced_sync_type_at else None),
            "last_preflight_at": self.last_preflight_at.isoformat() if self.last_preflight_at else None,
            "last_postflight_at": self.last_postflight_at.isoformat() if self.last_postflight_at else None,
            "created_at": self.created_at.isoformat(),
            "updated_at": self.updated_at.isoformat(),
        })
        return d

    def linked_objects_keys_for_event(self):
        return {"santa_configuration": ((self.enrollment.configuration.pk,),)}

    def get_urlsafe_serial_number(self):
        return MetaMachine.make_urlsafe_serial_number(self.serial_number)

    def get_comparable_santa_version(self):
        return comparable_santa_version(self.santa_version)

    @property
    def reported_rule_count(self):
        """The number of rules in the client database at the last preflight, transitive included.

        None until the machine preflights: the enrollment creates the row with null counts, and a
        preflight always writes the seven of them.
        """
        counts = [getattr(self, f"{prefix}_rule_count")
                  for prefix in ("binary", "cdhash", "certificate", "signingid", "teamid")]
        if all(count is None for count in counts):
            return None
        return sum(count or 0 for count in counts)

    def _synced_rule_counts(self, qs):
        return {
            r["target__type"]: r["count"]
            for r in qs.values("target__type").annotate(count=Count("id"))
        }

    def _reported_rule_counts(self):
        counts = {}
        for target_type in Target.Type:
            if not target_type.is_native:
                continue
            count = getattr(self, f"{target_type.value.lower()}_rule_count") or 0
            if target_type == Target.Type.BINARY:
                # the client adds the transitive rules to its own database as binary rules,
                # they are reported in the binary rule count, but they are never synced
                count -= self.transitive_rule_count or 0
            counts[target_type.value] = count
        return counts

    def _match_reported_rules(self, qs):
        reported_counts = self._reported_rule_counts()
        synced_counts = self._synced_rule_counts(qs)
        for target_type, reported_count in reported_counts.items():
            if synced_counts.get(target_type, 0) != reported_count:
                return False
        return True

    def committed_rules(self):
        """The rules the client is expected to have, ignoring the rules staged by a current session, if any.

        A rule the client holds is kept in the committed policy and version when the session
        stages a replacement or a removal over it, so the row still counts. A staged row without
        a committed policy is for a target the client has no rule for: a new rule, or the removal
        of a rule staged during the same session. The batch a rule was sent in makes no
        difference: the client writes the rules of the whole session at once, at the very end.
        """
        return self.machinerule_set.filter(Q(sync_session__isnull=True) | Q(committed_policy__isnull=False))

    def sync_ok(self):
        """
        Compare the synced and reported rules
        """
        ok = self._match_reported_rules(self.committed_rules())
        if not ok:
            logger.error(
                "Enrolled machine %s: synced %s, reported %s",
                self.pk,  # lgtm[py/clear-text-logging-sensitive-data]
                self._synced_rule_counts(self.committed_rules()), self._reported_rule_counts()
            )
        return ok

    def acquire_sync_lock(self):
        """Serialize the sync ledger operations of the machine on its own row lock.

        Santa retries a sync request after 30s, so a duplicate request can overlap the
        transaction of the original one, miss its uncommitted staging, and skip a batch
        for good. Only the one machine row is ever locked, the lock is held until the
        end of the request transaction. Returns the current row: the wait can outlast
        a concurrent session change.
        """
        return EnrolledMachine.objects.select_for_update().get(pk=self.pk)

    def force_sync_type(self, sync_type, forced_at):
        """Queue a clean sync for the next preflight. Returns whether anything changed."""
        if self.forced_sync_type == sync_type:
            return False
        self.forced_sync_type = sync_type
        self.forced_sync_type_at = forced_at
        EnrolledMachine.objects.filter(pk=self.pk).update(forced_sync_type=sync_type,
                                                          forced_sync_type_at=forced_at)
        return True

    def clear_forced_sync_type(self):
        """Cancel the queued clean sync. Returns whether anything changed."""
        if self.forced_sync_type is None:
            return False
        self.forced_sync_type = None
        self.forced_sync_type_at = None
        EnrolledMachine.objects.filter(pk=self.pk).update(forced_sync_type=None,
                                                          forced_sync_type_at=None)
        return True

    def start_sync_session(self, clean, preflight_at=None, sync_ok=None):
        self.sync_session = get_random_string(8)
        self.sync_session_clean = clean
        updates = {"sync_session": self.sync_session, "sync_session_clean": clean}
        if clean:
            # the queued clean sync is consumed by the one we are about to answer, whatever
            # asked for it. A session the client never confirms is picked up again by
            # reconcile_sync_session, which forces another clean of its own
            self.forced_sync_type = None
            self.forced_sync_type_at = None
            updates["forced_sync_type"] = None
            updates["forced_sync_type_at"] = None
        if preflight_at is not None:
            # a rule download can start a session without a preflight. Only the preflight stamps
            # the timestamp, and only the preflight compares the rules, so sync_ok rides in the
            # same update instead of costing a second one. A rule download must not clear it
            self.last_preflight_at = preflight_at
            self.last_sync_ok = sync_ok
            updates["last_preflight_at"] = preflight_at
            updates["last_sync_ok"] = sync_ok
        EnrolledMachine.objects.filter(pk=self.pk).update(**updates)

    def end_sync_session(self, postflight_at=None):
        self.sync_session = None
        self.sync_session_clean = False
        updates = {"sync_session": None, "sync_session_clean": False}
        if postflight_at is not None:
            self.last_postflight_at = postflight_at
            updates["last_postflight_at"] = postflight_at
        EnrolledMachine.objects.filter(pk=self.pk).update(**updates)

    def reconcile_sync_session(self):
        """Settle the sync session the client never confirmed with a postflight.

        Returns whether the client rule database and the ledger agree, whether a clean session
        was lost, and what became of the session.
        """
        if self.sync_session is None:
            return {"sync_ok": self.sync_ok(), "lost_clean_session": False, "previous_session": None}
        # the reads deciding the outcome of the session must not interleave with an
        # in-flight rule download still staging rules for it
        self.acquire_sync_lock()
        previous_session = {"id": self.sync_session, "clean": self.sync_session_clean}

        def discard():
            previous_session["outcome"] = "discarded"
            previous_session.update(MachineRule.objects.discard_session(self))

        if self.sync_session_clean:
            # the rules committed before the session were replaced in place, the state of the
            # client cannot be worked out anymore. Rebuild it with another clean sync.
            discard()
            return {"sync_ok": None, "lost_clean_session": True, "previous_session": previous_session}
        if self._match_reported_rules(self.committed_rules()):
            # the session never reached the client rule database
            discard()
            return {"sync_ok": True, "lost_clean_session": False, "previous_session": previous_session}
        if self._match_reported_rules(self.machinerule_set.filter(staged_removal=False)):
            # the session reached the client rule database, only the postflight was lost. The
            # client then has everything but the removals it applied.
            previous_session["outcome"] = "committed"
            previous_session.update(MachineRule.objects.commit_session(self, False))
            return {"sync_ok": True, "lost_clean_session": False, "previous_session": previous_session}
        discard()
        # the ledger is back to the last state the client confirmed, sync_ok compares it with the
        # rules the client reports. It is only ever called with no session open
        return {"sync_ok": self.sync_ok(), "lost_clean_session": False, "previous_session": previous_session}


# Voting


class Ballot(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    target = models.ForeignKey(Target, on_delete=models.CASCADE)
    event_target = models.ForeignKey(Target, on_delete=models.CASCADE, null=True, related_name="+")
    realm_user = models.ForeignKey(RealmUser, on_delete=models.SET_NULL, null=True)
    user_uid = models.CharField()

    replaced_by = models.ForeignKey("self", null=True, on_delete=models.SET_NULL)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        unique_together = (("target", "realm_user", "user_uid", "replaced_by"),)

    def serialize_for_event(self, keys_only=False):
        d = {
            "pk": str(self.id),
        }
        if keys_only:
            return d
        d.update({
            "target": self.target.serialize_for_event(),
            "event_target": self.event_target.serialize_for_event() if self.event_target else None,
            "realm_user": self.realm_user.serialize_for_event(keys_only=True),
            "user_uid": self.user_uid,
            "replaced_by": self.replaced_by.serialize_for_event(keys_only=True) if self.replaced_by else None,
            "votes": [
                vote.serialize_for_event()
                for vote in self.vote_set.all()
            ],
            "created_at": self.created_at.isoformat(),
        })
        return d


class Vote(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    ballot = models.ForeignKey(Ballot, on_delete=models.CASCADE)
    configuration = models.ForeignKey(Configuration, on_delete=models.CASCADE)
    was_yes_vote = models.BooleanField()
    weight = models.PositiveIntegerField()
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        unique_together = (("ballot", "configuration"),)

    def serialize_for_event(self):
        return {
            "pk": str(self.id),
            "configuration": self.configuration.serialize_for_event(keys_only=True),
            "was_yes_vote": self.was_yes_vote,
            "weight": self.weight,
            "created_at": self.created_at.isoformat(),
        }


class RuleSet(models.Model):
    # match the key the rule set events already use, until this deprecated model is removed
    linked_objects_key = "santa_ruleset"

    name = models.CharField(max_length=256, unique=True)

    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    def __str__(self):
        return self.name

    def serialize_for_event(self):
        return {"pk": self.pk, "name": self.name}


class RuleManager(models.Manager):
    def available_policies(self, configuration, target_type, target_identifier):
        return Rule.Policy.available(
            target_type,
            self.filter(configuration=configuration, target__type=target_type, target__identifier=target_identifier)
        )


class Rule(models.Model):
    class Policy(models.IntegerChoices):
        ALLOWLIST = 1, _("Allowlist")
        BLOCKLIST = 2, _("Blocklist")
        SILENT_BLOCKLIST = 3, _("Silent blocklist")
        REMOVE = 4,  _("Remove")
        ALLOWLIST_COMPILER = 5, _("Allowlist compiler")
        CEL = 9, _("CEL")

        @property
        def compatible_with_custom_msg_and_url(self):
            return self.value in (self.BLOCKLIST, self.CEL)

        def compatible_with_target_type(self, target_type):
            # only answers for the policy itself: a CEL expression can return ALLOWLIST_COMPILER
            # too, and the client resolves the CEL state before the (type, state) lookup, so a CEL
            # rule reaches the same invalid combination. The expression is opaque to the server.
            if self.value != self.ALLOWLIST_COMPILER:
                return True
            return Target.Type(target_type).compatible_with_compiler_policy

        @property
        def sync_only(self):
            # the REMOVE policy is only used for the sync protocol
            return self.value == self.REMOVE

        @classmethod
        def rule_choices(cls):
            return [(member.value, member.label) for member in cls if not member.sync_only]

        @classmethod
        def strictest_first(cls):
            # the order between the rules of one target at equal match rank
            return [cls.BLOCKLIST, cls.SILENT_BLOCKLIST, cls.CEL, cls.ALLOWLIST, cls.ALLOWLIST_COMPILER]

        @classmethod
        def strictness_sql(cls, column):
            whens = " ".join(f"when {policy.value} then {rank}" for rank, policy in enumerate(cls.strictest_first()))
            return f"case {column} {whens} end"

        @classmethod
        def available(cls, target_type, rules):
            """The policies a new rule on the target can take next to the existing rules.

            One rule per policy, none next to a voting rule, and only the policies the target type
            accepts. In the order of the rule forms.
            """
            rules = list(rules)
            if any(rule.is_voting_rule for rule in rules):
                return []
            taken = {rule.policy for rule in rules}
            return [policy for policy in cls
                    if not policy.sync_only
                    and policy.compatible_with_target_type(target_type)
                    and policy not in taken]

    configuration = models.ForeignKey(Configuration, on_delete=models.CASCADE)
    ruleset = models.ForeignKey(RuleSet, on_delete=models.CASCADE, null=True)

    target = models.ForeignKey(Target, on_delete=models.PROTECT)
    policy = models.PositiveSmallIntegerField(choices=Policy.rule_choices())
    cel_expr = models.TextField(blank=True)
    custom_msg = models.TextField(blank=True)
    custom_url = models.URLField(blank=True, max_length=800)
    description = models.TextField(blank=True)
    version = models.PositiveIntegerField(default=1)
    is_voting_rule = models.BooleanField(default=False, editable=False)

    # scope
    serial_numbers = ArrayField(models.TextField(), blank=True, default=list)
    excluded_serial_numbers = ArrayField(models.TextField(), blank=True, default=list)
    primary_users = ArrayField(models.TextField(), blank=True, default=list)
    excluded_primary_users = ArrayField(models.TextField(), blank=True, default=list)
    tags = models.ManyToManyField(Tag, blank=True, related_name="+")
    excluded_tags = models.ManyToManyField(Tag, blank=True, related_name="+")

    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    objects = RuleManager()

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["configuration", "target", "policy"],
                                    name="santa_rule_one_per_target_and_policy"),
            models.UniqueConstraint(fields=["configuration", "target"], condition=Q(is_voting_rule=True),
                                    name="santa_rule_one_voting_rule_per_target"),
        ]

    def clean(self):
        # clean() also runs when the field validation failed, so the policy can be missing or unknown here
        if self.target_id and self.policy in self.Policy.values:
            if not self.Policy(self.policy).compatible_with_target_type(self.target.type):
                raise ValidationError({"policy": Target.Type.compiler_policy_error()})

    def is_blocking_rule(self):
        return self.policy in (self.Policy.BLOCKLIST, self.Policy.SILENT_BLOCKLIST)

    @staticmethod
    def rules_url(configuration_id, target_type, identifier, policy=None):
        query = {"target_type": target_type, "identifier": identifier}
        if policy is not None:
            query["policy"] = policy
        return reverse("santa:configuration_rules", args=(configuration_id,)) + "?" + urlencode(query)

    def get_absolute_url(self):
        return self.rules_url(self.configuration_id, self.target.type, self.target.identifier,
                              self.policy)

    def get_translated_policy(self):
        return self.Policy(int(self.policy)).name

    def serialize_for_event(self):
        d = {
            "configuration": self.configuration.serialize_for_event(keys_only=True),
            "target": self.target.serialize_for_event(),
            "policy": self.get_translated_policy(),
        }
        if self.cel_expr:
            d["cel_expr"] = self.cel_expr
        if self.ruleset:
            d["ruleset"] = self.ruleset.serialize_for_event()
        if self.custom_msg:
            d["custom_msg"] = self.custom_msg
        if self.custom_url:
            d["custom_url"] = self.custom_url
        if self.serial_numbers:
            d["serial_numbers"] = sorted(self.serial_numbers)
        if self.excluded_serial_numbers:
            d["excluded_serial_numbers"] = sorted(self.excluded_serial_numbers)
        if self.primary_users:
            d["primary_users"] = sorted(self.primary_users)
        if self.excluded_primary_users:
            d["excluded_primary_users"] = sorted(self.excluded_primary_users)
        tags = list(self.tags.all().order_by("pk"))
        if tags:
            d["tags"] = [t.serialize_for_event(keys_only=True) for t in tags]
        excluded_tags = list(self.excluded_tags.all().order_by("pk"))
        if excluded_tags:
            d["excluded_tags"] = [t.serialize_for_event(keys_only=True) for t in excluded_tags]
        return d


# The candidates of one machine: every rule of the configuration with the level that decided, or
# a null rank when the rule is out. The rule download and the Rules tab of a machine read the same
# text, so the page cannot disagree with what the next sync sends. The parameters are
# configuration_pk, serial_number, primary_user and tag_ids, see candidate_rules_kwargs().
CANDIDATE_RULES_SQL = (
    "prepared_rules as ("  # aggregate the tag ids
    "  select r.id as rule_id, r.target_id, r.policy, r.cel_expr, r.custom_msg, r.custom_url, r.version,"
    "  r.is_voting_rule,"
    "  r.serial_numbers, r.primary_users,"
    "  array_remove(array_agg(srt.tag_id), null) as tag_ids,"
    "  r.excluded_serial_numbers, r.excluded_primary_users,"
    "  array_remove(array_agg(sret.tag_id), null) as excluded_tag_ids"
    "  from santa_rule as r"
    "  left join santa_rule_tags as srt on (srt.rule_id = r.id)"
    "  left join santa_rule_excluded_tags as sret on (sret.rule_id = r.id)"
    "  where r.configuration_id = %(configuration_pk)s"
    "  group by r.id"
    "), ranked_rules as ("  # the first level that matches the machine decides
    "  select pr.rule_id, pr.target_id, pr.policy, pr.cel_expr, pr.custom_msg, pr.custom_url, pr.version,"
    "  pr.is_voting_rule,"
    "  case"
    "    when %(serial_number)s = any(pr.serial_numbers) then {rank_serial}"
    "    when %(serial_number)s = any(pr.excluded_serial_numbers) then null"
    # a null primary user makes its two clauses false, an empty tag array its two
    "    when %(primary_user)s = any(pr.primary_users) then {rank_user}"
    "    when %(primary_user)s = any(pr.excluded_primary_users) then null"
    "    when %(tag_ids)s && pr.excluded_tag_ids then null"
    "    when %(tag_ids)s && pr.tag_ids then {rank_tag}"
    "    when cardinality(pr.serial_numbers) = 0"
    "     and cardinality(pr.primary_users) = 0"
    "     and cardinality(pr.tag_ids) = 0 then {rank_all}"
    "  end as match_rank"
    "  from prepared_rules as pr"
    ")"
).format(rank_serial=ScopedConfigurationItem.RANK_SERIAL,
         rank_user=ScopedConfigurationItem.RANK_USER,
         rank_tag=ScopedConfigurationItem.RANK_TAG,
         rank_all=ScopedConfigurationItem.RANK_ALL)


def candidate_rules_kwargs(enrolled_machine, tags):
    """The parameters CANDIDATE_RULES_SQL reads."""
    return {"configuration_pk": enrolled_machine.enrollment.configuration.pk,
            "serial_number": enrolled_machine.serial_number,
            "primary_user": enrolled_machine.primary_user or None,
            "tag_ids": list(tags) if tags else []}


def skips_cel_rules(enrolled_machine):
    """Whether the client is too old to evaluate a CEL rule, so the download leaves it out."""
    return enrolled_machine.get_comparable_santa_version() < (2025, 6)


class MachineRuleManager(models.Manager):
    def candidates_for_machine(self, enrolled_machine, tags):
        """Every rule in scope for the machine, the one that decides each target first.

        The same candidates as the next rule download, from the same text. A CEL rule a client is
        too old to evaluate sorts last and is marked: the download leaves it out, so it decides
        nothing, and the page says why instead of hiding it.
        """
        query = (
            "WITH " + CANDIDATE_RULES_SQL +
            ", flagged_rules as ("
            "  select rr.*, {skipped} as is_skipped,"
            "  count(*) over (partition by rr.target_id) as rules_in_configuration"
            "  from ranked_rules as rr"
            "), candidates as ("
            "  select rule_id, target_id, policy, version, is_voting_rule, match_rank, is_skipped,"
            "  rules_in_configuration,"
            "  row_number() over ("
            "    partition by target_id order by is_skipped, match_rank, {policy_rank}"
            "  ) as rank_in_target"
            "  from flagged_rules"
            "  where match_rank is not null"
            ") "
            "select c.rule_id, c.target_id, t.type as target_type, t.identifier, c.policy, c.version,"
            "c.is_voting_rule, c.match_rank, c.is_skipped, c.rules_in_configuration, c.rank_in_target "
            "from candidates as c "
            "join santa_target as t on (t.id = c.target_id) "
            "order by t.identifier, c.rank_in_target"
        ).format(policy_rank=Rule.Policy.strictness_sql("policy"),
                 skipped=(f"(policy = {Rule.Policy.CEL})" if skips_cel_rules(enrolled_machine) else "false"))
        with connection.cursor() as cursor:
            cursor.execute(query, candidate_rules_kwargs(enrolled_machine, tags))
            columns = [col[0] for col in cursor.description]
            return [dict(zip(columns, row)) for row in cursor.fetchall()]

    def rows_for_machine(self, enrolled_machine, tags):
        """One row per target: what the server decided, what the device holds, and the state.

        The trust test of the page: the rows in the states NOT_YET and STILL are exactly the rules
        and the removals the next rule download sends.
        """
        targets = {}

        def target_row(target_id, target_type, identifier):
            return targets.setdefault(
                target_id,
                {"target_id": target_id, "target_type": Target.Type(target_type),
                 "identifier": identifier, "winner": None, "skipped": [],
                 "rules_in_configuration": 0, "ledger": None}
            )

        for candidate in self.candidates_for_machine(enrolled_machine, tags):
            target = target_row(candidate["target_id"], candidate["target_type"], candidate["identifier"])
            target["rules_in_configuration"] = candidate["rules_in_configuration"]
            if candidate["is_skipped"]:
                target["skipped"].append(candidate)
            elif candidate["rank_in_target"] == 1:
                target["winner"] = candidate
        for machine_rule in self.filter(enrolled_machine=enrolled_machine).select_related("target"):
            target = target_row(machine_rule.target_id, machine_rule.target.type,
                                machine_rule.target.identifier)
            target["ledger"] = machine_rule
        # during a clean sync the client rebuilds its rule database from the rules of the session,
        # so the download ignores the committed rows and sends every winner again
        clean_session = (enrolled_machine.sync_session is not None
                         and enrolled_machine.sync_session_clean)
        rows = []
        for target in targets.values():
            state = self._row_state(target["winner"], target["ledger"], target["skipped"],
                                    clean_session)
            if state is None:
                # the device holds nothing for the target and nothing is left to send: a removal
                # staged over a rule staged by the same session
                continue
            target["state"] = state
            target["device_policy"], target["device_version"] = self._device_rule(target["ledger"])
            rows.append(target)
        # the order the client reads the types in, then the identifier
        type_order = {target_type: i for i, target_type in enumerate(Target.Type.rule_order())}
        rows.sort(key=lambda r: (type_order.get(r["target_type"], len(type_order)), r["identifier"]))
        return rows

    @staticmethod
    def _device_rule(machine_rule):
        """The policy and the version the client confirmed, or (None, None) when it holds none."""
        if machine_rule is None:
            return None, None
        if machine_rule.sync_session is None:
            return machine_rule.policy, machine_rule.version
        # a session staged a rule or a removal over what the client confirmed, and the committed
        # columns are the only place where it still exists
        return machine_rule.committed_policy, machine_rule.committed_version

    @classmethod
    def _row_state(cls, winner, machine_rule, skipped, clean_session=False):
        device_policy, device_version = cls._device_rule(machine_rule)
        staged = machine_rule is not None and machine_rule.sync_session is not None
        if winner is not None:
            # a rule sent during the current session is not on the device yet: santa writes its
            # database at the very end of the download. A clean session sends every winner again,
            # so a rule the client confirmed before it is on its way back
            if (not staged and not clean_session
                    and (device_policy, device_version) == (winner["policy"], winner["version"])):
                return MachineRule.State.ON_DEVICE
            return MachineRule.State.NOT_YET
        if device_policy is not None:
            return MachineRule.State.STILL
        # nothing decides and nothing is on the device: the only rules in scope are the ones the
        # client cannot evaluate
        return MachineRule.State.SKIPPED if skipped else None

    def _iter_new_rules(self, enrolled_machine, tags):
        query = (
            "WITH " + CANDIDATE_RULES_SQL +
            ", filtered_rules as ("  # the winner per target for the enrolled machine
            "  select distinct on (target_id)"
            "  target_id, policy, cel_expr, custom_msg, custom_url, version, match_rank"
            "  from ranked_rules"
            "  where match_rank is not null{policy_where}"
            "  order by target_id, match_rank, {policy_rank}"
            "), machine_rules as ("  # current enrolled machine machine rules
            "   select target_id, policy, version, staged_removal"
            "   from santa_machinerule"
            "   where enrolled_machine_id = %(enrolled_machine_pk)s and ({machine_rule_wheres})"
            "), rule_product as ("  # full product of the configured rules and the machine rules
            "  select fr.target_id as rule_target_id, fr.policy as rule_policy, fr.cel_expr as rule_cel_expr,"
            "  fr.custom_msg as rule_custom_msg,"
            "  fr.custom_url as rule_custom_url,"
            "  fr.version as rule_version,"
            "  fr.match_rank as rule_match_rank,"
            "  mr.target_id as machine_rule_target_id, mr.policy as machine_rule_policy,"
            "  mr.version as machine_rule_version, mr.staged_removal as machine_rule_staged_removal"
            "  from filtered_rules as fr"
            "  full outer join machine_rules as mr on (mr.target_id = fr.target_id)"
            "), changed_rules as ("  # filter the product to get the changes
            "  select rule_target_id as target_id, rule_policy as policy, rule_cel_expr as cel_expr,"
            "  rule_custom_msg as custom_msg,"
            "  rule_custom_url as custom_url,"
            "  rule_version as version,"
            "  rule_match_rank as match_rank"
            "  from rule_product where ("
            "    (machine_rule_target_id is null)"
            # a rule back in scope after its removal was sent has to be sent again
            "    or (rule_target_id is not null"
            "        and (machine_rule_staged_removal"
            "             or rule_policy <> machine_rule_policy"
            "             or rule_version <> machine_rule_version)))"
            "  union"
            # the removals already sent during the current session are not sent again
            "  select machine_rule_target_id as target_id, 4 as policy, null as cel_expr,"
            "  null as custom_msg, null as custom_url, 1 as version, null as match_rank"
            "  from rule_product where rule_target_id is null and not machine_rule_staged_removal"
            ") "  # limit, order and join with target to get all the necessary info
            "select t.id as target_id, t.type as rule_type, t.identifier, cr.policy, cr.cel_expr,"
            "cr.custom_msg, cr.custom_url, cr.version, cr.match_rank "
            "from changed_rules as cr "
            "join santa_target as t on (t.id = cr.target_id) "
            # one extra rule, to know if another batch is necessary without a second query
            "order by t.identifier limit %(batch_size)s + 1"
        )
        configuration = enrolled_machine.enrollment.configuration
        kwargs = candidate_rules_kwargs(enrolled_machine, tags)
        kwargs.update({"enrolled_machine_pk": enrolled_machine.pk,
                       "batch_size": configuration.batch_size,
                       "sync_session": enrolled_machine.sync_session})
        # skip rules with CEL policy if santa version is too old
        policy_where = f" and policy != {Rule.Policy.CEL}" if skips_cel_rules(enrolled_machine) else ""
        # during a clean sync, the client rebuilds its rule database from the rules of the
        # current session only, so the committed machine rules are ignored
        if enrolled_machine.sync_session_clean:
            machine_rule_wheres = "sync_session = %(sync_session)s"
        else:
            machine_rule_wheres = "sync_session is null or sync_session = %(sync_session)s"
        query = query.format(policy_where=policy_where,
                             policy_rank=Rule.Policy.strictness_sql("policy"),
                             machine_rule_wheres=machine_rule_wheres)
        cursor = connection.cursor()
        cursor.execute(query, kwargs)
        columns = [col[0] for col in cursor.description]
        for row in cursor.fetchall():
            rule_info_d = {}
            for key, val in zip(columns, row):
                if val is not None:
                    rule_info_d[key] = val
            yield rule_info_d

    def _restore_committed_rules(self, qs):
        return qs.update(cursor=None, sync_session=None, staged_removal=False,
                         policy=F("committed_policy"), version=F("committed_version"),
                         committed_policy=None, committed_version=None)

    def _unstage(self, qs):
        """Roll back the batches of an ongoing session the client has not acknowledged.

        Called before a batch is generated, so every rolled back change is sent again. A row
        with a committed policy goes back to the rule the client confirmed. A staged removal
        without one covered a rule staged by an acknowledged batch of the same session: the
        client received that rule and holds it in its download buffer, so the row goes back to
        it, and the removal is generated again. Every other row only exists because of the
        rolled back send, and is deleted.

        The removal rollback rewrites rows into the state the first statement deletes, so the
        deletion has to stay ahead of it.
        """
        qs.filter(staged_removal=False, committed_policy__isnull=True).delete()
        (qs.filter(staged_removal=True, committed_policy__isnull=True)
           .update(cursor=None, staged_removal=False))
        self._restore_committed_rules(qs.filter(committed_policy__isnull=False))

    def discard_session(self, enrolled_machine):
        """Forget the rules sent during the sync sessions the client never confirmed.

        The ledger goes back to the last state the client confirmed. A row with a committed
        policy holds the rule the client still has, covered by a staged rule or a staged
        removal: it goes back to that rule, and the change is sent again during the next
        session. Every other staged row is for a target the client holds nothing for — a new
        rule, or the removal of a rule staged during the same session — and is deleted.

        The statements select rows on the state they had on entry, and no entry state is
        selected by more than one of them, so that none depends on the others.
        """
        enrolled_machine.acquire_sync_lock()
        qs = self.filter(enrolled_machine=enrolled_machine, sync_session__isnull=False)
        rules_discarded, _ = qs.filter(staged_removal=False, committed_policy__isnull=True).delete()
        removals_discarded, _ = qs.filter(staged_removal=True, committed_policy__isnull=True).delete()
        removals_restored = self._restore_committed_rules(
            qs.filter(staged_removal=True, committed_policy__isnull=False)
        )
        rules_restored = self._restore_committed_rules(
            qs.filter(staged_removal=False, committed_policy__isnull=False)
        )
        return {"rules_discarded": rules_discarded,
                "removals_discarded": removals_discarded,
                "rules_restored": rules_restored,
                "removals_restored": removals_restored}

    def commit_session(self, enrolled_machine, clean):
        """Record the rules of the sync session the client just confirmed

        Returns what the session did to the ledger, for the postflight event.
        """
        enrolled_machine.acquire_sync_lock()
        qs = self.filter(enrolled_machine=enrolled_machine)
        session_qs = qs.filter(sync_session=enrolled_machine.sync_session)
        rules_dropped = 0
        if clean and session_qs.exists():
            # the client rebuilt its rule database from the rules of this session. Santa skips
            # the cleanup altogether when it does not receive any rule, hence the exists().
            rules_dropped, _ = qs.filter(sync_session__isnull=True).delete()
        removals_confirmed, _ = session_qs.filter(staged_removal=True).delete()
        return {"rules_committed": session_qs.update(cursor=None, sync_session=None,
                                                     committed_policy=None, committed_version=None),
                "removals_confirmed": removals_confirmed,
                "rules_dropped": rules_dropped}

    def get_next_rule_batch(self, enrolled_machine, tags, cursor=None):
        locked_machine = enrolled_machine.acquire_sync_lock()
        # the wait for the lock can outlast a concurrent preflight, the rules have to be
        # staged under the session it started, not under the one loaded with the request
        enrolled_machine.sync_session = locked_machine.sync_session
        enrolled_machine.sync_session_clean = locked_machine.sync_session_clean
        if enrolled_machine.sync_session is None:
            # a rule download without a preflight, the rules still have to be staged
            enrolled_machine.start_sync_session(False)
        qs = self.filter(enrolled_machine=enrolled_machine)

        # fresh start from the last known OK state: unstage the batches that have not been
        # acknowledged, they will be sent again
        qs_cleanup = qs.filter(cursor__isnull=False)
        if cursor:
            # do not unstage the request cursor batch, we are about to acknowledge it
            qs_cleanup = qs_cleanup.exclude(cursor=cursor)
        self._unstage(qs_cleanup)

        # acknowledge the request cursor batch. The rules stay staged until the postflight,
        # the client only writes them to its own database once the whole download is over.
        if cursor:
            qs.filter(cursor=cursor).update(cursor=None)

        # return next batch
        rules = []
        new_cursor = None
        more_rules = False
        batch_size = enrolled_machine.enrollment.configuration.batch_size
        cmp_santa_version = enrolled_machine.get_comparable_santa_version()
        # santa < 2022.1 expects the rule identifier in a sha256 attribute
        # TODO remove eventually
        use_sha256_attr = cmp_santa_version < (2022, 1)
        for rule in self._iter_new_rules(enrolled_machine, tags):
            if len(rules) == batch_size:
                # the extra rule of the query, it belongs to the next batch
                more_rules = True
                break
            if new_cursor is None:
                new_cursor = get_random_string(8)
            target_id = rule.pop("target_id")
            # the level that decided is for the server, the client only gets the policy
            rule.pop("match_rank", None)
            policy = Rule.Policy(rule.pop("policy"))
            rule["policy"] = policy.name
            version = rule.pop("version")
            if policy == Rule.Policy.REMOVE or not rule["cel_expr"]:
                rule.pop("cel_expr", None)
            if policy == Rule.Policy.REMOVE or not rule["custom_msg"]:
                rule.pop("custom_msg", None)
            if policy == Rule.Policy.REMOVE or not rule["custom_url"]:
                rule.pop("custom_url", None)
            if use_sha256_attr and Target.Type(rule["rule_type"]).has_sha256_identifier:
                rule["sha256"] = rule.pop("identifier")
            defaults = {"cursor": new_cursor, "sync_session": enrolled_machine.sync_session}
            # a rule the client holds is kept in the committed policy and version when a
            # replacement or a removal is staged over it: the ledger is the only place where it
            # still exists, and it is what the client reports until the session is over. A row
            # already staged by the session either keeps it there, or replaced nothing.
            (self.filter(enrolled_machine=enrolled_machine, target=target_id, sync_session__isnull=True)
                 .update(committed_policy=F("policy"), committed_version=F("version")))
            if policy == Rule.Policy.REMOVE:
                defaults["staged_removal"] = True
                self.filter(enrolled_machine=enrolled_machine, target=target_id).update(**defaults)
            else:
                defaults.update({"policy": policy, "version": version, "staged_removal": False})
                self.update_or_create(enrolled_machine=enrolled_machine,
                                      target=Target(pk=target_id),
                                      defaults=defaults)
            rules.append(rule)
        # the cursor is only necessary to get the next batch. The client stops as soon as a
        # response has no cursor, and the postflight commits the whole session.
        response_cursor = new_cursor if more_rules else None
        return rules, response_cursor


class MachineRule(models.Model):
    class State(models.TextChoices):
        ON_DEVICE = "ON_DEVICE", _("On device")
        NOT_YET = "NOT_YET", _("Not yet on device")
        STILL = "STILL", _("Still on device")
        # a CEL rule, on a client too old to evaluate one
        SKIPPED = "SKIPPED", _("Skipped")

    enrolled_machine = models.ForeignKey(EnrolledMachine, on_delete=models.CASCADE)
    target = models.ForeignKey(Target, on_delete=models.PROTECT)
    policy = models.PositiveSmallIntegerField(choices=Rule.Policy.choices)
    version = models.PositiveIntegerField()
    # batch being downloaded by the client
    cursor = models.CharField(max_length=8, null=True)
    # sync session during which the rule was sent. Null means that the client has confirmed
    # that the rule is in its own rule database.
    sync_session = models.CharField(max_length=8, null=True)
    # a removal was sent to the client during the current sync session. The policy and the
    # version are left untouched, so that a removal staged over a rule of the same session can
    # go back to that rule if its batch is lost.
    staged_removal = models.BooleanField(default=False)
    # the policy and the version the client confirmed, kept when a rule or a removal sent during
    # the current sync session replaced them. Null means that the client holds nothing else for
    # the target: it has confirmed this rule, it has never received any, or a staged removal
    # covers a rule staged during the same session.
    committed_policy = models.PositiveSmallIntegerField(choices=Rule.Policy.choices, null=True)
    committed_version = models.PositiveIntegerField(null=True)

    objects = MachineRuleManager()

    class Meta:
        unique_together = (("enrolled_machine", "target"),)
