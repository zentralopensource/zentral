import logging
import uuid
from functools import partial
from importlib import import_module

import django.dispatch
from accounts.models import User
from django.contrib.auth.models import Group
from django.db import connection, models, transaction
from django.db.models import Exists, OuterRef, Q
from django.urls import reverse
from django.utils.functional import cached_property

from zentral.utils.time import naive_utcnow

from .backends.registry import backend_classes
from .exceptions import RealmUserError

logger = logging.getLogger('zentral.realms.models')


class Realm(models.Model):
    uuid = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    name = models.CharField(max_length=255)
    enabled_for_login = models.BooleanField(
        default=False,
        help_text="If True, users will be able to sign in to the Zentral admin console"
    )
    user_portal = models.BooleanField(
        default=False,
        help_text="If True, users will be able to sign in to this realm user portal",
    )
    login_session_expiry = models.PositiveIntegerField(null=True, default=0)

    # backend + backend config
    backend = models.CharField(max_length=255, editable=False)
    config = models.JSONField(default=dict, editable=False)

    # user claims mapping
    username_claim = models.CharField(max_length=255)
    email_claim = models.CharField(max_length=255, blank=True)
    first_name_claim = models.CharField(max_length=255, blank=True)
    last_name_claim = models.CharField(max_length=255, blank=True)
    full_name_claim = models.CharField(max_length=255, blank=True)
    custom_attr_1_claim = models.CharField(max_length=255, blank=True)
    custom_attr_2_claim = models.CharField(max_length=255, blank=True)

    # SCIM
    scim_enabled = models.BooleanField(verbose_name="SCIM enabled", default=False)

    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ("name", "-created_at")

    def __str__(self):
        return self.name

    @cached_property
    def backend_instance(self):
        backend_class = backend_classes.get(self.backend)
        if backend_class:
            return backend_class(self)

    def _get_BACKEND_config(self, backend):
        if self.backend == backend:
            return self.config_without_secrets()

    def __getattr__(self, name):
        for backend in backend_classes:
            if name == f"get_{backend}_config":
                return partial(self._get_BACKEND_config, backend)
        raise AttributeError

    def config_without_secrets(self):
        if self.backend_instance is None:
            return {}
        secret_keys = self.backend_instance.secret_config_keys
        return {k: v for k, v in self.config.items() if k not in secret_keys}

    def changed_secret_config_keys(self, prev_config):
        return sorted(k for k in self.backend_instance.secret_config_keys
                      if self.config.get(k) != prev_config.get(k))

    def get_absolute_url(self):
        return reverse("realms:view", args=(self.uuid,))

    def iter_user_claim_mappings(self):
        for user_claim in ("username", "email",
                           "first_name", "last_name", "full_name",
                           "custom_attr_1", "custom_attr_2"):
            yield user_claim, getattr(self, "{}_claim".format(user_claim))

    def serialize_for_event(self, keys_only=False):
        d = {"pk": str(self.pk),
             "name": self.name}
        if keys_only:
            return d
        d.update({
            "enabled_for_login": self.enabled_for_login,
            "login_session_expiry": self.login_session_expiry,
            "backend": self.backend,
            "config": self.config_without_secrets(),
            "username_claim": self.username_claim,
            "email_claim": self.email_claim,
            "first_name_claim": self.first_name_claim,
            "last_name_claim": self.last_name_claim,
            "full_name_claim": self.full_name_claim,
            "custom_attr_1_claim": self.custom_attr_1_claim,
            "custom_attr_2_claim": self.custom_attr_2_claim,
            "scim_enabled": self.scim_enabled,
            "created_at": self.created_at.isoformat(),
            "updated_at": self.updated_at.isoformat(),
        })
        return d


def iter_realm_group_chain(*, realm_group_pk=None, realm_user_pk=None):
    """The realm group, or the realm groups of the realm user, as "direct", and their parents, as "indirect".

    UNION drops the rows that are already there, so a loop in the parents ends.
    """
    if realm_user_pk is not None:
        where = "rg.uuid IN (SELECT rugm.group_id FROM realms_realmusergroupmembership rugm WHERE rugm.user_id = %s)"
        param = realm_user_pk
    else:
        where = "rg.uuid = %s"
        param = realm_group_pk
    sql = (
        "WITH RECURSIVE groups(value, display, type, parent_id) AS ("
        "  SELECT rg.uuid, rg.display_name, 'direct' type, rg.parent_id"
        "  FROM realms_realmgroup rg"
        f"  WHERE {where}"
        "  UNION"
        "  SELECT prg.uuid, prg.display_name, 'indirect' type, prg.parent_id"
        "  FROM groups"
        "  JOIN realms_realmgroup prg ON (prg.uuid = groups.parent_id)"
        ") SELECT value, display, type FROM groups"
    )
    cursor = connection.cursor()
    cursor.execute(sql, [param])
    columns = [col[0] for col in cursor.description]
    for result in cursor.fetchall():
        yield dict(zip(columns, result))


class RealmGroupManager(models.Manager):
    def for_deletion(self):
        # the mappings and the parent of the child groups give roles. A mapping is deleted on its own page,
        # with an audit event, and only SCIM sets the parent of a group
        return self.filter(scim_managed=False).filter(
            ~Exists(RealmGroupMapping.objects.filter(realm_group=OuterRef("pk"))),
            ~Exists(RoleMapping.objects.filter(realm_group=OuterRef("pk"))),
            ~Exists(RealmGroup.objects.filter(parent=OuterRef("pk"))),
        )

    def for_update(self):
        return self.filter(scim_managed=False)


class RealmGroup(models.Model):
    uuid = models.UUIDField(primary_key=True, default=uuid.uuid4)
    realm = models.ForeignKey(Realm, on_delete=models.PROTECT)

    scim_managed = models.BooleanField(default=False)
    scim_external_id = models.CharField(max_length=255, null=True)

    display_name = models.CharField(max_length=255)

    parent = models.ForeignKey("self", null=True, on_delete=models.SET_NULL)

    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    objects = RealmGroupManager()

    class Meta:
        unique_together = (("realm", "display_name"),
                           ("realm", "scim_external_id"),)

    def __str__(self):
        return f"{self.realm} / {self.display_name}"

    def get_absolute_url(self):
        return reverse("realms:group", args=(self.pk,))

    def serialize_for_event(self, keys_only=False):
        d = {"pk": str(self.pk),
             "realm": self.realm.serialize_for_event(keys_only=True),
             "display_name": self.display_name}
        if keys_only:
            return d
        d.update({
            "scim_managed": self.scim_managed,
            "scim_external_id": self.scim_external_id,
            "parent": self.parent.serialize_for_event(keys_only=True) if self.parent else None,
            "created_at": self.created_at.isoformat(),
            "updated_at": self.updated_at.isoformat(),
        })
        return d

    def can_be_deleted(self):
        return RealmGroup.objects.for_deletion().filter(pk=self.pk).exists()

    def can_be_updated(self):
        return RealmGroup.objects.for_update().filter(pk=self.pk).exists()

    def mapped_roles(self):
        # a member of a group is also a member of its parents
        realm_group_pks = [g["value"] for g in iter_realm_group_chain(realm_group_pk=self.pk)]
        return Group.objects.filter(rolemapping__realm_group__in=realm_group_pks).distinct()


class RealmUserQuerySet(models.QuerySet):
    def not_deleted(self):
        return self.filter(deleted_at__isnull=True)

    def update_or_create_from_login(self, realm, username, defaults):
        with transaction.atomic():
            # the lock waits for a SCIM DELETE in progress, and the check then sees the deletion
            realm_users = list(self.select_for_update().filter(realm=realm, username=username))
            if realm.scim_enabled and realm_users and all(ru.deleted_at for ru in realm_users):
                # the IdP deleted the user, and SCIM has not created a new one with this username yet
                raise RealmUserError("Realm user deleted by the IdP", {"username": username, **defaults})
            realm_user, _ = self.not_deleted().update_or_create(realm=realm, username=username, defaults=defaults)
        return realm_user


class RealmUser(models.Model):
    # match the key the Santa events already use
    linked_objects_key = "realm_user"

    uuid = models.UUIDField(primary_key=True, default=uuid.uuid4)
    realm = models.ForeignKey(Realm, on_delete=models.PROTECT)

    scim_external_id = models.CharField(max_length=255, null=True)
    scim_active = models.BooleanField(default=False)
    # the last SCIM create or update, also without a change. None: SCIM never wrote this realm user
    scim_updated_at = models.DateTimeField(null=True)
    # a deleted realm user stays for the sessions and the enrollments that reference it.
    # It is never used again: a new realm user with the same username or SCIM external ID is another person.
    deleted_at = models.DateTimeField(null=True)

    # the Zentral account of the realm user. Once set, the login and SCIM use it, and never match on the email
    # or the username again. A deleted realm user keeps it: SCIM does not give its account to another realm user.
    user = models.ForeignKey("accounts.User", null=True, blank=True, on_delete=models.SET_NULL)

    groups = models.ManyToManyField(RealmGroup, through='RealmUserGroupMembership')

    claims = models.JSONField(default=dict)
    password_hash = models.JSONField(null=True)

    # mapped claims
    username = models.CharField(max_length=255)
    email = models.EmailField(blank=True)
    first_name = models.CharField(max_length=255, blank=True)
    last_name = models.CharField(max_length=255, blank=True)
    full_name = models.CharField(max_length=255, blank=True)
    custom_attr_1 = models.CharField(max_length=255, blank=True)
    custom_attr_2 = models.CharField(max_length=255, blank=True)

    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    objects = RealmUserQuerySet.as_manager()

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=("realm", "username"),
                condition=Q(deleted_at__isnull=True),
                name="realms_realmuser_realm_username_not_deleted",
            ),
            models.UniqueConstraint(
                fields=("realm", "scim_external_id"),
                condition=Q(deleted_at__isnull=True),
                name="realms_realmuser_realm_scim_external_id_not_deleted",
            ),
        ]

    def __str__(self):
        return self.username

    def get_absolute_url(self):
        return reverse("realms:user", args=(self.pk,))

    def get_full_name(self):
        if self.full_name:
            return self.full_name
        else:
            full_name = " ".join(s for s in (self.first_name, self.last_name) if s)
            if full_name:
                return full_name
            else:
                return self.username

    @property
    def device_username(self):
        # TODO: better
        return self.username.split("@")[0].replace(".", "")

    @property
    def email_prefix(self):
        return self.email.split("@")[0].strip()

    # user

    def get_users(self):
        """The accounts that match the realm user, for its first link."""
        if not self.realm.enabled_for_login:
            return User.objects.none()
        query = Q()
        for attr in ("email", "username"):
            val = getattr(self, attr)
            if val:
                query |= Q(**{attr: val})
        if not query:
            return User.objects.none()
        return User.objects.filter(query, is_service_account=False)

    def get_user_for_update(self):
        """The linked account, locked. Lock the realm user first."""
        if not self.realm.enabled_for_login or self.user_id is None:
            return None
        return User.objects.select_for_update().filter(pk=self.user_id).first()

    def get_linked_realm_users(self, users):
        """The other realm users of the realm that link to each user, deleted ones included, by user pk."""
        linked_realm_users = {user.pk: [] for user in users}
        for realm_user in (RealmUser.objects.filter(realm=self.realm, user__in=list(linked_realm_users))
                                            .exclude(pk=self.pk)
                                            .order_by("username", "created_at")):
            linked_realm_users[realm_user.user_id].append(realm_user)
        return linked_realm_users

    # groups

    def iter_raw_groups(self):
        return iter_realm_group_chain(realm_user_pk=self.pk)

    def groups_with_types(self):
        raw_groups = {sg["value"]: sg["type"] for sg in self.iter_raw_groups()}
        groups_with_types = []
        for realm_group in RealmGroup.objects.filter(pk__in=raw_groups.keys()).order_by("display_name"):
            groups_with_types.append((realm_group, raw_groups[realm_group.pk]))
        return groups_with_types

    def serialize_for_event(self, keys_only=False):
        d = {
            "pk": str(self.uuid),
            "realm": self.realm.serialize_for_event(keys_only=True),
            "username": self.username,
        }
        if keys_only:
            return d
        for attr in ("username",
                     "email",
                     "first_name",
                     "last_name",
                     "full_name",
                     "custom_attr_1",
                     "custom_attr_2"):
            val = getattr(self, attr)
            if val:
                d[attr] = val
        d.update({
            "scim_external_id": self.scim_external_id,
            "scim_active": self.scim_active,
            "deleted_at": self.deleted_at.isoformat() if self.deleted_at else None,
        })
        if self.user_id is not None:
            d["user"] = {"pk": self.user.pk, "username": self.user.username}
        return d


def linked_objects_keys_of(*instances):
    # zentral.core.events.base imports the inventory models
    from zentral.core.events.base import linked_objects_key
    return {linked_objects_key(instance): [(str(instance.pk),)] for instance in instances}


class RealmUserGroupMembership(models.Model):
    user = models.ForeignKey(RealmUser, on_delete=models.CASCADE)
    group = models.ForeignKey(RealmGroup, on_delete=models.CASCADE)
    created_at = models.DateTimeField(auto_now_add=True)

    def serialize_for_event(self, keys_only=False):
        d = {"pk": self.pk,
             "realm_user": self.user.serialize_for_event(keys_only=True),
             "realm_group": self.group.serialize_for_event(keys_only=True)}
        if keys_only:
            return d
        d["created_at"] = self.created_at.isoformat()
        return d

    def linked_objects_keys_for_event(self):
        return linked_objects_keys_of(self.group, self.user)


realm_group_members_updated = django.dispatch.Signal()


class RealmEmail(models.Model):
    user = models.ForeignKey(RealmUser, on_delete=models.CASCADE)
    primary = models.BooleanField(default=False)
    type = models.CharField(max_length=255)
    email = models.EmailField()
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)


class LocalAuthenticationSession:
    uuid = None
    realm = None
    user = None
    save_password_hash = False
    backend_state = None
    callback = ""
    callback_kwargs = {}

    @property
    def is_remote(self):
        """
        Always return False. This is a way of comparing RealmAuthenticationSession to local ones.
        """
        return False

    def get_callback_function(self):
        raise NotImplementedError

    def computed_expiry(self, default_session_expiry=300, from_dt=None):
        raise NotImplementedError


class RealmAuthenticationSession(models.Model):
    uuid = models.UUIDField(primary_key=True, default=uuid.uuid4)
    realm = models.ForeignKey(Realm, on_delete=models.PROTECT)
    user = models.ForeignKey(RealmUser, on_delete=models.PROTECT, null=True)

    save_password_hash = models.BooleanField(default=False)
    backend_state = models.JSONField(null=True)

    callback = models.CharField(max_length=255)
    callback_kwargs = models.JSONField(default=dict)

    expires_at = models.DateTimeField(null=True)

    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    @property
    def is_remote(self):
        """
        Always return True. This is a way of comparing RealmAuthenticationSession to local ones.
        """
        return True

    def get_callback_function(self):
        module_name, function_name = self.callback.rsplit(".", 1)
        try:
            module = import_module(module_name)
        except Exception:
            logger.exception("Could not import module %s", module_name)
            return
        callback = getattr(module, function_name, None)
        if callback is None:
            logger.exception("Could not find function %s in callback module %s", module_name, function_name)
        return callback

    def computed_expiry(self, default_session_expiry=300, from_dt=None):
        # returns the effective session expiry in seconds, based on the realm settings and its on expires_at attribute
        # default to 5 min to be really annoying!
        session_expiry = default_session_expiry
        if self.realm.login_session_expiry is not None:
            # the session expiry configured in the realm takes precedence
            session_expiry = self.realm.login_session_expiry
        elif self.expires_at:
            # fall back to the session expiry attached to the realm authentication session
            if not from_dt:
                from_dt = naive_utcnow()
            expiry_delta = self.expires_at - from_dt
            session_expiry = expiry_delta.days * 86400 + expiry_delta.seconds
            if session_expiry < 0:
                # should not happen, but who knows
                raise ValueError("This session has already expired!")
        else:
            logger.error("No session expiry found in the realm %s authentication session. "
                         "Use default expiry of %s seconds.", self.realm, session_expiry)
        return session_expiry


class RealmGroupMapping(models.Model):
    uuid = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    claim = models.CharField(max_length=255)
    separator = models.CharField(max_length=64, blank=True)
    value = models.CharField(max_length=255)
    realm_group = models.ForeignKey(RealmGroup, on_delete=models.CASCADE, verbose_name="Group")
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        unique_together = (("claim", "value", "realm_group"),)

    def __str__(self):
        return f"{self.claim} → {self.realm_group}"

    def get_absolute_url(self):
        return reverse("realms:realm_group_mappings") + f"#{str(self.pk)}"

    def serialize_for_event(self, keys_only=False):
        d = {"pk": str(self.pk),
             "claim": self.claim,
             "separator": self.separator,
             "value": self.value,
             "realm_group": self.realm_group.serialize_for_event(keys_only=True)}
        if keys_only:
            return d
        d.update({
            "created_at": self.created_at.isoformat(),
            "updated_at": self.updated_at.isoformat(),
        })
        return d

    def linked_objects_keys_for_event(self):
        return linked_objects_keys_of(self.realm_group)


class RoleMapping(models.Model):
    uuid = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    realm_group = models.ForeignKey(RealmGroup, on_delete=models.CASCADE, verbose_name="Group")
    group = models.ForeignKey(Group, on_delete=models.CASCADE, verbose_name="Role")
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        unique_together = (("realm_group", "group"),)

    def __str__(self):
        return f"{self.realm_group} → {self.group}"

    def get_absolute_url(self):
        return reverse("realms:role_mappings") + f"#{str(self.pk)}"

    def serialize_for_event(self, keys_only=False):
        d = {"pk": str(self.pk),
             "realm_group": self.realm_group.serialize_for_event(keys_only=True),
             "role": {"pk": self.group.pk, "name": self.group.name}}
        if keys_only:
            return d
        d["created_at"] = self.created_at.isoformat()
        return d

    def linked_objects_keys_for_event(self):
        return linked_objects_keys_of(self.realm_group, self.group)
