import logging
from django.db import IntegrityError, transaction
from django.utils import timezone
from rest_framework import serializers, status
from rest_framework.exceptions import APIException
from accounts.models import User
from zentral.core.events.base import AuditEvent
from zentral.utils.views import post_audit_event, post_delete_audit_event
from .models import realm_group_members_updated, RealmEmail, RealmGroup, RealmUser, RealmUserGroupMembership


logger = logging.getLogger("zentral.realms.scim")


CORE_USER_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:User"
CORE_GROUP_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:Group"
ENTERPRISE_USER_SCHEMA = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"
ENTRA_ID_GROUP_SCHEMA = "http://schemas.microsoft.com/2006/11/ResourceManagement/ADSCIM/2.0/Group"
ERROR_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:Error"
LIST_RESPONSE_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
PATCH_OP_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
RESOURCE_TYPE_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:ResourceType"
SERVICE_PROVIDER_CONFIG_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"


def delete_memberships(request, memberships):
    # the lock skips a membership that a concurrent request deleted: only that request posts its event
    memberships = list(memberships.select_related("user__realm", "group__realm").select_for_update(of=("self",)))
    for membership in memberships:
        post_delete_audit_event(request, membership)
    RealmUserGroupMembership.objects.filter(pk__in=[m.pk for m in memberships]).delete()
    return len(memberships)


class SCIMException(APIException):
    status_code = status.HTTP_400_BAD_REQUEST

    def __init__(self, detail, scim_type):
        self.scim_type = scim_type
        super().__init__(detail)


class SCIMUniquenessException(SCIMException):
    status_code = status.HTTP_409_CONFLICT

    def __init__(self, detail):
        super().__init__(detail, "uniqueness")


class SCIMGroupMember(serializers.Serializer):
    value = serializers.UUIDField()


class SCIMGroup(serializers.Serializer):
    schemas = serializers.ListSerializer(child=serializers.CharField())
    externalId = serializers.CharField(max_length=255, allow_null=True, required=False)
    displayName = serializers.CharField(max_length=255)
    members = serializers.ListSerializer(
        child=SCIMGroupMember(),
        allow_empty=True,
        required=False,
    )

    def __init__(self, *args, **kwargs):
        self.resource = kwargs.pop("resource", None)
        self.realm = kwargs.pop("realm")
        self.request = kwargs.pop("request")
        # an implementation choice, not RFC 7644: with patch, the data is get_patch_data() after the PATCH operations,
        # so a missing attribute was removed. In a PUT, a missing attribute can be one the client does not manage:
        # members and externalId are kept.
        self.patch = kwargs.pop("patch", False)
        super().__init__(*args, **kwargs)

    @classmethod
    def get_patch_data(cls, resource):
        # a concurrent request on another group can move a child group to that group.
        # Without the lock, this PATCH could move it back
        members = [{"value": str(pk)}
                   for pk in cls.locked_groups().filter(parent=resource).values_list("pk", flat=True)]
        members.extend({"value": str(pk)}
                       for pk in RealmUserGroupMembership.objects.filter(group=resource)
                                                                 .values_list("user_id", flat=True))
        return {
            "schemas": [CORE_GROUP_SCHEMA],
            "externalId": resource.scim_external_id,
            "displayName": resource.display_name,
            "members": members,
        }

    def validate_schemas(self, value):
        if isinstance(value, list):
            unsupported_schemas = (
                set(value)
                - {CORE_GROUP_SCHEMA, ENTRA_ID_GROUP_SCHEMA}
            )
            if unsupported_schemas:
                logger.error("Unsupported SCIM group schemas: %s", unsupported_schemas)
                raise serializers.ValidationError("Unsupported schemas")
        return value

    def validate_externalId(self, value):
        if value:
            qs = RealmGroup.objects.filter(realm=self.realm, scim_external_id=value)
            if self.resource:
                qs = qs.exclude(pk=self.resource.pk)
            if qs.exists():
                raise SCIMUniquenessException(
                    detail="A group with this externalId already exists.",
                )
        return value

    def validate_displayName(self, value):
        if value:
            qs = RealmGroup.objects.filter(realm=self.realm, display_name=value)
            if self.resource:
                qs = qs.exclude(pk=self.resource.pk)
            if qs.exists():
                raise SCIMUniquenessException(
                    detail="A group with this displayName already exists."
                )
        return value

    @staticmethod
    def locked_groups():
        return RealmGroup.objects.select_related("realm", "parent__realm").select_for_update(of=("self",))

    def set_group_parent(self, group, parent):
        prev_value = group.serialize_for_event()
        group.parent = parent
        group.save()
        post_audit_event(self.request, group, AuditEvent.Action.UPDATED, prev_value=prev_value)

    def update_members(self):
        members_updated = False
        if self.patch or "members" in self.validated_data:
            pk_list = [member["value"] for member in self.validated_data.get("members", [])]
            realm = self.resource.realm
            groups = self.locked_groups()
            # add new groups
            for group in groups.exclude(parent=self.resource).filter(realm=realm, pk__in=pk_list):
                self.set_group_parent(group, self.resource)
                members_updated = True
            # remove old groups
            for group in groups.filter(parent=self.resource).exclude(pk__in=pk_list):
                self.set_group_parent(group, None)
                members_updated = True
            # add new users
            memberships = RealmUserGroupMembership.objects.bulk_create((
                RealmUserGroupMembership(user=user, group=self.resource)
                for user in (RealmUser.objects.not_deleted()
                                              .select_related("realm")
                                              .filter(realm=realm, pk__in=pk_list)
                                              .exclude(groups=self.resource))
            ))
            for membership in memberships:
                post_audit_event(self.request, membership, AuditEvent.Action.CREATED)
            members_updated |= len(memberships) > 0
            # remove old users
            users_removed = delete_memberships(
                self.request,
                RealmUserGroupMembership.objects.filter(group=self.resource).exclude(user__pk__in=pk_list)
            )
            members_updated |= users_removed > 0
        if members_updated:
            realm_group_members_updated.send_robust(self.__class__, realm=self.realm, request=self.request)

    def save(self):
        self.resource = RealmGroup.objects.create(
            realm=self.realm,
            scim_managed=True,
            scim_external_id=self.validated_data.get("externalId"),
            display_name=self.validated_data["displayName"],
        )
        post_audit_event(self.request, self.resource, AuditEvent.Action.CREATED)
        self.update_members()
        return self.resource

    def update(self):
        prev_value = self.resource.serialize_for_event()
        self.resource.scim_managed = True
        external_id = self.validated_data.get("externalId")
        if external_id or self.patch:
            self.resource.scim_external_id = external_id
        self.resource.display_name = self.validated_data["displayName"]
        # Entra ID sends a PATCH for each member, and sends the same members again:
        # a PATCH that leaves the group as it is would fill its audit trail with identical events
        if not self.patch or self.resource.serialize_for_event() != prev_value:
            self.resource.save()
            post_audit_event(self.request, self.resource, AuditEvent.Action.UPDATED, prev_value=prev_value)
        self.update_members()
        return self.resource

    def delete(self):
        # the IdP can send the DELETE without removing the members first
        for group in self.locked_groups().filter(parent=self.resource):
            self.set_group_parent(group, None)
        delete_memberships(self.request, RealmUserGroupMembership.objects.filter(group=self.resource))
        post_delete_audit_event(self.request, self.resource)
        self.resource.delete()


class SCIMUserName(serializers.Serializer):
    formatted = serializers.CharField(required=False)
    familyName = serializers.CharField(required=False)
    givenName = serializers.CharField(required=False)
    middleName = serializers.CharField(required=False)
    honorificPrefix = serializers.CharField(required=False)
    honorificSuffix = serializers.CharField(required=False)


class SCIMEmail(serializers.Serializer):
    primary = serializers.BooleanField(required=False, default=False)
    type = serializers.CharField(max_length=255, required=False, allow_null=True)
    value = serializers.CharField(max_length=254)

    def validate(self, data):
        # RFC 7643 does not require the type. Entra ID finds the email with emails[type eq "work"]
        data["type"] = data.get("type") or "work"
        return data


class SCIMEnterpriseUser(serializers.Serializer):
    employeeNumber = serializers.CharField(required=False, allow_null=True)
    costCenter = serializers.CharField(required=False, allow_null=True)
    organization = serializers.CharField(required=False, allow_null=True)
    division = serializers.CharField(required=False, allow_null=True)
    department = serializers.CharField(required=False, allow_null=True)
    # not stored. RFC 7643 defines an object, but Entra ID sends the id as a string, and its docs show a list
    manager = serializers.JSONField(required=False, allow_null=True)


class SCIMUser(serializers.Serializer):
    schemas = serializers.ListSerializer(child=serializers.CharField())
    externalId = serializers.CharField(max_length=255, allow_null=True, required=False)
    userName = serializers.CharField()
    displayName = serializers.CharField(max_length=255, required=False, allow_null=True)
    active = serializers.BooleanField()
    # Entra ID leaves out, or sends as null, the attributes without a value
    name = SCIMUserName(required=False, allow_null=True)
    emails = serializers.ListSerializer(
        child=SCIMEmail(),
        allow_empty=True,
        allow_null=True,
        required=False,
    )
    enterprise_user = SCIMEnterpriseUser(required=False)

    def __init__(self, *args, **kwargs):
        self.resource = kwargs.pop("resource", None)
        self.realm = kwargs.pop("realm")
        self.request = kwargs.pop("request")
        # an implementation choice, not RFC 7644: with patch, the data is get_patch_data() after the PATCH operations,
        # so a missing attribute was removed. In a PUT, a missing attribute can be one the client does not manage:
        # name and externalId are kept.
        self.patch = kwargs.pop("patch", False)
        super().__init__(*args, **kwargs)

    @staticmethod
    def get_patch_data(resource):
        # name.formatted and displayName both set the full name: only displayName carries it,
        # so that a PATCH of displayName is not undone by the stored name.formatted
        data = {
            "schemas": [CORE_USER_SCHEMA],
            "externalId": resource.scim_external_id,
            "userName": resource.username,
            "active": resource.scim_active,
            "name": {},
            "emails": [
                {"primary": email.primary, "type": email.type, "value": email.email}
                for email in resource.realmemail_set.order_by("pk")
            ],
        }
        if resource.full_name:
            data["displayName"] = resource.full_name
        for scim_attr, rsrc_attr in (("givenName", "first_name"),
                                     ("familyName", "last_name")):
            val = getattr(resource, rsrc_attr)
            if val:
                data["name"][scim_attr] = val
        return data

    def to_internal_value(self, data):
        enterprise_user = data.pop(ENTERPRISE_USER_SCHEMA, None)
        if enterprise_user:
            data["enterprise_user"] = enterprise_user
        return super().to_internal_value(data)

    def validate_schemas(self, value):
        if isinstance(value, list):
            unsupported_schemas = (
                set(value)
                - {CORE_USER_SCHEMA, ENTERPRISE_USER_SCHEMA}
            )
            if unsupported_schemas:
                logger.error("Unsupported SCIM user schemas: %s", unsupported_schemas)
                raise serializers.ValidationError("Unsupported schemas")
        return value

    def validate_externalId(self, value):
        if value:
            qs = RealmUser.objects.not_deleted().filter(realm=self.realm, scim_external_id=value)
            if self.resource:
                qs = qs.exclude(pk=self.resource.pk)
            if qs.exists():
                raise SCIMUniquenessException(
                    detail="A user with this externalId already exists.",
                )
        return value

    def validate_userName(self, value):
        if value:
            qs = RealmUser.objects.not_deleted().filter(realm=self.realm, username=value)
            if self.resource:
                qs = qs.exclude(pk=self.resource.pk)
            if qs.exists():
                raise SCIMUniquenessException(
                    detail="A user with this userName already exists."
                )
        return value

    def update_user(self, user, realm_user_values=None):
        if user.is_superuser:
            # the IdP would control the account: a superuser stays as it is until a superuser removes the flag
            logger.warning("Superuser %s not updated with realm user %s", user.pk, self.resource.pk)
            return
        attrs = [("first_name", "first_name"),
                 ("last_name", "last_name")]
        if user.is_remote:
            attrs.append(("is_active", "scim_active"))
            # the username and the email of a local user are credentials: a realm login matches on them,
            # and the password reset goes to the email
            for u_attr, scim_attr in (("email", "email"), ("username", "userName")):
                val = getattr(self.resource, u_attr)
                if not val:
                    # a realm login refuses an empty value: the user keeps its own
                    continue
                if getattr(user, u_attr) != val and User.objects.exclude(pk=user.pk).filter(**{u_attr: val}).exists():
                    if self.resource.scim_active:
                        raise SCIMUniquenessException(detail=f"A Zentral user with this {scim_attr} already exists.")
                    # a deactivation must reach the user. The realm user keeps its old value too: with the
                    # conflicting value, a later first link would find the other user
                    logger.warning("User %s %s not updated with realm user %s: conflict",
                                   user.pk, u_attr, self.resource.pk)
                    if realm_user_values is not None:
                        setattr(self.resource, u_attr, realm_user_values[u_attr])
                        self.resource.save(update_fields=[u_attr])
                    continue
                attrs.append((u_attr, u_attr))
        elif not self.resource.scim_active:
            # the IdP can deactivate a local user, not activate it: the password of a local user
            # is a login outside of the IdP, and only the operator turns it back on
            attrs.append(("is_active", "scim_active"))
        prev_value = user.serialize_for_event()
        user_updated = False
        for u_attr, ru_attr in attrs:
            val = getattr(self.resource, ru_attr)
            if getattr(user, u_attr) != val:
                setattr(user, u_attr, val)
                user_updated = True
        if user_updated:
            try:
                with transaction.atomic():
                    user.save()
            except IntegrityError:
                # another write gave the email or the username to a user after the checks above
                raise SCIMUniquenessException(detail="A Zentral user with this email or userName already exists.")
            logger.info("User %s updated with realm user %s", user.pk, self.resource.pk)
            post_audit_event(self.request, user, AuditEvent.Action.UPDATED, prev_value=prev_value)

    def get_user_for_update(self):
        # the linked user, or the first link. The audit event of the realm user shows the link
        if self.resource.user_id is not None:
            return self.resource.get_user_for_update()
        users = list(self.resource.get_users().select_for_update().order_by("pk"))
        if not users:
            return None
        # a new query after the locks, to see the first link of a concurrent request on the same users.
        # The IdP can give the email or the username of a former user to a new user: a user that another
        # realm user of the realm links to, also a deleted one, is not linked again.
        linked_realm_users = self.resource.get_linked_realm_users(users)
        users = [user for user in users if not linked_realm_users[user.pk]]
        if not users:
            logger.warning("Realm user %s not linked: the matching users have other realm users", self.resource.pk)
            return None
        if len(users) > 1:
            logger.error("Multiple matching users for realm user %s", self.resource.pk)
            return None
        user = users[0]
        self.resource.user = user
        return user

    def save(self):
        self.resource = RealmUser(
            realm=self.realm,
            scim_external_id=self.validated_data.get("externalId"),
            scim_active=self.validated_data["active"],
            scim_updated_at=timezone.now(),
            username=self.validated_data["userName"],
            full_name=self.get_full_name(),
        )
        name = self.validated_data.get("name")
        if name:
            first_name = name.get("givenName")
            if first_name:
                self.resource.first_name = first_name
            last_name = name.get("familyName")
            if last_name:
                self.resource.last_name = last_name
        primary_email = ""
        emails = self.validated_data.get("emails") or []
        for email in emails:
            re_primary = email.get("primary", False)
            if re_primary or not primary_email:
                primary_email = email["value"]
            if re_primary:
                break
        self.resource.email = primary_email
        user = self.get_user_for_update()
        self.resource.save()
        for email in emails:
            RealmEmail.objects.create(
                user=self.resource,
                primary=email["primary"],
                type=email["type"],
                email=email["value"],
            )
        post_audit_event(self.request, self.resource, AuditEvent.Action.CREATED)

        # update the linked user
        if user:
            self.update_user(user)
        return self.resource

    def get_full_name(self):
        # RFC 7643: displayName is the label used to display the user. Entra ID derives name.formatted
        # from the given name and the surname by default, and Okta does not send it.
        name = self.validated_data.get("name") or {}
        return self.validated_data.get("displayName") or name.get("formatted") or ""

    def update(self):
        prev_value = self.resource.serialize_for_event()
        # the first link matches the values before the update
        user = self.get_user_for_update()
        realm_user_values = {"email": self.resource.email, "username": self.resource.username}

        # key attributes
        self.resource.username = self.validated_data["userName"]
        external_id = self.validated_data.get("externalId")
        if external_id or self.patch:
            self.resource.scim_external_id = external_id
        self.resource.scim_active = self.validated_data["active"]
        self.resource.scim_updated_at = timezone.now()

        # name
        self.resource.full_name = self.get_full_name()
        name = self.validated_data.get("name")
        if self.patch:
            name = name or {}
        if name is not None:
            self.resource.first_name = name.get("givenName") or ""
            self.resource.last_name = name.get("familyName") or ""

        # emails
        primary_email = ""
        existing_realm_emails = {re.email: re for re in self.resource.realmemail_set.all()}
        found_emails = []
        for email in self.validated_data.get("emails") or []:
            re_primary = email.get("primary", False)
            re_type = email["type"]
            re_email = email["value"]
            if re_primary or not primary_email:
                primary_email = re_email
            found_emails.append(re_email)
            try:
                realm_email = existing_realm_emails[re_email]
            except KeyError:
                RealmEmail.objects.create(
                    user=self.resource,
                    primary=re_primary,
                    type=re_type,
                    email=re_email,
                )
            else:
                realm_email_changed = False
                if realm_email.primary != re_primary:
                    realm_email_changed = True
                    realm_email.primary = re_primary
                if realm_email.type != re_type:
                    realm_email_changed = True
                    realm_email.type = re_type
                if realm_email_changed:
                    realm_email.save()
        self.resource.email = primary_email
        self.resource.save()
        self.resource.realmemail_set.exclude(email__in=found_emails).delete()
        # the event serializes the realm user after the commit: update_user can restore its email or username
        post_audit_event(self.request, self.resource, AuditEvent.Action.UPDATED, prev_value=prev_value)

        # update the linked user
        if user:
            self.update_user(user, realm_user_values)
        return self.resource

    def delete(self):
        prev_value = self.resource.serialize_for_event()
        # the deleted realm user keeps its link
        user = self.get_user_for_update()
        self.resource.scim_active = False
        self.resource.deleted_at = self.resource.scim_updated_at = timezone.now()
        self.resource.save()
        # an update: the realm user stays
        post_audit_event(self.request, self.resource, AuditEvent.Action.UPDATED, prev_value=prev_value)
        memberships_deleted = delete_memberships(self.request,
                                                 RealmUserGroupMembership.objects.filter(user=self.resource))
        if memberships_deleted:
            realm_group_members_updated.send_robust(self.__class__, realm=self.realm, request=self.request)
        if user:
            self.update_user(user)
