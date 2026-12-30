from functools import partial
import json
import threading
from unittest.mock import patch
from urllib.parse import urlencode
import uuid

from django.apps import apps
from django.contrib.auth.models import Group
from django.db import IntegrityError, connection, connections, transaction
from django.test import TestCase, TransactionTestCase, override_settings
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone
from django.utils.crypto import get_random_string
from rest_framework.request import Request

from accounts.models import APIToken, User
from tests.zentral_test_utils.login_case import LoginCase
from realms.events import SCIMRequestEvent
from realms.models import RealmAuthenticationSession, RealmGroup, RealmUser, RealmUserGroupMembership
from realms.scim import SCIMUser
from tests.mdm.utils import force_dep_enrollment_session
from zentral.contrib.inventory.models import MachineTag, MetaBusinessUnit, Tag
from zentral.contrib.mdm.inventory import update_realm_tags
from zentral.contrib.mdm.models import RealmGroupTagMapping
from zentral.core.events import event_cls_from_type
from zentral.core.events.base import AuditEvent
from .utils import force_realm, force_realm_group, force_realm_user, force_user


# the actions that the SCIM endpoints decided before provisionRealm
LEGACY_REALM_PERMS = tuple(
    f"realms.{operation}_{model}"
    for model in ("realmuser", "realmgroup")
    for operation in ("view", "add", "change", "delete")
)


class RealmViewsTestCase(TestCase, LoginCase):
    maxDiff = None

    @classmethod
    def setUpTestData(cls):
        # service account
        cls.service_account = User.objects.create(
            username=get_random_string(12),
            email="{}@zentral.com".format(get_random_string(12)),
            is_service_account=True
        )
        cls.group = Group.objects.create(name=get_random_string(12))
        cls.service_account.groups.set([cls.group])
        _, cls.api_token = APIToken.objects.create_for_user(user=cls.service_account)
        cls.realm = force_realm()
        cls.realm.scim_enabled = True
        cls.realm.save()

    # LoginCase implementation

    def _get_user(self):
        return self.user

    def _get_group(self):
        return self.group

    def _get_url_namespace(self):
        return "realms_public"

    # utility methods

    def set_provision_realm(self, realm=None):
        self.set_policy(
            "permit (\n"
            f'  principal is ServiceAccount in Role::"{self.group.pk}",\n'
            '  action == Realms::Action::"provisionRealm",\n'
            f'  resource == Realms::Realm::"{(realm or self.realm).pk}"\n'
            ");"
        )

    def serialize_datetime(self, value):
        return f"{value.isoformat(timespec='milliseconds')}Z"

    def _make_client_request(self, method, url, data=None, content_type="application/scim+json", include_token=True):
        kwargs = {"HTTP_ACCEPT": 'application/scim+json'}
        if data and method != "get":
            data = json.dumps(data)
            kwargs["content_type"] = content_type
        if include_token:
            kwargs["HTTP_AUTHORIZATION"] = f"Bearer {self.api_token}"
        return getattr(self.client, method)(url, data, **kwargs)

    def __getattr__(self, attr):
        if attr in ("get", "patch", "post", "put", "delete"):
            return partial(self._make_client_request, attr)
        raise AttributeError

    # Resource types

    def test_resource_types_unauthorized(self):
        response = self.get(reverse("realms_public:scim_resource_types", args=(self.realm.pk,)), include_token=False)
        self.assertEqual(response.status_code, 401)
        self.assertEqual(
            response.json(),
            {'detail': 'Authentication credentials were not provided.',
             'schemas': ['urn:ietf:params:scim:api:messages:2.0:Error'],
             'status': 401}
        )

    def test_resource_types_permission_denied(self):
        response = self.get(reverse("realms_public:scim_resource_types", args=(self.realm.pk,)))
        self.assertEqual(response.status_code, 403)
        self.assertEqual(
            response.json(),
            {'detail': 'You do not have permission to perform this action.',
             'schemas': ['urn:ietf:params:scim:api:messages:2.0:Error'],
             'status': 403}
        )

    def test_resource_types_unknown_realm_404(self):
        self.set_provision_realm()
        response = self.get(reverse("realms_public:scim_resource_types", args=(str(uuid.uuid4()),)))
        self.assertEqual(response.status_code, 404)
        self.assertEqual(
            response.json(),
            {'detail': 'Unknown Realm.',
             'schemas': ['urn:ietf:params:scim:api:messages:2.0:Error'],
             'status': 404}
        )

    def test_resource_types_no_scim_404(self):
        realm = force_realm()
        self.assertFalse(realm.scim_enabled)
        self.set_provision_realm()
        response = self.get(reverse("realms_public:scim_resource_types", args=(realm.pk,)))
        self.assertEqual(response.status_code, 404)
        self.assertEqual(
            response.json(),
            {'detail': 'SCIM not enabled on this Realm.',
             'schemas': ['urn:ietf:params:scim:api:messages:2.0:Error'],
             'status': 404}
        )

    def test_resource_types(self):
        self.set_provision_realm()
        response = self.get(reverse("realms_public:scim_resource_types", args=(self.realm.pk,)))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.json(),
            [{'description': 'User',
              'endpoint': f'/public/realms/{self.realm.pk}/scim/v2/Users',
              'id': 'User',
              'meta': {'location': f'https://zentral/public/realms/{self.realm.pk}/scim/v2'
                                   '/ResourceTypes/urn:ietf:params:scim:schemas:core:2.0:User',
                       'resourceType': 'ResourceType'},
              'name': 'User',
              'schema': 'urn:ietf:params:scim:schemas:core:2.0:User',
              'schemas': ['urn:ietf:params:scim:schemas:core:2.0:ResourceType']},
             {'description': 'Group',
              'endpoint': f'/public/realms/{self.realm.pk}/scim/v2/Groups',
              'id': 'Group',
              'meta': {'location': f'https://zentral/public/realms/{self.realm.pk}/scim/v2'
                                   '/ResourceTypes/urn:ietf:params:scim:schemas:core:2.0:Group',
                       'resourceType': 'ResourceType'},
              'name': 'Group',
              'schema': 'urn:ietf:params:scim:schemas:core:2.0:Group',
              'schemas': ['urn:ietf:params:scim:schemas:core:2.0:ResourceType']}]
        )

    # Resource type

    def test_user_resource_type_unauthorized(self):
        response = self.get(reverse("realms_public:scim_resource_type", args=(self.realm.pk, "User")),
                            include_token=False)
        self.assertEqual(response.status_code, 401)
        self.assertEqual(
            response.json(),
            {'detail': 'Authentication credentials were not provided.',
             'schemas': ['urn:ietf:params:scim:api:messages:2.0:Error'],
             'status': 401}
        )

    def test_group_resource_type_permission_denied(self):
        response = self.get(reverse("realms_public:scim_resource_type", args=(self.realm.pk, "Group")))
        self.assertEqual(response.status_code, 403)
        self.assertEqual(
            response.json(),
            {'detail': 'You do not have permission to perform this action.',
             'schemas': ['urn:ietf:params:scim:api:messages:2.0:Error'],
             'status': 403}
        )

    def test_user_resource_type_unknown_realm_404(self):
        self.set_provision_realm()
        response = self.get(reverse("realms_public:scim_resource_type", args=(str(uuid.uuid4()), "User")))
        self.assertEqual(response.status_code, 404)
        self.assertEqual(
            response.json(),
            {'detail': 'Unknown Realm.',
             'schemas': ['urn:ietf:params:scim:api:messages:2.0:Error'],
             'status': 404}
        )

    def test_group_resource_type_no_scim_404(self):
        realm = force_realm()
        self.assertFalse(realm.scim_enabled)
        self.set_provision_realm()
        response = self.get(reverse("realms_public:scim_resource_type", args=(realm.pk, "Group")))
        self.assertEqual(response.status_code, 404)
        self.assertEqual(
            response.json(),
            {'detail': 'SCIM not enabled on this Realm.',
             'schemas': ['urn:ietf:params:scim:api:messages:2.0:Error'],
             'status': 404}
        )

    def test_user_resource_type(self):
        self.set_provision_realm()
        response = self.get(reverse("realms_public:scim_resource_type", args=(self.realm.pk, "User")))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.json(),
            {'description': 'User',
             'endpoint': f'/public/realms/{self.realm.pk}/scim/v2/Users',
             'id': 'User',
             'meta': {'location': f'https://zentral/public/realms/{self.realm.pk}/scim/v2'
                                  '/ResourceTypes/urn:ietf:params:scim:schemas:core:2.0:User',
                      'resourceType': 'ResourceType'},
             'name': 'User',
             'schema': 'urn:ietf:params:scim:schemas:core:2.0:User',
             'schemas': ['urn:ietf:params:scim:schemas:core:2.0:ResourceType']}
        )

    def test_group_resource_type(self):
        self.set_provision_realm()
        response = self.get(reverse("realms_public:scim_resource_type", args=(self.realm.pk, "Group")))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.json(),
            {'description': 'Group',
             'endpoint': f'/public/realms/{self.realm.pk}/scim/v2/Groups',
             'id': 'Group',
             'meta': {'location': f'https://zentral/public/realms/{self.realm.pk}/scim/v2'
                                  '/ResourceTypes/urn:ietf:params:scim:schemas:core:2.0:Group',
                      'resourceType': 'ResourceType'},
             'name': 'Group',
             'schema': 'urn:ietf:params:scim:schemas:core:2.0:Group',
             'schemas': ['urn:ietf:params:scim:schemas:core:2.0:ResourceType']}
        )

    def test_unknown_resource_type(self):
        self.set_provision_realm()
        response = self.get(reverse("realms_public:scim_resource_type", args=(self.realm.pk, "Device")))
        self.assertEqual(response.status_code, 404)
        self.assertEqual(response.json()["detail"], "Unknown resource type.")

    # Schemas

    def test_schemas_unauthorized(self):
        response = self.get(reverse("realms_public:scim_schemas", args=(self.realm.pk,)), include_token=False)
        self.assertEqual(response.status_code, 401)
        self.assertEqual(
            response.json(),
            {'detail': 'Authentication credentials were not provided.',
             'schemas': ['urn:ietf:params:scim:api:messages:2.0:Error'],
             'status': 401}
        )

    def test_schemas_permission_denied(self):
        response = self.get(reverse("realms_public:scim_schemas", args=(self.realm.pk,)))
        self.assertEqual(response.status_code, 403)
        self.assertEqual(
            response.json(),
            {'detail': 'You do not have permission to perform this action.',
             'schemas': ['urn:ietf:params:scim:api:messages:2.0:Error'],
             'status': 403}
        )

    def test_schemas_no_scim_404(self):
        realm = force_realm()
        self.assertFalse(realm.scim_enabled)
        self.set_provision_realm()
        response = self.get(reverse("realms_public:scim_schemas", args=(realm.pk,)))
        self.assertEqual(response.status_code, 404)
        self.assertEqual(
            response.json(),
            {'detail': 'SCIM not enabled on this Realm.',
             'schemas': ['urn:ietf:params:scim:api:messages:2.0:Error'],
             'status': 404}
        )

    def test_schemas(self):
        self.set_provision_realm()
        response = self.get(reverse("realms_public:scim_schemas", args=(self.realm.pk,)))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.json(),
            {}
        )

    # SP config

    def test_sp_config_unauthorized(self):
        response = self.get(reverse("realms_public:scim_sp_config", args=(self.realm.pk,)), include_token=False)
        self.assertEqual(response.status_code, 401)
        self.assertEqual(
            response.json(),
            {'detail': 'Authentication credentials were not provided.',
             'schemas': ['urn:ietf:params:scim:api:messages:2.0:Error'],
             'status': 401}
        )

    def test_sp_config_permission_denied(self):
        response = self.get(reverse("realms_public:scim_sp_config", args=(self.realm.pk,)))
        self.assertEqual(response.status_code, 403)
        self.assertEqual(
            response.json(),
            {'detail': 'You do not have permission to perform this action.',
             'schemas': ['urn:ietf:params:scim:api:messages:2.0:Error'],
             'status': 403}
        )

    def test_sp_config_no_scim_404(self):
        realm = force_realm()
        self.assertFalse(realm.scim_enabled)
        self.set_provision_realm()
        response = self.get(reverse("realms_public:scim_sp_config", args=(realm.pk,)))
        self.assertEqual(response.status_code, 404)
        self.assertEqual(
            response.json(),
            {'detail': 'SCIM not enabled on this Realm.',
             'schemas': ['urn:ietf:params:scim:api:messages:2.0:Error'],
             'status': 404}
        )

    def test_sp_config_permission(self):
        self.set_provision_realm()
        response = self.get(reverse("realms_public:scim_sp_config", args=(self.realm.pk,)))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.json(),
            {'authenticationSchemes': [{'description': 'Authentication scheme using the OAuth2 Bearer Token Standard',
                                        'name': 'OAuth Bearer Token',
                                        'type': 'oauthbearertoken'}],
             'bulk': {'maxOperations': 0, 'maxPayloadSize': 0, 'supported': False},
             'changePassword': {'supported': False},
             'etag': {'supported': False},
             'filter': {'maxResults': 500, 'supported': True},
             'meta': {'location': f'https://zentral/public/realms/{self.realm.pk}/scim/v2/ServiceProviderConfig',
                      'resourceType': 'ServiceProviderConfig'},
             'patch': {'supported': True},
             'schemas': ['urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig'],
             'sort': {'supported': False}}
        )

    # get all users

    def test_users_get_unauthorized(self):
        response = self.get(reverse("realms_public:scim_users", args=(self.realm.pk,)), include_token=False)
        self.assertEqual(response.status_code, 401)
        self.assertEqual(
            response.json(),
            {'detail': 'Authentication credentials were not provided.',
             'schemas': ['urn:ietf:params:scim:api:messages:2.0:Error'],
             'status': 401}
        )

    def test_users_get_permission_denied(self):
        response = self.get(reverse("realms_public:scim_users", args=(self.realm.pk,)))
        self.assertEqual(response.status_code, 403)
        self.assertEqual(
            response.json(),
            {'detail': 'You do not have permission to perform this action.',
             'schemas': ['urn:ietf:params:scim:api:messages:2.0:Error'],
             'status': 403}
        )

    def test_users_get_no_scim_404(self):
        realm = force_realm()
        self.assertFalse(realm.scim_enabled)
        self.set_provision_realm()
        response = self.get(reverse("realms_public:scim_users", args=(realm.pk,)))
        self.assertEqual(response.status_code, 404)
        self.assertEqual(
            response.json(),
            {'detail': 'SCIM not enabled on this Realm.',
             'schemas': ['urn:ietf:params:scim:api:messages:2.0:Error'],
             'status': 404}
        )

    def test_users_get(self):
        force_realm_user()
        _, user = force_realm_user(realm=self.realm, email_count=1)
        email = user.realmemail_set.first()
        self.set_provision_realm()
        response = self.get(reverse("realms_public:scim_users", args=(self.realm.pk,)))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.json(),
            {'Resources': [
                {'active': True,
                 'displayName': f'{user.first_name} {user.last_name}',
                 'emails': [{'primary': True,
                             'type': 'work',
                             'value': email.email}],
                 'externalId': user.scim_external_id,
                 'groups': [],
                 'id': str(user.pk),
                 'meta': {'created': self.serialize_datetime(user.created_at),
                          'last_modified': self.serialize_datetime(user.updated_at),
                          'location': f'https://zentral/public/realms/{self.realm.pk}/scim/v2/Users/{user.pk}',
                          'resourceType': 'User'},
                 'name': {'familyName': user.last_name,
                          'formatted': f'{user.first_name} {user.last_name}',
                          'givenName': user.first_name},
                 'schemas': ['urn:ietf:params:scim:schemas:core:2.0:User'],
                 'userName': user.username}
             ],
             'itemsPerPage': 1,
             'schemas': ['urn:ietf:params:scim:api:messages:2.0:ListResponse'],
             'startIndex': 1,
             'totalResults': 1}
        )

    # filter users

    def test_users_unsupported_filter(self):
        self.set_provision_realm()
        response = self.get(reverse("realms_public:scim_users", args=(self.realm.pk,)),
                            {"filter": 'userName eq "yolo" and displayName eq "fomo"'})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(
            response.json(),
            {'detail': 'This filter is not supported.',
             'schemas': ['urn:ietf:params:scim:api:messages:2.0:Error'],
             'scimType': 'invalidFilter',
             'status': 400}
        )

    def test_users_username_filter(self):
        force_realm_user(realm=self.realm)
        _, user = force_realm_user(realm=self.realm, email_count=1)
        email = user.realmemail_set.first()
        self.set_provision_realm()
        response = self.get(reverse("realms_public:scim_users", args=(self.realm.pk,)),
                            {"filter": f'userName  eq   "{user.username}"'})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.json(),
            {'Resources': [
                {'active': True,
                 'displayName': f'{user.first_name} {user.last_name}',
                 'emails': [{'primary': True,
                             'type': 'work',
                             'value': email.email}],
                 'groups': [],
                 'externalId': user.scim_external_id,
                 'id': str(user.pk),
                 'meta': {'created': self.serialize_datetime(user.created_at),
                          'last_modified': self.serialize_datetime(user.updated_at),
                          'location': f'https://zentral/public/realms/{self.realm.pk}/scim/v2/Users/{user.pk}',
                          'resourceType': 'User'},
                 'name': {'familyName': user.last_name,
                          'formatted': f'{user.first_name} {user.last_name}',
                          'givenName': user.first_name},
                 'schemas': ['urn:ietf:params:scim:schemas:core:2.0:User'],
                 'userName': user.username}
             ],
             'itemsPerPage': 1,
             'schemas': ['urn:ietf:params:scim:api:messages:2.0:ListResponse'],
             'startIndex': 1,
             'totalResults': 1}
        )

    # create user

    def test_create_user_unauthorized(self):
        response = self.post(reverse("realms_public:scim_users", args=(self.realm.pk,)), {}, include_token=False)
        self.assertEqual(response.status_code, 401)
        self.assertEqual(
            response.json(),
            {'detail': 'Authentication credentials were not provided.',
             'schemas': ['urn:ietf:params:scim:api:messages:2.0:Error'],
             'status': 401}
        )

    def test_create_user_permission_denied(self):
        self.set_permissions(*LEGACY_REALM_PERMS)
        response = self.post(reverse("realms_public:scim_users", args=(self.realm.pk,)), {})
        self.assertEqual(response.status_code, 403)
        self.assertEqual(
            response.json(),
            {'detail': 'You do not have permission to perform this action.',
             'schemas': ['urn:ietf:params:scim:api:messages:2.0:Error'],
             'status': 403}
        )

    def test_create_user_external_id_exists(self):
        _, user = force_realm_user(realm=self.realm)
        self.set_provision_realm()
        first_name = get_random_string(12)
        last_name = get_random_string(12)
        username = get_random_string(12)
        email = f"{username}@zentral.com"
        external_id = user.scim_external_id
        response = self.post(
            reverse("realms_public:scim_users", args=(self.realm.pk,)),
            {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
             "userName": username,
             "name": {
                 "givenName": first_name,
                 "familyName": last_name,
             },
             "emails": [{
                 "primary": True,
                 "value": email,
                 "type": "work"
             }],
             "displayName": f"{first_name} {last_name}",
             "locale": "en-US",
             "externalId": external_id,
             "password": "1mz050nq",
             "active": True}
        )
        self.assertEqual(response.status_code, 409)
        self.assertEqual(
            response.json(),
            {'detail': 'A user with this externalId already exists.',
             'scimType': 'uniqueness',
             'schemas': ['urn:ietf:params:scim:api:messages:2.0:Error'],
             'status': 409}
        )

    def test_create_user_username_exists(self):
        _, user = force_realm_user(realm=self.realm)
        self.set_provision_realm()
        first_name = get_random_string(12)
        last_name = get_random_string(12)
        username = user.username
        email = f"{username}@zentral.com"
        external_id = get_random_string(12)
        response = self.post(
            reverse("realms_public:scim_users", args=(self.realm.pk,)),
            {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
             "userName": username,
             "name": {
                 "givenName": first_name,
                 "familyName": last_name,
             },
             "emails": [{
                 "primary": True,
                 "value": email,
                 "type": "work"
             }],
             "displayName": f"{first_name} {last_name}",
             "locale": "en-US",
             "externalId": external_id,
             "password": "1mz050nq",
             "active": True}
        )
        self.assertEqual(response.status_code, 409)
        self.assertEqual(
            response.json(),
            {'detail': 'A user with this userName already exists.',
             'scimType': 'uniqueness',
             'schemas': ['urn:ietf:params:scim:api:messages:2.0:Error'],
             'status': 409}
        )

    def test_create_user_invalid_input(self):
        self.set_provision_realm()
        response = self.post(
            reverse("realms_public:scim_users", args=(self.realm.pk,)),
            {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
             "userName": get_random_string(12),
             "emails": [{
                 "primary": True,
                 "type": "work"
             }],
             "locale": "en-US",
             "password": "1mz050nq",
             "active": True}
        )
        self.assertEqual(response.status_code, 400)
        self.assertEqual(
            response.json(),
            {'detail': 'Invalid input.',
             'schemas': ['urn:ietf:params:scim:api:messages:2.0:Error'],
             'status': 400,
             'scimType': 'invalidSyntax'}
        )

    def test_create_user_unsupported_schema(self):
        self.set_provision_realm()
        response = self.post(
            reverse("realms_public:scim_users", args=(self.realm.pk,)),
            {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:User",
                         "urn:ietf:params:scim:schemas:core:2.0:YOLO"],
             "userName": "un",
             "name": {
                 "givenName": "deux",
                 "familyName": "trois",
             },
             "emails": [{
                 "primary": True,
                 "value": "un@zentral.com",
                 "type": "work"
             }],
             "displayName": "deux trois",
             "locale": "en-US",
             "externalId": "4567890",
             "password": "1mz050nq",
             "active": True}
        )
        self.assertEqual(response.status_code, 400)
        self.assertEqual(
            response.json(),
            {'detail': 'Invalid input.',
             'schemas': ['urn:ietf:params:scim:api:messages:2.0:Error'],
             'status': 400,
             'scimType': 'invalidSyntax'}
        )

    def test_create_user(self):
        self.set_provision_realm()
        first_name = get_random_string(12)
        last_name = get_random_string(12)
        username = get_random_string(12)
        email = f"{username}@zentral.com"
        external_id = get_random_string(12)
        before = timezone.now()
        response = self.post(
            reverse("realms_public:scim_users", args=(self.realm.pk,)),
            {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:User",
                         "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"],
             "userName": username,
             "name": {
                 "givenName": first_name,
                 "familyName": last_name,
             },
             "emails": [{
                 "primary": True,
                 "value": email,
                 "type": "work"
             }],
             "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User": {
                 "costCenter": "Cost center",
                 "department": "Department",
                 "division": "Division",
                 "employeeNumber": "Employee number",
                 "manager": {"displayName": "Manager",
                             "$ref": "1234567890",
                             "value": "ManagerID"},
                 "organization": "Organization"
             },
             "displayName": f"{first_name} {last_name}",
             "locale": "en-US",
             "externalId": external_id,
             "password": "1mz050nq",
             "active": True}
        )
        self.assertEqual(response.status_code, 201)
        user = RealmUser.objects.get(realm=self.realm, username=username)
        email_qs = user.realmemail_set.all()
        self.assertEqual(email_qs.count(), 1)
        email = email_qs.first()
        self.assertEqual(
            response.json(),
            {'active': True,
             'displayName': f'{user.first_name} {user.last_name}',
             'emails': [{'primary': True,
                         'type': 'work',
                         'value': email.email}],
             'groups': [],
             'externalId': user.scim_external_id,
             'id': str(user.pk),
             'meta': {'created': self.serialize_datetime(user.created_at),
                      'last_modified': self.serialize_datetime(user.updated_at),
                      'location': f'https://zentral/public/realms/{self.realm.pk}/scim/v2/Users/{user.pk}',
                      'resourceType': 'User'},
             'name': {'familyName': user.last_name,
                      'formatted': f'{user.first_name} {user.last_name}',
                      'givenName': user.first_name},
             'schemas': ['urn:ietf:params:scim:schemas:core:2.0:User'],
             'userName': user.username}
        )
        self.assertEqual(user.email, email.email)
        self.assertEqual(user.full_name, f"{first_name} {last_name}")
        self.assertTrue(before < user.scim_updated_at <= user.updated_at)

    def test_create_user_no_display_name(self):
        self.set_provision_realm()
        first_name = get_random_string(12)
        last_name = get_random_string(12)
        username = get_random_string(12)
        email = f"{username}@zentral.com"
        external_id = get_random_string(12)
        response = self.post(
            reverse("realms_public:scim_users", args=(self.realm.pk,)),
            {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
             "userName": username,
             "name": {
                 "givenName": first_name,
                 "familyName": last_name,
             },
             "emails": [{
                 "primary": True,
                 "value": email,
                 "type": "work"
             }],
             "locale": "en-US",
             "externalId": external_id,
             "password": "1mz050nq",
             "active": True}
        )
        self.assertEqual(response.status_code, 201)
        user = RealmUser.objects.get(realm=self.realm, username=username)
        email_qs = user.realmemail_set.all()
        self.assertEqual(email_qs.count(), 1)
        email = email_qs.first()
        self.assertEqual(
            response.json(),
            {'active': True,
             'displayName': f'{user.first_name} {user.last_name}',
             'emails': [{'primary': True,
                         'type': 'work',
                         'value': email.email}],
             'groups': [],
             'externalId': user.scim_external_id,
             'id': str(user.pk),
             'meta': {'created': self.serialize_datetime(user.created_at),
                      'last_modified': self.serialize_datetime(user.updated_at),
                      'location': f'https://zentral/public/realms/{self.realm.pk}/scim/v2/Users/{user.pk}',
                      'resourceType': 'User'},
             'name': {'familyName': user.last_name,
                      'formatted': f'{user.first_name} {user.last_name}',
                      'givenName': user.first_name},
             'schemas': ['urn:ietf:params:scim:schemas:core:2.0:User'],
             'userName': user.username}
        )
        self.assertEqual(user.email, email.email)

    def test_create_user_no_update_user(self):
        self.set_provision_realm()
        first_name = get_random_string(12)
        last_name = get_random_string(12)
        username = get_random_string(12)
        email = f"{username}@zentral.com"
        external_id = get_random_string(12)
        user_to_update = force_user(username=username, email=email, active=False)
        user_to_update_first_name = user_to_update.first_name
        user_to_update_last_name = user_to_update.last_name
        self.assertFalse(user_to_update.is_active)
        self.assertFalse(self.realm.enabled_for_login)  # no updates
        response = self.post(
            reverse("realms_public:scim_users", args=(self.realm.pk,)),
            {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
             "userName": username,
             "name": {
                 "givenName": first_name,
                 "familyName": last_name,
             },
             "emails": [{
                 "primary": True,
                 "value": email,
                 "type": "work"
             }],
             "locale": "en-US",
             "externalId": external_id,
             "password": "1mz050nq",
             "active": True}
        )
        self.assertEqual(response.status_code, 201)
        user_to_update.refresh_from_db()
        self.assertEqual(user_to_update.first_name, user_to_update_first_name)
        self.assertEqual(user_to_update.last_name, user_to_update_last_name)
        self.assertFalse(user_to_update.is_active)

    def test_create_user_update_user(self):
        self.set_provision_realm()
        first_name = get_random_string(12)
        last_name = get_random_string(12)
        username = get_random_string(12)
        email = f"{username}@zentral.com"
        external_id = get_random_string(12)
        user_to_update = force_user(username=username, active=False, remote=True)
        self.assertFalse(user_to_update.is_active)
        unmanaged_user = force_user()
        unmanaged_user_first_name = unmanaged_user.first_name
        unmanaged_user_last_name = unmanaged_user.last_name
        self.realm.enabled_for_login = True  # update
        self.realm.save()
        response = self.post(
            reverse("realms_public:scim_users", args=(self.realm.pk,)),
            {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
             "userName": username,
             "name": {
                 "givenName": first_name,
                 "familyName": last_name,
             },
             "emails": [{
                 "primary": True,
                 "value": email,
                 "type": "work"
             }],
             "locale": "en-US",
             "externalId": external_id,
             "password": "1mz050nq",
             "active": True}
        )
        self.assertEqual(response.status_code, 201)
        user_to_update.refresh_from_db()
        self.assertEqual(user_to_update.username, username)
        self.assertEqual(user_to_update.email, email)
        self.assertEqual(user_to_update.first_name, first_name)
        self.assertEqual(user_to_update.last_name, last_name)
        self.assertTrue(user_to_update.is_active)
        unmanaged_user.refresh_from_db()
        self.assertEqual(unmanaged_user.first_name, unmanaged_user_first_name)
        self.assertEqual(unmanaged_user.last_name, unmanaged_user_last_name)

    def test_create_user_update_local_user(self):
        self.set_provision_realm()
        first_name = get_random_string(12)
        last_name = get_random_string(12)
        username = get_random_string(12)
        user_to_update = force_user(username=username, active=False)
        email = user_to_update.email
        self.realm.enabled_for_login = True  # update
        self.realm.save()
        response = self.post(
            reverse("realms_public:scim_users", args=(self.realm.pk,)),
            {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
             "userName": username,
             "name": {
                 "givenName": first_name,
                 "familyName": last_name,
             },
             "emails": [{
                 "primary": True,
                 "value": f"{get_random_string(12)}@zentral.com",
                 "type": "work"
             }],
             "active": True}
        )
        self.assertEqual(response.status_code, 201)
        user_to_update.refresh_from_db()
        self.assertEqual(user_to_update.username, username)
        self.assertEqual(user_to_update.email, email)
        self.assertEqual(user_to_update.first_name, first_name)
        self.assertEqual(user_to_update.last_name, last_name)
        # the IdP does not reactivate a local user
        self.assertFalse(user_to_update.is_active)

    # update user put

    def test_update_user_put_unauthorized(self):
        _, user = force_realm_user(realm=self.realm)
        response = self.put(reverse("realms_public:scim_user", args=(self.realm.pk, user.pk)), {}, include_token=False)
        self.assertEqual(response.status_code, 401)
        self.assertEqual(
            response.json(),
            {'detail': 'Authentication credentials were not provided.',
             'schemas': ['urn:ietf:params:scim:api:messages:2.0:Error'],
             'status': 401}
        )

    def test_update_user_put_permission_denied(self):
        _, user = force_realm_user(realm=self.realm)
        self.set_permissions(*LEGACY_REALM_PERMS)
        response = self.put(reverse("realms_public:scim_user", args=(self.realm.pk, user.pk)), {})
        self.assertEqual(response.status_code, 403)
        self.assertEqual(
            response.json(),
            {'detail': 'You do not have permission to perform this action.',
             'schemas': ['urn:ietf:params:scim:api:messages:2.0:Error'],
             'status': 403}
        )

    def test_update_user_put(self):
        _, user = force_realm_user(realm=self.realm)
        scim_updated_at = user.scim_updated_at
        self.assertIsNotNone(scim_updated_at)
        first_name = get_random_string(12)
        last_name = get_random_string(12)
        username = get_random_string(12)
        email = f"{username}@zentral.com"
        external_id = get_random_string(12)
        self.set_provision_realm()
        response = self.put(
            reverse("realms_public:scim_user", args=(self.realm.pk, user.pk)),
            {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
             "userName": username,
             "name": {
                 "givenName": first_name,
                 "familyName": last_name,
             },
             "emails": [{
                 "primary": True,
                 "value": email,
                 "type": "work"
             }],
             "displayName": f"{first_name} {last_name}",
             "locale": "en-US",
             "externalId": external_id,
             "password": "1mz050nq",
             "active": False}
        )
        self.assertEqual(response.status_code, 200)
        user.refresh_from_db()
        self.assertEqual(
            response.json(),
            {'active': False,
             'displayName': f'{first_name} {last_name}',
             'emails': [{'primary': True,
                         'type': 'work',
                         'value': email}],
             'groups': [],
             'externalId': external_id,
             'id': str(user.pk),
             'meta': {'created': self.serialize_datetime(user.created_at),
                      'last_modified': self.serialize_datetime(user.updated_at),
                      'location': f'https://zentral/public/realms/{self.realm.pk}/scim/v2/Users/{user.pk}',
                      'resourceType': 'User'},
             'name': {'familyName': last_name,
                      'formatted': f'{user.first_name} {user.last_name}',
                      'givenName': first_name},
             'schemas': ['urn:ietf:params:scim:schemas:core:2.0:User'],
             'userName': username}
        )
        self.assertEqual(user.email, email)
        self.assertTrue(scim_updated_at < user.scim_updated_at <= user.updated_at)

    def test_update_user_update_user(self):
        _, realm_user = force_realm_user(realm=self.realm)
        first_name = get_random_string(12)
        last_name = get_random_string(12)
        username = get_random_string(12)
        email = f"{username}@zentral.com"
        external_id = get_random_string(12)
        user_to_update = force_user(username=realm_user.username, active=True, remote=True)
        self.assertTrue(user_to_update.is_active)
        unmanaged_user = force_user()
        unmanaged_user_first_name = unmanaged_user.first_name
        unmanaged_user_last_name = unmanaged_user.last_name
        self.realm.enabled_for_login = True  # update
        self.realm.save()
        self.set_provision_realm()
        response = self.put(
            reverse("realms_public:scim_user", args=(self.realm.pk, realm_user.pk)),
            {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
             "userName": username,
             "name": {
                 "givenName": first_name,
                 "familyName": last_name,
             },
             "emails": [{
                 "primary": True,
                 "value": email,
                 "type": "work"
             }],
             "displayName": f"{first_name} {last_name}",
             "locale": "en-US",
             "externalId": external_id,
             "password": "1mz050nq",
             "active": False}
        )
        self.assertEqual(response.status_code, 200)
        user_to_update.refresh_from_db()
        self.assertEqual(user_to_update.username, username)
        self.assertEqual(user_to_update.email, email)
        self.assertEqual(user_to_update.first_name, first_name)
        self.assertEqual(user_to_update.last_name, last_name)
        self.assertFalse(user_to_update.is_active)
        unmanaged_user.refresh_from_db()
        self.assertEqual(unmanaged_user.first_name, unmanaged_user_first_name)
        self.assertEqual(unmanaged_user.last_name, unmanaged_user_last_name)

    def _put_update_user(self, realm_user, username, email, active, emails=None):
        self.realm.enabled_for_login = True  # update
        self.realm.save()
        self.set_provision_realm()
        return self.put(
            reverse("realms_public:scim_user", args=(self.realm.pk, realm_user.pk)),
            {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
             "userName": username,
             "name": {
                 "givenName": get_random_string(12),
                 "familyName": get_random_string(12),
             },
             "emails": [{
                 "primary": True,
                 "value": email,
                 "type": "work"
             }] if emails is None else emails,
             "active": active}
        )

    def test_update_user_update_local_user(self):
        _, realm_user = force_realm_user(realm=self.realm)
        user_to_update = force_user(email=realm_user.email, active=True)
        username = user_to_update.username
        response = self._put_update_user(realm_user, get_random_string(12),
                                         f"{get_random_string(12)}@zentral.com", False)
        self.assertEqual(response.status_code, 200)
        user_to_update.refresh_from_db()
        realm_user.refresh_from_db()
        # credentials of a local user, not updated
        self.assertEqual(user_to_update.username, username)
        self.assertNotEqual(user_to_update.email, realm_user.email)
        # updated
        self.assertEqual(user_to_update.first_name, realm_user.first_name)
        self.assertEqual(user_to_update.last_name, realm_user.last_name)
        self.assertFalse(user_to_update.is_active)

    def test_update_user_does_not_reactivate_local_user(self):
        _, realm_user = force_realm_user(realm=self.realm)
        user_to_update = force_user(email=realm_user.email, active=False)
        response = self._put_update_user(realm_user, realm_user.username, realm_user.email, True)
        self.assertEqual(response.status_code, 200)
        user_to_update.refresh_from_db()
        realm_user.refresh_from_db()
        self.assertTrue(realm_user.scim_active)
        self.assertEqual(user_to_update.first_name, realm_user.first_name)
        self.assertFalse(user_to_update.is_active)

    def test_update_user_reactivates_remote_user(self):
        _, realm_user = force_realm_user(realm=self.realm)
        user_to_update = force_user(email=realm_user.email, active=False, remote=True)
        response = self._put_update_user(realm_user, realm_user.username, realm_user.email, True)
        self.assertEqual(response.status_code, 200)
        user_to_update.refresh_from_db()
        self.assertTrue(user_to_update.is_active)

    def test_update_user_remote_user_email_conflict(self):
        _, realm_user = force_realm_user(realm=self.realm)
        user_to_update = force_user(username=realm_user.username, remote=True)
        email = user_to_update.email
        other_user = force_user()
        response = self._put_update_user(realm_user, realm_user.username, other_user.email, True)
        self.assertEqual(response.status_code, 409)
        self.assertEqual(
            response.json(),
            {'detail': 'A Zentral user with this email already exists.',
             'scimType': 'uniqueness',
             'schemas': ['urn:ietf:params:scim:api:messages:2.0:Error'],
             'status': 409}
        )
        user_to_update.refresh_from_db()
        self.assertEqual(user_to_update.email, email)
        realm_user.refresh_from_db()
        self.assertNotEqual(realm_user.email, other_user.email)

    def test_update_user_remote_user_username_conflict(self):
        _, realm_user = force_realm_user(realm=self.realm)
        user_to_update = force_user(email=realm_user.email, remote=True)
        username = user_to_update.username
        other_user = force_user()
        response = self._put_update_user(realm_user, other_user.username, realm_user.email, True)
        self.assertEqual(response.status_code, 409)
        self.assertEqual(
            response.json(),
            {'detail': 'A Zentral user with this userName already exists.',
             'scimType': 'uniqueness',
             'schemas': ['urn:ietf:params:scim:api:messages:2.0:Error'],
             'status': 409}
        )
        user_to_update.refresh_from_db()
        self.assertEqual(user_to_update.username, username)
        realm_user.refresh_from_db()
        self.assertNotEqual(realm_user.username, other_user.username)

    def test_update_user_remote_user_email_conflict_deactivation(self):
        _, realm_user = force_realm_user(realm=self.realm)
        realm_user_email = realm_user.email
        user_to_update = force_user(username=realm_user.username, remote=True)
        email = user_to_update.email
        other_user = force_user()
        new_username = get_random_string(12)
        with self.assertLogs("zentral.realms.scim", level="WARNING") as cm:
            response = self._put_update_user(realm_user, new_username, other_user.email, False)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(cm.output, [f"WARNING:zentral.realms.scim:User {user_to_update.pk} email "
                                     f"not updated with realm user {realm_user.pk}: conflict"])
        user_to_update.refresh_from_db()
        realm_user.refresh_from_db()
        self.assertFalse(user_to_update.is_active)
        self.assertEqual(user_to_update.email, email)
        self.assertEqual(user_to_update.username, new_username)
        self.assertEqual(user_to_update.first_name, realm_user.first_name)
        # the realm user keeps its email, so it still matches only the deactivated user
        self.assertEqual(realm_user.email, realm_user_email)
        other_user.refresh_from_db()
        self.assertTrue(other_user.is_active)
        # the IdP activates the user again, still with the conflicting email: the write is refused
        response = self._put_update_user(realm_user, new_username, other_user.email, True)
        self.assertEqual(response.status_code, 409)
        user_to_update.refresh_from_db()
        self.assertFalse(user_to_update.is_active)
        # the IdP activates the user again, with its own email: the write reaches the user
        response = self._put_update_user(realm_user, new_username, realm_user_email, True)
        self.assertEqual(response.status_code, 200)
        user_to_update.refresh_from_db()
        self.assertTrue(user_to_update.is_active)

    def test_update_user_remote_user_username_conflict_deactivation(self):
        _, realm_user = force_realm_user(realm=self.realm)
        realm_user_username = realm_user.username
        user_to_update = force_user(email=realm_user.email, remote=True)
        username = user_to_update.username
        other_user = force_user()
        with self.assertLogs("zentral.realms.scim", level="WARNING") as cm:
            response = self._put_update_user(realm_user, other_user.username, realm_user.email, False)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(cm.output, [f"WARNING:zentral.realms.scim:User {user_to_update.pk} username "
                                     f"not updated with realm user {realm_user.pk}: conflict"])
        user_to_update.refresh_from_db()
        self.assertFalse(user_to_update.is_active)
        self.assertEqual(user_to_update.username, username)
        realm_user.refresh_from_db()
        self.assertEqual(realm_user.username, realm_user_username)
        other_user.refresh_from_db()
        self.assertTrue(other_user.is_active)

    def test_update_user_remote_user_integrity_error(self):
        # another write gives the email to a user between the check and the save
        _, realm_user = force_realm_user(realm=self.realm)
        user_to_update = force_user(username=realm_user.username, remote=True)
        email = user_to_update.email
        with patch.object(User, "save", side_effect=IntegrityError("yolo")):
            response = self._put_update_user(realm_user, realm_user.username,
                                             f"{get_random_string(12)}@zentral.com", True)
        self.assertEqual(response.status_code, 409)
        self.assertEqual(
            response.json(),
            {'detail': 'A Zentral user with this email or userName already exists.',
             'scimType': 'uniqueness',
             'schemas': ['urn:ietf:params:scim:api:messages:2.0:Error'],
             'status': 409}
        )
        user_to_update.refresh_from_db()
        self.assertEqual(user_to_update.email, email)

    def test_update_user_remote_user_empty_email(self):
        _, realm_user = force_realm_user(realm=self.realm)
        user_to_update = force_user(username=realm_user.username, remote=True)
        email = user_to_update.email
        response = self._put_update_user(realm_user, realm_user.username, None, True, emails=[])
        self.assertEqual(response.status_code, 200)
        user_to_update.refresh_from_db()
        self.assertEqual(user_to_update.email, email)
        realm_user.refresh_from_db()
        self.assertEqual(realm_user.email, "")

    def test_update_user_superuser_not_updated(self):
        _, realm_user = force_realm_user(realm=self.realm)
        user_to_update = force_user(username=realm_user.username, active=True, superuser=True)
        username = user_to_update.username
        email = user_to_update.email
        first_name = user_to_update.first_name
        last_name = user_to_update.last_name
        with self.assertLogs("zentral.realms.scim", level="WARNING") as cm:
            response = self._put_update_user(realm_user, username, f"{get_random_string(12)}@zentral.com", False)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(cm.output, [f"WARNING:zentral.realms.scim:Superuser {user_to_update.pk} "
                                     f"not updated with realm user {realm_user.pk}"])
        user_to_update.refresh_from_db()
        self.assertTrue(user_to_update.is_superuser)
        self.assertTrue(user_to_update.is_active)
        self.assertEqual(user_to_update.username, username)
        self.assertEqual(user_to_update.email, email)
        self.assertEqual(user_to_update.first_name, first_name)
        self.assertEqual(user_to_update.last_name, last_name)

    def test_update_user_put_no_external_id(self):
        _, user = force_realm_user(realm=self.realm)
        external_id = user.scim_external_id
        self.assertIsNotNone(external_id)
        first_name = get_random_string(12)
        last_name = get_random_string(12)
        username = get_random_string(12)
        email = f"{username}@zentral.com"
        self.set_provision_realm()
        response = self.put(
            reverse("realms_public:scim_user", args=(self.realm.pk, user.pk)),
            {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
             "userName": username,
             "name": {
                 "givenName": first_name,
                 "familyName": last_name,
             },
             "emails": [{
                 "primary": True,
                 "value": email,
                 "type": "work"
             }],
             "displayName": f"{first_name} {last_name}",
             "locale": "en-US",
             "password": "1mz050nq",
             "active": False}
        )
        self.assertEqual(response.status_code, 200)
        user.refresh_from_db()
        self.assertEqual(
            response.json(),
            {'active': False,
             'displayName': f'{first_name} {last_name}',
             'emails': [{'primary': True,
                         'type': 'work',
                         'value': email}],
             'groups': [],
             'externalId': external_id,
             'id': str(user.pk),
             'meta': {'created': self.serialize_datetime(user.created_at),
                      'last_modified': self.serialize_datetime(user.updated_at),
                      'location': f'https://zentral/public/realms/{self.realm.pk}/scim/v2/Users/{user.pk}',
                      'resourceType': 'User'},
             'name': {'familyName': last_name,
                      'formatted': f'{user.first_name} {user.last_name}',
                      'givenName': first_name},
             'schemas': ['urn:ietf:params:scim:schemas:core:2.0:User'],
             'userName': username}
        )
        self.assertEqual(user.email, email)

    def test_update_user_put_external_id_null(self):
        _, user = force_realm_user(realm=self.realm)
        external_id = user.scim_external_id
        self.assertIsNotNone(external_id)
        first_name = get_random_string(12)
        last_name = get_random_string(12)
        username = get_random_string(12)
        email = f"{username}@zentral.com"
        self.set_provision_realm()
        response = self.put(
            reverse("realms_public:scim_user", args=(self.realm.pk, user.pk)),
            {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
             "userName": username,
             "name": {
                 "givenName": first_name,
                 "familyName": last_name,
             },
             "emails": [{
                 "primary": True,
                 "value": email,
                 "type": "work"
             }],
             "displayName": f"{first_name} {last_name}",
             "locale": "en-US",
             "password": "1mz050nq",
             "externalId": None,
             "active": False}
        )
        self.assertEqual(response.status_code, 200)
        user.refresh_from_db()
        self.assertEqual(
            response.json(),
            {'active': False,
             'displayName': f'{first_name} {last_name}',
             'emails': [{'primary': True,
                         'type': 'work',
                         'value': email}],
             'groups': [],
             'externalId': external_id,
             'id': str(user.pk),
             'meta': {'created': self.serialize_datetime(user.created_at),
                      'last_modified': self.serialize_datetime(user.updated_at),
                      'location': f'https://zentral/public/realms/{self.realm.pk}/scim/v2/Users/{user.pk}',
                      'resourceType': 'User'},
             'name': {'familyName': last_name,
                      'formatted': f'{user.first_name} {user.last_name}',
                      'givenName': first_name},
             'schemas': ['urn:ietf:params:scim:schemas:core:2.0:User'],
             'userName': username}
        )
        self.assertEqual(user.email, email)

    # get user by pk

    def test_user_get_unauthorized(self):
        _, user = force_realm_user(realm=self.realm)
        response = self.get(reverse("realms_public:scim_user", args=(self.realm.pk, user.pk)), include_token=False)
        self.assertEqual(response.status_code, 401)
        self.assertEqual(
            response.json(),
            {'detail': 'Authentication credentials were not provided.',
             'schemas': ['urn:ietf:params:scim:api:messages:2.0:Error'],
             'status': 401}
        )

    def test_user_get_permission_denied(self):
        _, user = force_realm_user(realm=self.realm)
        response = self.get(reverse("realms_public:scim_user", args=(self.realm.pk, user.pk)))
        self.assertEqual(response.status_code, 403)
        self.assertEqual(
            response.json(),
            {'detail': 'You do not have permission to perform this action.',
             'schemas': ['urn:ietf:params:scim:api:messages:2.0:Error'],
             'status': 403}
        )

    def test_user_get_no_scim_404(self):
        realm, user = force_realm_user()
        self.assertFalse(realm.scim_enabled)
        self.set_provision_realm()
        response = self.get(reverse("realms_public:scim_user", args=(realm.pk, user.pk)))
        self.assertEqual(response.status_code, 404)
        self.assertEqual(
            response.json(),
            {'detail': 'SCIM not enabled on this Realm.',
             'schemas': ['urn:ietf:params:scim:api:messages:2.0:Error'],
             'status': 404}
        )

    def test_user_get_not_found_404(self):
        self.set_provision_realm()
        response = self.get(reverse("realms_public:scim_user", args=(self.realm.pk, str(uuid.uuid4()))))
        self.assertEqual(response.status_code, 404)
        self.assertEqual(
            response.json(),
            {'detail': 'User not found.',
             'schemas': ['urn:ietf:params:scim:api:messages:2.0:Error'],
             'status': 404}
        )

    def test_user_get(self):
        _, user = force_realm_user(realm=self.realm, email_count=1)
        email = user.realmemail_set.first()
        self.set_provision_realm()
        response = self.get(reverse("realms_public:scim_user", args=(self.realm.pk, user.pk)))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.json(),
            {'active': True,
             'displayName': f'{user.first_name} {user.last_name}',
             'emails': [{'primary': True,
                         'type': 'work',
                         'value': email.email}],
             'groups': [],
             'externalId': user.scim_external_id,
             'id': str(user.pk),
             'meta': {'created': self.serialize_datetime(user.created_at),
                      'last_modified': self.serialize_datetime(user.updated_at),
                      'location': f'https://zentral/public/realms/{self.realm.pk}/scim/v2/Users/{user.pk}',
                      'resourceType': 'User'},
             'name': {'familyName': user.last_name,
                      'formatted': f'{user.first_name} {user.last_name}',
                      'givenName': user.first_name},
             'schemas': ['urn:ietf:params:scim:schemas:core:2.0:User'],
             'userName': user.username}
        )

    def test_user_get_nested_groups(self):
        root_group = force_realm_group(realm=self.realm)
        group = force_realm_group(realm=self.realm, parent=root_group)
        _, user = force_realm_user(realm=self.realm, group=group)
        self.set_provision_realm()
        response = self.get(reverse("realms_public:scim_user", args=(self.realm.pk, user.pk)))
        self.assertEqual(response.status_code, 200)
        response_json = response.json()
        response_json["groups"].sort(key=lambda d: d["value"])
        expected_response = {
            'active': True,
            'displayName': f'{user.first_name} {user.last_name}',
            'emails': [],
            'groups': [
                {"value": str(root_group.pk),
                 "type": "indirect",
                 "$ref": f"https://zentral/public/realms/{self.realm.pk}/scim/v2/Groups/{root_group.pk}",
                 "display": root_group.display_name},
                {"value": str(group.pk),
                 "type": "direct",
                 "$ref": f"https://zentral/public/realms/{self.realm.pk}/scim/v2/Groups/{group.pk}",
                 "display": group.display_name}
            ],
            'externalId': user.scim_external_id,
            'id': str(user.pk),
            'meta': {'created': self.serialize_datetime(user.created_at),
                     'last_modified': self.serialize_datetime(user.updated_at),
                     'location': f'https://zentral/public/realms/{self.realm.pk}/scim/v2/Users/{user.pk}',
                     'resourceType': 'User'},
            'name': {'familyName': user.last_name,
                     'formatted': f'{user.first_name} {user.last_name}',
                     'givenName': user.first_name},
            'schemas': ['urn:ietf:params:scim:schemas:core:2.0:User'],
            'userName': user.username
        }
        expected_response["groups"].sort(key=lambda d: d["value"])
        self.assertEqual(response_json, expected_response)

    # delete user

    def _delete_user(self, realm_user):
        self.realm.enabled_for_login = True
        self.realm.save()
        self.set_provision_realm()
        return self.delete(reverse("realms_public:scim_user", args=(self.realm.pk, realm_user.pk)))

    def _user_data(self, username=None, external_id=None):
        username = username or get_random_string(12)
        return {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
                "externalId": external_id or get_random_string(12),
                "userName": username,
                "name": {"givenName": get_random_string(12), "familyName": get_random_string(12)},
                "emails": [{"primary": True, "type": "work", "value": f"{username}@zentral.com"}],
                "active": True}

    def test_user_delete_unauthorized(self):
        _, realm_user = force_realm_user(realm=self.realm)
        response = self.delete(reverse("realms_public:scim_user", args=(self.realm.pk, realm_user.pk)),
                               include_token=False)
        self.assertEqual(response.status_code, 401)

    def test_user_delete_permission_denied(self):
        _, realm_user = force_realm_user(realm=self.realm)
        self.set_permissions(*LEGACY_REALM_PERMS)
        response = self.delete(reverse("realms_public:scim_user", args=(self.realm.pk, realm_user.pk)))
        self.assertEqual(response.status_code, 403)
        realm_user.refresh_from_db()
        self.assertIsNone(realm_user.deleted_at)

    def test_user_delete_not_found(self):
        self.set_provision_realm()
        response = self.delete(reverse("realms_public:scim_user", args=(self.realm.pk, uuid.uuid4())))
        self.assertEqual(response.status_code, 404)

    @patch("zentral.contrib.mdm.inventory.update_realm_tags")
    def test_user_delete(self, update_realm_tags):
        group = force_realm_group(realm=self.realm)
        _, realm_user = force_realm_user(realm=self.realm, group=group, email_count=1)
        external_id = realm_user.scim_external_id
        scim_updated_at = realm_user.scim_updated_at
        user_to_update = force_user(username=realm_user.username, active=True, remote=True)
        ras = RealmAuthenticationSession.objects.create(realm=self.realm, user=realm_user,
                                                        callback="realms.utils.test_callback")
        response = self._delete_user(realm_user)
        self.assertEqual(response.status_code, 204)
        realm_user.refresh_from_db()
        self.assertFalse(realm_user.scim_active)
        self.assertEqual(realm_user.scim_external_id, external_id)
        self.assertEqual(realm_user.deleted_at, realm_user.scim_updated_at)
        self.assertTrue(scim_updated_at < realm_user.deleted_at)
        self.assertEqual(realm_user.groups.count(), 0)
        self.assertEqual(len(update_realm_tags.call_args_list), 1)
        self.assertEqual(update_realm_tags.call_args_list[0].args[0], self.realm)
        user_to_update.refresh_from_db()
        self.assertFalse(user_to_update.is_active)
        ras.refresh_from_db()
        self.assertEqual(ras.user, realm_user)
        # gone from the SCIM API
        user_url = reverse("realms_public:scim_user", args=(self.realm.pk, realm_user.pk))
        self.assertEqual(self.get(user_url).status_code, 404)
        self.assertEqual(self.put(user_url, self._user_data(username=realm_user.username)).status_code, 404)
        self.assertEqual(self.delete(user_url).status_code, 404)
        response = self.get(reverse("realms_public:scim_users", args=(self.realm.pk,)),
                            {"filter": f'userName eq "{realm_user.username}"'})
        self.assertEqual(response.json()["totalResults"], 0)
        realm_user.refresh_from_db()
        self.assertIsNotNone(realm_user.deleted_at)

    @patch("zentral.contrib.mdm.inventory.update_realm_tags")
    def test_user_delete_local_user(self, update_realm_tags):
        _, realm_user = force_realm_user(realm=self.realm)
        user_to_update = force_user(email=realm_user.email, active=True)
        response = self._delete_user(realm_user)
        self.assertEqual(response.status_code, 204)
        user_to_update.refresh_from_db()
        self.assertFalse(user_to_update.is_active)
        update_realm_tags.assert_not_called()

    def test_user_delete_superuser_untouched(self):
        _, realm_user = force_realm_user(realm=self.realm)
        superuser = force_user(email=realm_user.email, active=True, superuser=True)
        with self.assertLogs("zentral.realms.scim", "WARNING"):
            response = self._delete_user(realm_user)
        self.assertEqual(response.status_code, 204)
        superuser.refresh_from_db()
        self.assertTrue(superuser.is_active)

    def test_create_user_after_delete(self):
        _, deleted_realm_user = force_realm_user(realm=self.realm)
        self.assertEqual(self._delete_user(deleted_realm_user).status_code, 204)
        data = self._user_data(username=deleted_realm_user.username, external_id=deleted_realm_user.scim_external_id)
        response = self.post(reverse("realms_public:scim_users", args=(self.realm.pk,)), data)
        self.assertEqual(response.status_code, 201)
        realm_user = RealmUser.objects.get(pk=response.json()["id"])
        self.assertNotEqual(realm_user, deleted_realm_user)
        self.assertIsNone(realm_user.deleted_at)
        self.assertEqual(realm_user.username, deleted_realm_user.username)
        self.assertEqual(realm_user.scim_external_id, deleted_realm_user.scim_external_id)
        deleted_realm_user.refresh_from_db()
        self.assertIsNotNone(deleted_realm_user.deleted_at)
        # the SCIM API finds the new realm user only
        response = self.get(reverse("realms_public:scim_users", args=(self.realm.pk,)),
                            {"filter": f'userName eq "{realm_user.username}"'})
        self.assertEqual(response.json()["totalResults"], 1)
        self.assertEqual(response.json()["Resources"][0]["id"], str(realm_user.pk))

    def test_update_user_put_username_and_external_id_of_deleted_user(self):
        _, deleted_realm_user = force_realm_user(realm=self.realm)
        self.assertEqual(self._delete_user(deleted_realm_user).status_code, 204)
        _, realm_user = force_realm_user(realm=self.realm)
        response = self.put(reverse("realms_public:scim_user", args=(self.realm.pk, realm_user.pk)),
                            self._user_data(username=deleted_realm_user.username,
                                            external_id=deleted_realm_user.scim_external_id))
        self.assertEqual(response.status_code, 200)
        realm_user.refresh_from_db()
        self.assertEqual(realm_user.username, deleted_realm_user.username)
        self.assertEqual(realm_user.scim_external_id, deleted_realm_user.scim_external_id)

    @patch("zentral.contrib.mdm.inventory.update_realm_tags")
    def test_update_group_put_deleted_user_not_added(self, update_realm_tags):
        _, deleted_realm_user = force_realm_user(realm=self.realm)
        self.assertEqual(self._delete_user(deleted_realm_user).status_code, 204)
        group = force_realm_group(realm=self.realm)
        response = self.put(
            reverse("realms_public:scim_group", args=(self.realm.pk, group.pk)),
            {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
             "displayName": group.display_name,
             "members": [{"value": str(deleted_realm_user.pk)}]}
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["members"], [])
        self.assertEqual(group.realmuser_set.count(), 0)
        update_realm_tags.assert_not_called()

    @patch("zentral.core.queues.backends.kombu.EventQueues.post_event")
    def test_user_delete_removes_mdm_realm_group_tags(self, post_event):
        group = force_realm_group(realm=self.realm)
        tag = Tag.objects.create(name=get_random_string(12))
        RealmGroupTagMapping.objects.create(realm_group=group, tag=tag)
        _, deleted_realm_user = force_realm_user(realm=self.realm, group=group)
        mbu = MetaBusinessUnit.objects.create(name=get_random_string(12))
        mbu.create_enrollment_business_unit()
        session, _, serial_number = force_dep_enrollment_session(
            mbu, authenticated=True, completed=True, realm_user=True
        )
        session.realm_user = deleted_realm_user
        session.save()
        update_realm_tags(self.realm, None)
        mt_qs = MachineTag.objects.filter(serial_number=serial_number, tag=tag)
        self.assertTrue(mt_qs.exists())
        # the IdP deletes the user
        with self.captureOnCommitCallbacks(execute=True):
            self.assertEqual(self._delete_user(deleted_realm_user).status_code, 204)
        self.assertFalse(mt_qs.exists())
        session.refresh_from_db()
        self.assertEqual(session.realm_user, deleted_realm_user)
        # the IdP creates a user with the same username, and adds it to the group
        response = self.post(reverse("realms_public:scim_users", args=(self.realm.pk,)),
                             self._user_data(username=deleted_realm_user.username))
        self.assertEqual(response.status_code, 201)
        realm_user_pk = response.json()["id"]
        with self.captureOnCommitCallbacks(execute=True):
            response = self.put(
                reverse("realms_public:scim_group", args=(self.realm.pk, group.pk)),
                {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
                 "displayName": group.display_name,
                 "members": [{"value": realm_user_pk}]}
            )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["members"][0]["value"], realm_user_pk)
        # the device of the deleted user does not get the tag
        self.assertFalse(mt_qs.exists())

    # get all groups

    def test_groups_get_unauthorized(self):
        response = self.get(reverse("realms_public:scim_groups", args=(self.realm.pk,)), include_token=False)
        self.assertEqual(response.status_code, 401)
        self.assertEqual(
            response.json(),
            {'detail': 'Authentication credentials were not provided.',
             'schemas': ['urn:ietf:params:scim:api:messages:2.0:Error'],
             'status': 401}
        )

    def test_groups_get_permission_denied(self):
        self.set_permissions(*LEGACY_REALM_PERMS)
        response = self.get(reverse("realms_public:scim_groups", args=(self.realm.pk,)))
        self.assertEqual(response.status_code, 403)
        self.assertEqual(
            response.json(),
            {'detail': 'You do not have permission to perform this action.',
             'schemas': ['urn:ietf:params:scim:api:messages:2.0:Error'],
             'status': 403}
        )

    def test_groups_get_no_scim_404(self):
        realm = force_realm()
        self.assertFalse(realm.scim_enabled)
        self.set_provision_realm()
        response = self.get(reverse("realms_public:scim_groups", args=(realm.pk,)))
        self.assertEqual(response.status_code, 404)
        self.assertEqual(
            response.json(),
            {'detail': 'SCIM not enabled on this Realm.',
             'schemas': ['urn:ietf:params:scim:api:messages:2.0:Error'],
             'status': 404}
        )

    def test_groups_get(self):
        force_realm_group()
        group = force_realm_group(realm=self.realm)
        self.set_provision_realm()
        response = self.get(reverse("realms_public:scim_groups", args=(self.realm.pk,)))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.json(),
            {'Resources': [
                {'displayName': group.display_name,
                 'members': [],
                 'externalId': group.scim_external_id,
                 'id': str(group.pk),
                 'meta': {'created': self.serialize_datetime(group.created_at),
                          'last_modified': self.serialize_datetime(group.updated_at),
                          'location': f'https://zentral/public/realms/{self.realm.pk}/scim/v2/Groups/{group.pk}',
                          'resourceType': 'Group'},
                 'schemas': ['urn:ietf:params:scim:schemas:core:2.0:Group']}
             ],
             'itemsPerPage': 1,
             'schemas': ['urn:ietf:params:scim:api:messages:2.0:ListResponse'],
             'startIndex': 1,
             'totalResults': 1}
        )

    # filter groups

    def test_groups_unsupported_filter(self):
        self.set_provision_realm()
        response = self.get(reverse("realms_public:scim_groups", args=(self.realm.pk,)),
                            {"filter": 'displayName co "yolo"'})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(
            response.json(),
            {'detail': 'This filter is not supported.',
             'schemas': ['urn:ietf:params:scim:api:messages:2.0:Error'],
             'scimType': 'invalidFilter',
             'status': 400}
        )

    def test_groups_displayname_filter(self):
        force_realm_group(realm=self.realm)
        group = force_realm_group(realm=self.realm)
        self.set_provision_realm()
        response = self.get(reverse("realms_public:scim_groups", args=(self.realm.pk,)),
                            {"filter": f'displayName eq "{group.display_name}"'})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.json(),
            {'Resources': [
                {'displayName': group.display_name,
                 'members': [],
                 'externalId': group.scim_external_id,
                 'id': str(group.pk),
                 'meta': {'created': self.serialize_datetime(group.created_at),
                          'last_modified': self.serialize_datetime(group.updated_at),
                          'location': f'https://zentral/public/realms/{self.realm.pk}/scim/v2/Groups/{group.pk}',
                          'resourceType': 'Group'},
                 'schemas': ['urn:ietf:params:scim:schemas:core:2.0:Group']}
             ],
             'itemsPerPage': 1,
             'schemas': ['urn:ietf:params:scim:api:messages:2.0:ListResponse'],
             'startIndex': 1,
             'totalResults': 1}
        )

    # create group

    def test_create_group_unauthorized(self):
        response = self.post(reverse("realms_public:scim_groups", args=(self.realm.pk,)), {}, include_token=False)
        self.assertEqual(response.status_code, 401)
        self.assertEqual(
            response.json(),
            {'detail': 'Authentication credentials were not provided.',
             'schemas': ['urn:ietf:params:scim:api:messages:2.0:Error'],
             'status': 401}
        )

    def test_create_group_permission_denied(self):
        self.set_permissions(*LEGACY_REALM_PERMS)
        response = self.post(reverse("realms_public:scim_groups", args=(self.realm.pk,)), {})
        self.assertEqual(response.status_code, 403)
        self.assertEqual(
            response.json(),
            {'detail': 'You do not have permission to perform this action.',
             'schemas': ['urn:ietf:params:scim:api:messages:2.0:Error'],
             'status': 403}
        )

    def test_create_group_external_id_exists(self):
        group = force_realm_group(realm=self.realm)
        self.set_provision_realm()
        display_name = get_random_string(12)
        external_id = group.scim_external_id
        response = self.post(
            reverse("realms_public:scim_groups", args=(self.realm.pk,)),
            {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
             "displayName": display_name,
             "externalId": external_id},
        )
        self.assertEqual(response.status_code, 409)
        self.assertEqual(
            response.json(),
            {'detail': 'A group with this externalId already exists.',
             'scimType': 'uniqueness',
             'schemas': ['urn:ietf:params:scim:api:messages:2.0:Error'],
             'status': 409}
        )

    def test_create_group_display_name_exists(self):
        group = force_realm_group(realm=self.realm)
        self.set_provision_realm()
        display_name = group.display_name
        external_id = get_random_string(12)
        response = self.post(
            reverse("realms_public:scim_groups", args=(self.realm.pk,)),
            {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
             "displayName": display_name,
             "externalId": external_id}
        )
        self.assertEqual(response.status_code, 409)
        self.assertEqual(
            response.json(),
            {'detail': 'A group with this displayName already exists.',
             'scimType': 'uniqueness',
             'schemas': ['urn:ietf:params:scim:api:messages:2.0:Error'],
             'status': 409}
        )

    @patch("zentral.contrib.mdm.inventory.update_realm_tags")
    def test_create_group(self, update_realm_tags):
        self.set_provision_realm()
        display_name = get_random_string(12)
        external_id = get_random_string(12)
        response = self.post(
            reverse("realms_public:scim_groups", args=(self.realm.pk,)),
            {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
             "displayName": display_name,
             "externalId": external_id}
        )
        self.assertEqual(response.status_code, 201)
        group = RealmGroup.objects.get(realm=self.realm, display_name=display_name)
        self.assertEqual(
            response.json(),
            {'displayName': display_name,
             'members': [],
             'externalId': group.scim_external_id,
             'id': str(group.pk),
             'meta': {'created': self.serialize_datetime(group.created_at),
                      'last_modified': self.serialize_datetime(group.updated_at),
                      'location': f'https://zentral/public/realms/{self.realm.pk}/scim/v2/Groups/{group.pk}',
                      'resourceType': 'Group'},
             'schemas': ['urn:ietf:params:scim:schemas:core:2.0:Group']}
        )
        self.assertTrue(group.scim_managed is True)
        update_realm_tags.assert_not_called()

    @patch("zentral.contrib.mdm.inventory.update_realm_tags")
    def test_create_group_with_members(self, update_realm_tags):
        _, user = force_realm_user(realm=self.realm)
        group = force_realm_group(realm=self.realm)
        display_name = get_random_string(12)
        external_id = get_random_string(12)
        self.set_provision_realm()
        response = self.post(
            reverse("realms_public:scim_groups", args=(self.realm.pk,)),
            {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
             "displayName": display_name,
             "externalId": external_id,
             "members": [{"value": str(user.pk)}, {"value": str(group.pk)}]}
        )
        self.assertEqual(response.status_code, 201)
        created_group = RealmGroup.objects.get(realm=self.realm, display_name=display_name)
        self.assertEqual(
            response.json(),
            {'displayName': display_name,
             'members': [
                 {"value": str(group.pk),
                  "$ref": f"https://zentral/public/realms/{self.realm.pk}/scim/v2/Groups/{group.pk}",
                  "type": "Group"},
                 {"value": str(user.pk),
                  "$ref": f"https://zentral/public/realms/{self.realm.pk}/scim/v2/Users/{user.pk}",
                  "type": "User"},
             ],
             'externalId': external_id,
             'id': str(created_group.pk),
             'meta': {'created': self.serialize_datetime(created_group.created_at),
                      'last_modified': self.serialize_datetime(created_group.updated_at),
                      'location': f'https://zentral/public/realms/{self.realm.pk}/scim/v2/Groups/{created_group.pk}',
                      'resourceType': 'Group'},
             'schemas': ['urn:ietf:params:scim:schemas:core:2.0:Group']}
        )
        self.assertTrue(created_group.scim_managed is True)
        self.assertEqual(len(update_realm_tags.call_args_list), 1)
        args = update_realm_tags.call_args_list[0].args
        self.assertEqual(len(args), 2)
        self.assertEqual(args[0], self.realm)
        self.assertIsInstance(args[1], Request)

    # update group put

    def test_update_group_put_unauthorized(self):
        group = force_realm_group(realm=self.realm)
        response = self.put(reverse("realms_public:scim_group", args=(self.realm.pk, group.pk)),
                            {}, include_token=False)
        self.assertEqual(response.status_code, 401)
        self.assertEqual(
            response.json(),
            {'detail': 'Authentication credentials were not provided.',
             'schemas': ['urn:ietf:params:scim:api:messages:2.0:Error'],
             'status': 401}
        )

    def test_update_group_put_permission_denied(self):
        group = force_realm_group(realm=self.realm)
        self.set_permissions(*LEGACY_REALM_PERMS)
        response = self.put(reverse("realms_public:scim_group", args=(self.realm.pk, group.pk)), {})
        self.assertEqual(response.status_code, 403)
        self.assertEqual(
            response.json(),
            {'detail': 'You do not have permission to perform this action.',
             'schemas': ['urn:ietf:params:scim:api:messages:2.0:Error'],
             'status': 403}
        )

    @patch("zentral.contrib.mdm.inventory.update_realm_tags")
    def test_update_group_put(self, update_realm_tags):
        group = force_realm_group(realm=self.realm)
        group.scim_managed = False  # force False
        group.save()
        display_name = get_random_string(12)
        self.set_provision_realm()
        response = self.put(
            reverse("realms_public:scim_group", args=(self.realm.pk, group.pk)),
            {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
             "displayName": display_name,
             "externalId": group.scim_external_id,
             "members": []}
        )
        self.assertEqual(response.status_code, 200)
        group.refresh_from_db()
        self.assertEqual(
            response.json(),
            {'displayName': display_name,
             'members': [],
             'externalId': group.scim_external_id,
             'id': str(group.pk),
             'meta': {'created': self.serialize_datetime(group.created_at),
                      'last_modified': self.serialize_datetime(group.updated_at),
                      'location': f'https://zentral/public/realms/{self.realm.pk}/scim/v2/Groups/{group.pk}',
                      'resourceType': 'Group'},
             'schemas': ['urn:ietf:params:scim:schemas:core:2.0:Group']}
        )
        self.assertTrue(group.scim_managed is True)
        update_realm_tags.assert_not_called()

    def test_update_group_put_no_external_id(self):
        group = force_realm_group(realm=self.realm)
        group.scim_managed = False  # force False
        group.save()
        external_id = group.scim_external_id
        self.assertIsNotNone(external_id)
        display_name = get_random_string(12)
        self.set_provision_realm()
        response = self.put(
            reverse("realms_public:scim_group", args=(self.realm.pk, group.pk)),
            {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
             "displayName": display_name,
             "members": []}
        )
        self.assertEqual(response.status_code, 200)
        group.refresh_from_db()
        self.assertEqual(
            response.json(),
            {'displayName': display_name,
             'members': [],
             'externalId': external_id,
             'id': str(group.pk),
             'meta': {'created': self.serialize_datetime(group.created_at),
                      'last_modified': self.serialize_datetime(group.updated_at),
                      'location': f'https://zentral/public/realms/{self.realm.pk}/scim/v2/Groups/{group.pk}',
                      'resourceType': 'Group'},
             'schemas': ['urn:ietf:params:scim:schemas:core:2.0:Group']}
        )
        self.assertTrue(group.scim_managed is True)

    def test_update_group_put_external_id_null(self):
        group = force_realm_group(realm=self.realm)
        group.scim_managed = False  # force False
        group.save()
        external_id = group.scim_external_id
        self.assertIsNotNone(external_id)
        display_name = get_random_string(12)
        self.set_provision_realm()
        response = self.put(
            reverse("realms_public:scim_group", args=(self.realm.pk, group.pk)),
            {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
             "displayName": display_name,
             "externalId": None,
             "members": []}
        )
        self.assertEqual(response.status_code, 200)
        group.refresh_from_db()
        self.assertEqual(
            response.json(),
            {'displayName': display_name,
             'members': [],
             'externalId': external_id,
             'id': str(group.pk),
             'meta': {'created': self.serialize_datetime(group.created_at),
                      'last_modified': self.serialize_datetime(group.updated_at),
                      'location': f'https://zentral/public/realms/{self.realm.pk}/scim/v2/Groups/{group.pk}',
                      'resourceType': 'Group'},
             'schemas': ['urn:ietf:params:scim:schemas:core:2.0:Group']}
        )
        self.assertTrue(group.scim_managed is True)

    def test_update_group_invalid_input(self):
        group = force_realm_group(realm=self.realm)
        self.set_provision_realm()
        response = self.put(
            reverse("realms_public:scim_group", args=(self.realm.pk, group.pk)),
            {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
             "members": []}
        )
        self.assertEqual(response.status_code, 400)
        self.assertEqual(
            response.json(),
            {'detail': 'Invalid input.',
             'schemas': ['urn:ietf:params:scim:api:messages:2.0:Error'],
             'status': 400,
             'scimType': 'invalidSyntax'}
        )

    def test_update_group_unsupported_schemas(self):
        group = force_realm_group(realm=self.realm)
        self.set_provision_realm()
        response = self.put(
            reverse("realms_public:scim_group", args=(self.realm.pk, group.pk)),
            {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group",
                         "urn:ietf:params:scim:schemas:core:2.0:YOLO",],
             "displayName": "un",
             "externalId": "0123456789",
             "members": []}
        )
        self.assertEqual(response.status_code, 400)
        self.assertEqual(
            response.json(),
            {'detail': 'Invalid input.',
             'schemas': ['urn:ietf:params:scim:api:messages:2.0:Error'],
             'status': 400,
             'scimType': 'invalidSyntax'}
        )

    @patch("zentral.contrib.mdm.inventory.update_realm_tags")
    def test_update_group_put_with_members(self, update_realm_tags):
        group = force_realm_group(realm=self.realm)
        old_group_member = force_realm_group(realm=self.realm, parent=group)
        _, old_user_member = force_realm_user(realm=self.realm, group=group)
        new_group_member = force_realm_group(realm=self.realm)
        _, new_user_member = force_realm_user(realm=self.realm)
        self.assertEqual(RealmUserGroupMembership.objects.filter(group=group, user=old_user_member).count(), 1)
        self.assertEqual(old_group_member.parent, group)
        display_name = get_random_string(12)
        self.set_provision_realm()
        response = self.put(
            reverse("realms_public:scim_group", args=(self.realm.pk, group.pk)),
            {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
             "displayName": display_name,
             "externalId": group.scim_external_id,
             "members": [{"value": str(new_group_member.pk)},
                         {"value": str(new_user_member.pk)}]}
        )
        self.assertEqual(response.status_code, 200)
        group.refresh_from_db()
        self.assertEqual(
            response.json(),
            {'displayName': display_name,
             'members': [
                 {"value": str(new_group_member.pk),
                  "$ref": f"https://zentral/public/realms/{self.realm.pk}/scim/v2/Groups/{new_group_member.pk}",
                  "type": "Group"},
                 {"value": str(new_user_member.pk),
                  "$ref": f"https://zentral/public/realms/{self.realm.pk}/scim/v2/Users/{new_user_member.pk}",
                  "type": "User"},
             ],
             'externalId': group.scim_external_id,
             'id': str(group.pk),
             'meta': {'created': self.serialize_datetime(group.created_at),
                      'last_modified': self.serialize_datetime(group.updated_at),
                      'location': f'https://zentral/public/realms/{self.realm.pk}/scim/v2/Groups/{group.pk}',
                      'resourceType': 'Group'},
             'schemas': ['urn:ietf:params:scim:schemas:core:2.0:Group']}
        )
        self.assertEqual(RealmUserGroupMembership.objects.filter(group=group, user=old_user_member).count(), 0)
        old_group_member.refresh_from_db()
        self.assertIsNone(old_group_member.parent)
        self.assertEqual(len(update_realm_tags.call_args_list), 1)
        args = update_realm_tags.call_args_list[0].args
        self.assertEqual(len(args), 2)
        self.assertEqual(args[0], self.realm)
        self.assertIsInstance(args[1], Request)

    # get group by pk

    def test_group_get_unauthorized(self):
        group = force_realm_group(realm=self.realm)
        response = self.get(reverse("realms_public:scim_group", args=(self.realm.pk, group.pk)), include_token=False)
        self.assertEqual(response.status_code, 401)
        self.assertEqual(
            response.json(),
            {'detail': 'Authentication credentials were not provided.',
             'schemas': ['urn:ietf:params:scim:api:messages:2.0:Error'],
             'status': 401}
        )

    def test_group_get_permission_denied(self):
        group = force_realm_group(realm=self.realm)
        response = self.get(reverse("realms_public:scim_group", args=(self.realm.pk, group.pk)))
        self.assertEqual(response.status_code, 403)
        self.assertEqual(
            response.json(),
            {'detail': 'You do not have permission to perform this action.',
             'schemas': ['urn:ietf:params:scim:api:messages:2.0:Error'],
             'status': 403}
        )

    def test_group_get_no_scim_404(self):
        group = force_realm_group()
        realm = group.realm
        self.assertFalse(realm.scim_enabled)
        self.set_provision_realm()
        response = self.get(reverse("realms_public:scim_group", args=(realm.pk, group.pk)))
        self.assertEqual(response.status_code, 404)
        self.assertEqual(
            response.json(),
            {'detail': 'SCIM not enabled on this Realm.',
             'schemas': ['urn:ietf:params:scim:api:messages:2.0:Error'],
             'status': 404}
        )

    def test_group_get_not_found_404(self):
        self.set_provision_realm()
        response = self.get(reverse("realms_public:scim_group", args=(self.realm.pk, str(uuid.uuid4()))))
        self.assertEqual(response.status_code, 404)
        self.assertEqual(
            response.json(),
            {'detail': 'Group not found.',
             'schemas': ['urn:ietf:params:scim:api:messages:2.0:Error'],
             'status': 404}
        )

    def test_group_get(self):
        group = force_realm_group(realm=self.realm)
        self.set_provision_realm()
        response = self.get(reverse("realms_public:scim_group", args=(self.realm.pk, group.pk)))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.json(),
            {'displayName': group.display_name,
             'members': [],
             'externalId': group.scim_external_id,
             'id': str(group.pk),
             'meta': {'created': self.serialize_datetime(group.created_at),
                      'last_modified': self.serialize_datetime(group.updated_at),
                      'location': f'https://zentral/public/realms/{self.realm.pk}/scim/v2/Groups/{group.pk}',
                      'resourceType': 'Group'},
             'schemas': ['urn:ietf:params:scim:schemas:core:2.0:Group']}
        )

    # delete group

    def test_group_delete_unauthorized(self):
        group = force_realm_group(realm=self.realm)
        response = self.delete(reverse("realms_public:scim_group", args=(self.realm.pk, group.pk)),
                               include_token=False)
        self.assertEqual(response.status_code, 401)
        self.assertEqual(
            response.json(),
            {'detail': 'Authentication credentials were not provided.',
             'schemas': ['urn:ietf:params:scim:api:messages:2.0:Error'],
             'status': 401}
        )

    def test_group_delete_permission_denied(self):
        group = force_realm_group(realm=self.realm)
        self.set_permissions(*LEGACY_REALM_PERMS)
        response = self.delete(reverse("realms_public:scim_group", args=(self.realm.pk, group.pk)))
        self.assertEqual(response.status_code, 403)
        self.assertEqual(
            response.json(),
            {'detail': 'You do not have permission to perform this action.',
             'schemas': ['urn:ietf:params:scim:api:messages:2.0:Error'],
             'status': 403}
        )

    def test_group_delete_no_scim_404(self):
        group = force_realm_group()
        realm = group.realm
        self.assertFalse(realm.scim_enabled)
        self.set_provision_realm()
        response = self.delete(reverse("realms_public:scim_group", args=(realm.pk, group.pk)))
        self.assertEqual(response.status_code, 404)
        self.assertEqual(
            response.json(),
            {'detail': 'SCIM not enabled on this Realm.',
             'schemas': ['urn:ietf:params:scim:api:messages:2.0:Error'],
             'status': 404}
        )

    def test_group_delete_not_found_404(self):
        self.set_provision_realm()
        response = self.delete(reverse("realms_public:scim_group", args=(self.realm.pk, str(uuid.uuid4()))))
        self.assertEqual(response.status_code, 404)
        self.assertEqual(
            response.json(),
            {'detail': 'Group not found.',
             'schemas': ['urn:ietf:params:scim:api:messages:2.0:Error'],
             'status': 404}
        )

    @patch("zentral.contrib.mdm.inventory.update_realm_tags")
    def test_group_delete(self, update_realm_tags):
        group = force_realm_group(realm=self.realm)
        self.set_provision_realm()
        response = self.delete(reverse("realms_public:scim_group", args=(self.realm.pk, group.pk)))
        self.assertEqual(response.status_code, 204)
        self.assertEqual(len(update_realm_tags.call_args_list), 1)
        args = update_realm_tags.call_args_list[0].args
        self.assertEqual(len(args), 2)
        self.assertEqual(args[0], self.realm)
        self.assertIsInstance(args[1], Request)

    # links to the Zentral users

    def _force_linked_realm_user(self, user, realm=None, deleted=False):
        _, realm_user = force_realm_user(realm=realm or self.realm)
        realm_user.user = user
        if deleted:
            realm_user.scim_active = False
            realm_user.deleted_at = timezone.now()
        realm_user.save()
        return realm_user

    def _post_user(self, data):
        self.realm.enabled_for_login = True
        self.realm.save()
        self.set_provision_realm()
        return self.post(reverse("realms_public:scim_users", args=(self.realm.pk,)), data)

    def _assert_not_linked_warning(self, cm, realm_user_pk):
        self.assertEqual(cm.output, [f"WARNING:zentral.realms.scim:Realm user {realm_user_pk} not linked: "
                                     "the matching users have other realm users"])

    def test_create_user_email_of_a_user_linked_to_a_deleted_realm_user(self):
        user = force_user(active=False, remote=True)
        self._force_linked_realm_user(user, deleted=True)
        data = self._user_data()
        data["emails"][0]["value"] = user.email
        with self.assertLogs("zentral.realms.scim", level="WARNING") as cm:
            response = self._post_user(data)
        self.assertEqual(response.status_code, 201)
        realm_user = RealmUser.objects.get(pk=response.json()["id"])
        self._assert_not_linked_warning(cm, realm_user.pk)
        self.assertIsNone(realm_user.user)
        user.refresh_from_db()
        self.assertFalse(user.is_active)
        # a later write does not link it either
        with self.assertLogs("zentral.realms.scim", level="WARNING") as cm:
            response = self.put(reverse("realms_public:scim_user", args=(self.realm.pk, realm_user.pk)), data)
        self.assertEqual(response.status_code, 200)
        self._assert_not_linked_warning(cm, realm_user.pk)
        realm_user.refresh_from_db()
        self.assertIsNone(realm_user.user)
        user.refresh_from_db()
        self.assertFalse(user.is_active)

    def test_create_user_email_of_a_user_linked_to_a_realm_user(self):
        user = force_user(active=False, remote=True)
        self._force_linked_realm_user(user)
        data = self._user_data()
        data["emails"][0]["value"] = user.email
        with self.assertLogs("zentral.realms.scim", level="WARNING") as cm:
            response = self._post_user(data)
        self.assertEqual(response.status_code, 201)
        realm_user = RealmUser.objects.get(pk=response.json()["id"])
        self._assert_not_linked_warning(cm, realm_user.pk)
        self.assertIsNone(realm_user.user)
        user.refresh_from_db()
        self.assertFalse(user.is_active)

    def test_create_user_username_after_delete(self):
        _, deleted_realm_user = force_realm_user(realm=self.realm)
        user = force_user(username=deleted_realm_user.username, remote=True)
        self.assertEqual(self._delete_user(deleted_realm_user).status_code, 204)
        deleted_realm_user.refresh_from_db()
        self.assertEqual(deleted_realm_user.user, user)
        user.refresh_from_db()
        self.assertFalse(user.is_active)
        with self.assertLogs("zentral.realms.scim", level="WARNING") as cm:
            response = self.post(reverse("realms_public:scim_users", args=(self.realm.pk,)),
                                 self._user_data(username=deleted_realm_user.username))
        self.assertEqual(response.status_code, 201)
        realm_user = RealmUser.objects.get(pk=response.json()["id"])
        self._assert_not_linked_warning(cm, realm_user.pk)
        self.assertIsNone(realm_user.user)
        user.refresh_from_db()
        self.assertFalse(user.is_active)

    def test_create_user_email_of_a_user_linked_in_another_realm(self):
        user = force_user(active=False, remote=True)
        self._force_linked_realm_user(user, realm=force_realm(enabled_for_login=True), deleted=True)
        data = self._user_data()
        data["emails"][0]["value"] = user.email
        response = self._post_user(data)
        self.assertEqual(response.status_code, 201)
        realm_user = RealmUser.objects.get(pk=response.json()["id"])
        self.assertEqual(realm_user.user, user)
        user.refresh_from_db()
        self.assertTrue(user.is_active)

    def test_create_user_several_users_not_linked(self):
        data = self._user_data()
        user1 = force_user(username=data["userName"], active=False, remote=True)
        user2 = force_user(email=data["emails"][0]["value"], active=False, remote=True)
        with self.assertLogs("zentral.realms.scim", level="ERROR") as cm:
            response = self._post_user(data)
        self.assertEqual(response.status_code, 201)
        realm_user = RealmUser.objects.get(pk=response.json()["id"])
        self.assertEqual(cm.output,
                         [f"ERROR:zentral.realms.scim:Multiple matching users for realm user {realm_user.pk}"])
        self.assertIsNone(realm_user.user)
        for user in (user1, user2):
            user.refresh_from_db()
            self.assertFalse(user.is_active)

    def test_create_user_one_of_several_users_left(self):
        data = self._user_data()
        linked_user = force_user(username=data["userName"], active=False, remote=True)
        self._force_linked_realm_user(linked_user, deleted=True)
        # a local user: SCIM does not write its username
        user = force_user(email=data["emails"][0]["value"])
        response = self._post_user(data)
        self.assertEqual(response.status_code, 201)
        realm_user = RealmUser.objects.get(pk=response.json()["id"])
        self.assertEqual(realm_user.user, user)
        user.refresh_from_db()
        self.assertEqual(user.first_name, data["name"]["givenName"])
        linked_user.refresh_from_db()
        self.assertFalse(linked_user.is_active)

    def test_update_user_put_linked_user_after_the_identifiers_change(self):
        _, realm_user = force_realm_user(realm=self.realm)
        user = force_user(active=True)  # no match
        realm_user.user = user
        realm_user.save()
        matching_user = force_user(email=realm_user.email, remote=True)
        response = self._put_update_user(realm_user, realm_user.username, realm_user.email, False)
        self.assertEqual(response.status_code, 200)
        user.refresh_from_db()
        self.assertFalse(user.is_active)
        matching_user.refresh_from_db()
        self.assertTrue(matching_user.is_active)
        realm_user.refresh_from_db()
        self.assertEqual(realm_user.user, user)

    def test_update_user_patch_linked_user_after_the_identifiers_change(self):
        _, realm_user = force_realm_user(realm=self.realm)
        user = force_user(active=True)  # no match
        realm_user.user = user
        realm_user.save()
        matching_user = force_user(username=realm_user.username, remote=True)
        self.realm.enabled_for_login = True
        self.realm.save()
        self.set_provision_realm()
        response = self.patch(reverse("realms_public:scim_user", args=(self.realm.pk, realm_user.pk)),
                              self._patch_op({"op": "Replace", "path": "active", "value": False}))
        self.assertEqual(response.status_code, 200)
        user.refresh_from_db()
        self.assertFalse(user.is_active)
        matching_user.refresh_from_db()
        self.assertTrue(matching_user.is_active)

    def test_update_user_put_first_link_on_the_values_before_the_update(self):
        _, realm_user = force_realm_user(realm=self.realm)
        user = force_user(username=realm_user.username, remote=True)
        new_username = get_random_string(12)
        new_email = f"{new_username}@zentral.com"
        response = self._put_update_user(realm_user, new_username, new_email, True)
        self.assertEqual(response.status_code, 200)
        realm_user.refresh_from_db()
        self.assertEqual(realm_user.user, user)
        user.refresh_from_db()
        self.assertEqual(user.username, new_username)
        self.assertEqual(user.email, new_email)

    def test_update_user_linked_user_realm_not_enabled_for_login(self):
        _, realm_user = force_realm_user(realm=self.realm)
        user = force_user(active=True, remote=True)
        realm_user.user = user
        realm_user.save()
        self.assertFalse(self.realm.enabled_for_login)
        self.set_provision_realm()
        response = self.put(reverse("realms_public:scim_user", args=(self.realm.pk, realm_user.pk)),
                            self._user_data(username=realm_user.username) | {"active": False})
        self.assertEqual(response.status_code, 200)
        user.refresh_from_db()
        self.assertTrue(user.is_active)
        realm_user.refresh_from_db()
        self.assertEqual(realm_user.user, user)

    def test_user_delete_links_then_deactivates(self):
        _, realm_user = force_realm_user(realm=self.realm)
        user = force_user(email=realm_user.email, remote=True)
        response = self._delete_user(realm_user)
        self.assertEqual(response.status_code, 204)
        realm_user.refresh_from_db()
        self.assertIsNotNone(realm_user.deleted_at)
        self.assertEqual(realm_user.user, user)
        user.refresh_from_db()
        self.assertFalse(user.is_active)

    def test_superuser_linked_and_not_updated(self):
        data = self._user_data()
        superuser = force_user(username=data["userName"], superuser=True)
        with self.assertLogs("zentral.realms.scim", level="WARNING") as cm:
            response = self._post_user(data | {"active": False})
        self.assertEqual(response.status_code, 201)
        realm_user = RealmUser.objects.get(pk=response.json()["id"])
        self.assertEqual(cm.output, [f"WARNING:zentral.realms.scim:Superuser {superuser.pk} "
                                     f"not updated with realm user {realm_user.pk}"])
        self.assertEqual(realm_user.user, superuser)
        superuser.refresh_from_db()
        self.assertTrue(superuser.is_active)

    # audit events

    def _audit_events(self, method, *args):
        with patch("zentral.core.queues.backends.kombu.EventQueues.post_event") as post_event, \
             self.captureOnCommitCallbacks(execute=True):
            response = getattr(self, method)(*args)
        return response, [c.args[0] for c in post_event.call_args_list if isinstance(c.args[0], AuditEvent)]

    def _assert_audit_event(self, event, action, instance, objects, prev_value=None):
        expected_object = {"model": instance._meta.label_lower, "pk": str(instance.pk)}
        if prev_value:
            expected_object["prev_value"] = prev_value
        if action != "deleted":
            expected_object["new_value"] = instance.serialize_for_event()
        self.assertEqual(event.payload, {"action": action, "object": expected_object})
        metadata = event.metadata.serialize()
        self.assertEqual(metadata["objects"], objects)
        self.assertEqual(sorted(metadata["tags"]), sorted([instance._meta.app_label, "zentral"]))
        self.assertEqual(metadata["request"]["user"]["id"], self.service_account.pk)

    @staticmethod
    def _membership_objects(membership):
        return {"realms_realm_group": [str(membership.group.pk)],
                "realm_user": [str(membership.user.pk)],
                "realms_realm_user_group_membership": [str(membership.pk)]}

    def test_create_user_audit_events(self):
        self.realm.enabled_for_login = True
        self.realm.save()
        self.set_provision_realm()
        data = self._user_data()
        user = force_user(username=data["userName"], active=False, remote=True)
        user_prev_value = user.serialize_for_event()
        response, events = self._audit_events("post", reverse("realms_public:scim_users", args=(self.realm.pk,)), data)
        self.assertEqual(response.status_code, 201)
        self.assertEqual(len(events), 2)
        realm_user = RealmUser.objects.get(pk=response.json()["id"])
        self._assert_audit_event(events[0], "created", realm_user, {"realm_user": [str(realm_user.pk)]})
        self.assertEqual(events[0].payload["object"]["new_value"]["scim_external_id"], data["externalId"])
        # the event serializes the realm user after the commit, with its link
        self.assertEqual(events[0].payload["object"]["new_value"]["user"], {"pk": user.pk, "username": user.username})
        self.assertTrue(events[0].payload["object"]["new_value"]["scim_active"])
        user.refresh_from_db()
        self._assert_audit_event(events[1], "updated", user, {"accounts_user": [str(user.pk)]}, user_prev_value)
        self.assertFalse(user_prev_value["is_active"])
        self.assertTrue(events[1].payload["object"]["new_value"]["is_active"])

    def test_update_user_put_audit_events(self):
        _, realm_user = force_realm_user(realm=self.realm)
        realm_user_prev_value = realm_user.serialize_for_event()
        user = force_user(username=realm_user.username, active=True, remote=True)
        user_prev_value = user.serialize_for_event()
        self.realm.enabled_for_login = True
        self.realm.save()
        self.set_provision_realm()
        data = self._user_data(username=realm_user.username, external_id=realm_user.scim_external_id)
        data["active"] = False
        response, events = self._audit_events(
            "put", reverse("realms_public:scim_user", args=(self.realm.pk, realm_user.pk)), data
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(events), 2)
        realm_user.refresh_from_db()
        self._assert_audit_event(events[0], "updated", realm_user, {"realm_user": [str(realm_user.pk)]},
                                 realm_user_prev_value)
        self.assertTrue(realm_user_prev_value["scim_active"])
        self.assertFalse(events[0].payload["object"]["new_value"]["scim_active"])
        # the first link
        self.assertNotIn("user", events[0].payload["object"]["prev_value"])
        self.assertEqual(events[0].payload["object"]["new_value"]["user"], {"pk": user.pk, "username": user.username})
        user.refresh_from_db()
        self._assert_audit_event(events[1], "updated", user, {"accounts_user": [str(user.pk)]}, user_prev_value)
        self.assertEqual(events[1].payload["object"]["new_value"]["first_name"], data["name"]["givenName"])
        self.assertFalse(events[1].payload["object"]["new_value"]["is_active"])

    def test_update_user_put_restored_email_audit_event(self):
        # a deactivation with an email that another Zentral user has: the realm user keeps its email
        _, realm_user = force_realm_user(realm=self.realm)
        email = realm_user.email
        realm_user_prev_value = realm_user.serialize_for_event()
        force_user(username=realm_user.username, remote=True)
        other_user = force_user()
        with self.assertLogs("zentral.realms.scim", level="WARNING"):
            response, events = self._audit_events(
                "_put_update_user", realm_user, realm_user.username, other_user.email, False
            )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(events), 2)
        realm_user.refresh_from_db()
        self.assertEqual(realm_user.email, email)
        self._assert_audit_event(events[0], "updated", realm_user, {"realm_user": [str(realm_user.pk)]},
                                 realm_user_prev_value)
        self.assertEqual(events[0].payload["object"]["new_value"]["email"], email)

    def test_update_user_put_superuser_audit_event(self):
        _, realm_user = force_realm_user(realm=self.realm)
        force_user(username=realm_user.username, active=True, superuser=True)
        with self.assertLogs("zentral.realms.scim", level="WARNING"):
            response, events = self._audit_events(
                "_put_update_user", realm_user, realm_user.username, realm_user.email, False
            )
        self.assertEqual(response.status_code, 200)
        self.assertEqual([e.payload["object"]["model"] for e in events], ["realms.realmuser"])

    @patch("zentral.contrib.mdm.inventory.update_realm_tags")
    def test_user_delete_audit_events(self, update_realm_tags):
        group = force_realm_group(realm=self.realm)
        _, realm_user = force_realm_user(realm=self.realm, group=group)
        membership = RealmUserGroupMembership.objects.get(user=realm_user, group=group)
        membership_prev_value = membership.serialize_for_event()
        realm_user_prev_value = realm_user.serialize_for_event()
        user = force_user(username=realm_user.username, active=True, remote=True)
        user_prev_value = user.serialize_for_event()
        response, events = self._audit_events("_delete_user", realm_user)
        self.assertEqual(response.status_code, 204)
        self.assertEqual(len(events), 3)
        realm_user.refresh_from_db()
        self._assert_audit_event(events[0], "updated", realm_user, {"realm_user": [str(realm_user.pk)]},
                                 realm_user_prev_value)
        self.assertIsNone(realm_user_prev_value["deleted_at"])
        self.assertEqual(events[0].payload["object"]["new_value"]["deleted_at"], realm_user.deleted_at.isoformat())
        self.assertFalse(events[0].payload["object"]["new_value"]["scim_active"])
        self._assert_audit_event(events[1], "deleted", membership, self._membership_objects(membership),
                                 membership_prev_value)
        user.refresh_from_db()
        self._assert_audit_event(events[2], "updated", user, {"accounts_user": [str(user.pk)]}, user_prev_value)
        self.assertFalse(events[2].payload["object"]["new_value"]["is_active"])

    @patch("zentral.contrib.mdm.inventory.update_realm_tags")
    def test_create_group_audit_events(self, update_realm_tags):
        _, realm_user = force_realm_user(realm=self.realm)
        child_group = force_realm_group(realm=self.realm)
        child_group_prev_value = child_group.serialize_for_event()
        self.set_provision_realm()
        response, events = self._audit_events(
            "post", reverse("realms_public:scim_groups", args=(self.realm.pk,)),
            {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
             "displayName": get_random_string(12),
             "members": [{"value": str(realm_user.pk)}, {"value": str(child_group.pk)}]}
        )
        self.assertEqual(response.status_code, 201)
        self.assertEqual(len(events), 3)
        group = RealmGroup.objects.get(pk=response.json()["id"])
        self._assert_audit_event(events[0], "created", group, {"realms_realm_group": [str(group.pk)]})
        self.assertTrue(events[0].payload["object"]["new_value"]["scim_managed"])
        child_group.refresh_from_db()
        self._assert_audit_event(events[1], "updated", child_group, {"realms_realm_group": [str(child_group.pk)]},
                                 child_group_prev_value)
        self.assertIsNone(child_group_prev_value["parent"])
        self.assertEqual(events[1].payload["object"]["new_value"]["parent"]["pk"], str(group.pk))
        membership = RealmUserGroupMembership.objects.get(user=realm_user, group=group)
        self._assert_audit_event(events[2], "created", membership, self._membership_objects(membership))

    @patch("zentral.contrib.mdm.inventory.update_realm_tags")
    def test_update_group_put_audit_events(self, update_realm_tags):
        group = force_realm_group(realm=self.realm)
        group.scim_managed = False
        group.save()
        group_prev_value = group.serialize_for_event()
        removed_child_group = force_realm_group(realm=self.realm, parent=group)
        removed_child_group_prev_value = removed_child_group.serialize_for_event()
        added_child_group = force_realm_group(realm=self.realm)
        added_child_group_prev_value = added_child_group.serialize_for_event()
        _, removed_realm_user = force_realm_user(realm=self.realm, group=group)
        removed_membership = RealmUserGroupMembership.objects.get(user=removed_realm_user, group=group)
        removed_membership_prev_value = removed_membership.serialize_for_event()
        _, kept_realm_user = force_realm_user(realm=self.realm, group=group)
        _, added_realm_user = force_realm_user(realm=self.realm)
        self.set_provision_realm()
        response, events = self._audit_events(
            "put", reverse("realms_public:scim_group", args=(self.realm.pk, group.pk)),
            {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
             "displayName": group.display_name,
             "members": [{"value": str(added_child_group.pk)},
                         {"value": str(kept_realm_user.pk)},
                         {"value": str(added_realm_user.pk)}]}
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(events), 5)
        group.refresh_from_db()
        self._assert_audit_event(events[0], "updated", group, {"realms_realm_group": [str(group.pk)]},
                                 group_prev_value)
        self.assertFalse(group_prev_value["scim_managed"])
        self.assertTrue(events[0].payload["object"]["new_value"]["scim_managed"])
        added_child_group.refresh_from_db()
        self._assert_audit_event(events[1], "updated", added_child_group,
                                 {"realms_realm_group": [str(added_child_group.pk)]},
                                 added_child_group_prev_value)
        self.assertEqual(events[1].payload["object"]["new_value"]["parent"]["pk"], str(group.pk))
        removed_child_group.refresh_from_db()
        self._assert_audit_event(events[2], "updated", removed_child_group,
                                 {"realms_realm_group": [str(removed_child_group.pk)]},
                                 removed_child_group_prev_value)
        self.assertIsNone(events[2].payload["object"]["new_value"]["parent"])
        added_membership = RealmUserGroupMembership.objects.get(user=added_realm_user, group=group)
        self._assert_audit_event(events[3], "created", added_membership, self._membership_objects(added_membership))
        self._assert_audit_event(events[4], "deleted", removed_membership,
                                 self._membership_objects(removed_membership),
                                 removed_membership_prev_value)

    def test_update_user_patch_audit_events(self):
        _, realm_user = force_realm_user(realm=self.realm)
        realm_user_prev_value = realm_user.serialize_for_event()
        user = force_user(username=realm_user.username, active=True, remote=True)
        user_prev_value = user.serialize_for_event()
        self.realm.enabled_for_login = True
        self.realm.save()
        self.set_provision_realm()
        response, events = self._audit_events(
            "patch", reverse("realms_public:scim_user", args=(self.realm.pk, realm_user.pk)),
            self._patch_op({"op": "Replace", "path": "name.familyName", "value": "Young"},
                           {"op": "Replace", "path": "active", "value": "False"})
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(events), 2)
        realm_user.refresh_from_db()
        self._assert_audit_event(events[0], "updated", realm_user, {"realm_user": [str(realm_user.pk)]},
                                 realm_user_prev_value)
        self.assertTrue(realm_user_prev_value["scim_active"])
        self.assertFalse(events[0].payload["object"]["new_value"]["scim_active"])
        user.refresh_from_db()
        self._assert_audit_event(events[1], "updated", user, {"accounts_user": [str(user.pk)]}, user_prev_value)
        self.assertEqual(events[1].payload["object"]["new_value"]["last_name"], "Young")
        self.assertFalse(events[1].payload["object"]["new_value"]["is_active"])

    @patch("zentral.contrib.mdm.inventory.update_realm_tags")
    def test_update_group_patch_audit_events(self, update_realm_tags):
        group = force_realm_group(realm=self.realm)
        group_updated_at = group.updated_at
        child_group = force_realm_group(realm=self.realm)
        child_group_prev_value = child_group.serialize_for_event()
        _, removed_realm_user = force_realm_user(realm=self.realm, group=group)
        removed_membership = RealmUserGroupMembership.objects.get(user=removed_realm_user, group=group)
        removed_membership_prev_value = removed_membership.serialize_for_event()
        force_realm_user(realm=self.realm, group=group)
        _, added_realm_user = force_realm_user(realm=self.realm)
        self.set_provision_realm()
        response, events = self._audit_events(
            "patch", reverse("realms_public:scim_group", args=(self.realm.pk, group.pk)),
            self._patch_op(
                {"op": "Add", "path": "members",
                 "value": [{"value": str(added_realm_user.pk)}, {"value": str(child_group.pk)}]},
                {"op": "Remove", "path": "members", "value": [{"value": str(removed_realm_user.pk)}]},
            )
        )
        self.assertEqual(response.status_code, 204)
        # the PATCH changes only the members: no event of the group
        self.assertEqual(len(events), 3)
        group.refresh_from_db()
        self.assertEqual(group.updated_at, group_updated_at)
        child_group.refresh_from_db()
        self._assert_audit_event(events[0], "updated", child_group, {"realms_realm_group": [str(child_group.pk)]},
                                 child_group_prev_value)
        self.assertEqual(events[0].payload["object"]["new_value"]["parent"]["pk"], str(group.pk))
        added_membership = RealmUserGroupMembership.objects.get(user=added_realm_user, group=group)
        self._assert_audit_event(events[1], "created", added_membership, self._membership_objects(added_membership))
        self._assert_audit_event(events[2], "deleted", removed_membership,
                                 self._membership_objects(removed_membership),
                                 removed_membership_prev_value)

    @patch("zentral.contrib.mdm.inventory.update_realm_tags")
    def test_update_group_patch_rename_audit_event(self, update_realm_tags):
        group = force_realm_group(realm=self.realm)
        group_prev_value = group.serialize_for_event()
        force_realm_user(realm=self.realm, group=group)
        display_name = get_random_string(12)
        self.set_provision_realm()
        response, events = self._audit_events(
            "patch", reverse("realms_public:scim_group", args=(self.realm.pk, group.pk)),
            self._patch_op({"op": "Replace", "path": "displayName", "value": display_name})
        )
        self.assertEqual(response.status_code, 204)
        self.assertEqual(len(events), 1)
        group.refresh_from_db()
        self._assert_audit_event(events[0], "updated", group, {"realms_realm_group": [str(group.pk)]},
                                 group_prev_value)
        self.assertEqual(events[0].payload["object"]["new_value"]["display_name"], display_name)

    @patch("zentral.contrib.mdm.inventory.update_realm_tags")
    def test_update_group_patch_remove_all_members_audit_events(self, update_realm_tags):
        group = force_realm_group(realm=self.realm)
        child_group = force_realm_group(realm=self.realm, parent=group)
        child_group_prev_value = child_group.serialize_for_event()
        _, realm_user = force_realm_user(realm=self.realm, group=group)
        membership = RealmUserGroupMembership.objects.get(user=realm_user, group=group)
        membership_prev_value = membership.serialize_for_event()
        self.set_provision_realm()
        response, events = self._audit_events(
            "patch", reverse("realms_public:scim_group", args=(self.realm.pk, group.pk)),
            self._patch_op({"op": "Remove", "path": "members"})
        )
        self.assertEqual(response.status_code, 204)
        self.assertEqual(len(events), 2)
        child_group.refresh_from_db()
        self._assert_audit_event(events[0], "updated", child_group, {"realms_realm_group": [str(child_group.pk)]},
                                 child_group_prev_value)
        self.assertIsNone(events[0].payload["object"]["new_value"]["parent"])
        self._assert_audit_event(events[1], "deleted", membership, self._membership_objects(membership),
                                 membership_prev_value)

    @patch("zentral.contrib.mdm.inventory.update_realm_tags")
    def test_update_group_patch_no_change_no_audit_events(self, update_realm_tags):
        group = force_realm_group(realm=self.realm)
        group_updated_at = group.updated_at
        _, realm_user = force_realm_user(realm=self.realm, group=group)
        self.set_provision_realm()
        response, events = self._audit_events(
            "patch", reverse("realms_public:scim_group", args=(self.realm.pk, group.pk)),
            self._patch_op({"op": "Add", "path": "members", "value": [{"value": str(realm_user.pk)}]},
                           {"op": "Replace", "path": "displayName", "value": group.display_name})
        )
        self.assertEqual(response.status_code, 204)
        self.assertEqual(events, [])
        group.refresh_from_db()
        self.assertEqual(group.updated_at, group_updated_at)
        self.assertEqual(list(group.realmuser_set.all()), [realm_user])
        update_realm_tags.assert_not_called()

    @patch("zentral.contrib.mdm.inventory.update_realm_tags")
    def test_group_delete_audit_events(self, update_realm_tags):
        group = force_realm_group(realm=self.realm)
        group_prev_value = group.serialize_for_event()
        child_group = force_realm_group(realm=self.realm, parent=group)
        child_group_prev_value = child_group.serialize_for_event()
        _, realm_user = force_realm_user(realm=self.realm, group=group)
        membership = RealmUserGroupMembership.objects.get(user=realm_user, group=group)
        membership_prev_value = membership.serialize_for_event()
        self.set_provision_realm()
        response, events = self._audit_events(
            "delete", reverse("realms_public:scim_group", args=(self.realm.pk, group.pk))
        )
        self.assertEqual(response.status_code, 204)
        self.assertFalse(RealmGroup.objects.filter(pk=group.pk).exists())
        self.assertEqual(len(update_realm_tags.call_args_list), 1)
        self.assertEqual(len(events), 3)
        child_group.refresh_from_db()
        self._assert_audit_event(events[0], "updated", child_group, {"realms_realm_group": [str(child_group.pk)]},
                                 child_group_prev_value)
        self.assertIsNone(events[0].payload["object"]["new_value"]["parent"])
        self._assert_audit_event(events[1], "deleted", membership, self._membership_objects(membership),
                                 membership_prev_value)
        self._assert_audit_event(events[2], "deleted", group, {"realms_realm_group": [str(group.pk)]},
                                 group_prev_value)

    def test_no_audit_events(self):
        _, realm_user = force_realm_user(realm=self.realm)
        _, other_realm_user = force_realm_user(realm=self.realm)
        group = force_realm_group(realm=self.realm)
        user_url = reverse("realms_public:scim_user", args=(self.realm.pk, realm_user.pk))
        group_url = reverse("realms_public:scim_group", args=(self.realm.pk, group.pk))
        users_url = reverse("realms_public:scim_users", args=(self.realm.pk,))
        groups_url = reverse("realms_public:scim_groups", args=(self.realm.pk,))
        group_data = {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
                      "displayName": get_random_string(12)}
        patch_data = self._patch_op({"op": "Replace", "path": "externalId", "value": get_random_string(12)})
        for method, url, data in (("post", users_url, self._user_data()),
                                  ("put", user_url, self._user_data()),
                                  ("patch", user_url, patch_data),
                                  ("delete", user_url, None),
                                  ("post", groups_url, group_data),
                                  ("put", group_url, group_data),
                                  ("patch", group_url, patch_data),
                                  ("delete", group_url, None)):
            with self.subTest(method=method, url=url):
                with self.assertLogs("zentral.pbac.utils", "WARNING"):
                    response, events = self._audit_events(method, url, data)
                self.assertEqual(response.status_code, 403)
                self.assertEqual(events, [])
        self.set_provision_realm()
        for method, url, data, status_code in (
            ("post", users_url, {"userName": get_random_string(12)}, 400),
            ("post", users_url, self._user_data(username=realm_user.username), 409),
            ("put", user_url, {"userName": get_random_string(12)}, 400),
            ("patch", user_url, {"Operations": []}, 400),
            ("patch", user_url, self._patch_op({"op": "Replace", "path": "userName",
                                                "value": other_realm_user.username}), 409),
            ("patch", reverse("realms_public:scim_user", args=(self.realm.pk, uuid.uuid4())), patch_data, 404),
            ("post", groups_url, {"displayName": get_random_string(12)}, 400),
            ("post", groups_url, group_data | {"displayName": group.display_name}, 409),
            ("delete", reverse("realms_public:scim_user", args=(self.realm.pk, uuid.uuid4())), None, 404),
            ("put", group_url, {"displayName": get_random_string(12)}, 400),
            ("patch", group_url, {"Operations": []}, 400),
            ("patch", reverse("realms_public:scim_group", args=(self.realm.pk, uuid.uuid4())), patch_data, 404),
            ("delete", reverse("realms_public:scim_group", args=(self.realm.pk, uuid.uuid4())), None, 404),
        ):
            with self.subTest(method=method, url=url, status_code=status_code):
                response, events = self._audit_events(method, url, data)
                self.assertEqual(response.status_code, status_code)
                self.assertEqual(events, [])

    def test_update_user_put_conflict_no_audit_events(self):
        # SCIM writes the realm user, then refuses the write of the Zentral user: the transaction rolls back
        _, realm_user = force_realm_user(realm=self.realm)
        user = force_user(username=realm_user.username, remote=True)
        other_user = force_user()
        response, events = self._audit_events("_put_update_user", realm_user, realm_user.username,
                                              other_user.email, True)
        self.assertEqual(response.status_code, 409)
        self.assertEqual(events, [])
        user.refresh_from_db()
        self.assertNotEqual(user.email, other_user.email)

    # request events

    @staticmethod
    def _posted_request_events(post_event):
        return [c.args[0] for c in post_event.call_args_list if isinstance(c.args[0], SCIMRequestEvent)]

    def _request_events(self, method, *args, **kwargs):
        with patch("zentral.core.queues.backends.kombu.EventQueues.post_event") as post_event, \
             self.captureOnCommitCallbacks(execute=True):
            response = getattr(self, method)(*args, **kwargs)
        return response, self._posted_request_events(post_event)

    def _realm_payload(self):
        return {"pk": str(self.realm.pk), "name": self.realm.name}

    def _assert_request_event(self, events, method, url, payload, objects=None, user=None):
        self.assertEqual(len(events), 1)
        event = events[0]
        self.assertEqual(event.payload, payload)
        metadata = event.metadata.serialize()
        self.assertEqual(metadata["type"], "zentral_scim_request")
        self.assertEqual(metadata["namespace"], "zentral")
        self.assertEqual(metadata["tags"], ["scim", "zentral"])
        self.assertEqual(metadata.get("objects"), objects)
        self.assertEqual(metadata["request"]["method"], method)
        self.assertEqual(metadata["request"]["path"], url)
        self.assertEqual(metadata["request"]["user"]["id"], (user or self.service_account).pk)
        self.assertTrue(metadata["request"]["user"]["session"]["token_authenticated"])
        return event

    def test_request_event_type(self):
        self.assertIs(event_cls_from_type("zentral_scim_request"), SCIMRequestEvent)
        self.assertIs(apps.get_app_config("realms").events_module.SCIMRequestEvent, SCIMRequestEvent)

    def test_list_users_filter_request_event(self):
        _, realm_user = force_realm_user(realm=self.realm)
        force_realm_user(realm=self.realm)
        self.set_provision_realm()
        url = reverse("realms_public:scim_users", args=(self.realm.pk,))
        filter_exp = f'userName eq "{realm_user.username}"'
        response, events = self._request_events("get", url, {"filter": filter_exp})
        self.assertEqual(response.status_code, 200)
        self._assert_request_event(
            events, "GET", f"{url}?{urlencode({'filter': filter_exp})}",
            {"realm": self._realm_payload(),
             "resource_type": "User",
             "operation": "list",
             "list": {"filter": filter_exp, "start_index": 1, "count": 100, "total_results": 1, "items_per_page": 1},
             "status": "success",
             "status_code": 200},
            {"realms_realm": [str(self.realm.pk)]},
        )

    def test_list_users_pages_request_event(self):
        for _ in range(3):
            force_realm_user(realm=self.realm)
        self.set_provision_realm()
        url = reverse("realms_public:scim_users", args=(self.realm.pk,))
        response, events = self._request_events("get", url, {"startIndex": 3, "count": 2})
        self.assertEqual(response.status_code, 200)
        self._assert_request_event(
            events, "GET", f"{url}?startIndex=3&count=2",
            {"realm": self._realm_payload(),
             "resource_type": "User",
             "operation": "list",
             "list": {"start_index": 3, "count": 2, "total_results": 3, "items_per_page": 1},
             "status": "success",
             "status_code": 200},
            {"realms_realm": [str(self.realm.pk)]},
        )

    def test_list_users_invalid_filter_request_event(self):
        self.set_provision_realm()
        url = reverse("realms_public:scim_users", args=(self.realm.pk,))
        filter_exp = 'name.familyName co "yolo"'
        response, events = self._request_events("get", url, {"filter": filter_exp})
        self.assertEqual(response.status_code, 400)
        self._assert_request_event(
            events, "GET", f"{url}?{urlencode({'filter': filter_exp})}",
            {"realm": self._realm_payload(),
             "resource_type": "User",
             "operation": "list",
             "list": {"filter": filter_exp, "start_index": 1, "count": 100},
             "status": "failure",
             "status_code": 400,
             "error": {"scim_type": "invalidFilter", "detail": "This filter is not supported."}},
            {"realms_realm": [str(self.realm.pk)]},
        )

    def test_list_groups_request_event(self):
        force_realm_group(realm=self.realm)
        self.set_provision_realm()
        url = reverse("realms_public:scim_groups", args=(self.realm.pk,))
        response, events = self._request_events("get", url)
        self.assertEqual(response.status_code, 200)
        self._assert_request_event(
            events, "GET", url,
            {"realm": self._realm_payload(),
             "resource_type": "Group",
             "operation": "list",
             "list": {"start_index": 1, "count": 100, "total_results": 1, "items_per_page": 1},
             "status": "success",
             "status_code": 200},
            {"realms_realm": [str(self.realm.pk)]},
        )

    def test_discovery_request_events(self):
        self.set_provision_realm()
        for url_name, args, resource_type, operation, status_code, error in (
            ("scim_resource_types", (), "ResourceType", "list", 200, None),
            ("scim_resource_type", ("User",), "ResourceType", "get", 200, None),
            ("scim_resource_type", ("Yolo",), "ResourceType", "get", 404, {"detail": "Unknown resource type."}),
            ("scim_schemas", (), "Schema", "list", 200, None),
            ("scim_sp_config", (), "ServiceProviderConfig", "get", 200, None),
        ):
            with self.subTest(url_name=url_name, args=args):
                url = reverse(f"realms_public:{url_name}", args=(self.realm.pk,) + args)
                response, events = self._request_events("get", url)
                self.assertEqual(response.status_code, status_code)
                payload = {"realm": self._realm_payload(),
                           "resource_type": resource_type,
                           "operation": operation,
                           "status": "success" if error is None else "failure",
                           "status_code": status_code}
                if error:
                    payload["error"] = error
                self._assert_request_event(events, "GET", url, payload, {"realms_realm": [str(self.realm.pk)]})

    def test_get_user_request_event(self):
        _, realm_user = force_realm_user(realm=self.realm)
        self.set_provision_realm()
        url = reverse("realms_public:scim_user", args=(self.realm.pk, realm_user.pk))
        response, events = self._request_events("get", url)
        self.assertEqual(response.status_code, 200)
        self._assert_request_event(
            events, "GET", url,
            {"realm": self._realm_payload(),
             "resource_type": "User",
             "operation": "get",
             "resource": {"pk": str(realm_user.pk)},
             "status": "success",
             "status_code": 200},
            {"realms_realm": [str(self.realm.pk)], "realm_user": [str(realm_user.pk)]},
        )

    def test_create_user_request_event(self):
        self.set_provision_realm()
        url = reverse("realms_public:scim_users", args=(self.realm.pk,))
        data = self._user_data()
        data["password"] = get_random_string(12)
        response, events = self._request_events("post", url, data)
        self.assertEqual(response.status_code, 201)
        realm_user = RealmUser.objects.get(pk=response.json()["id"])
        event = self._assert_request_event(
            events, "POST", url,
            {"realm": self._realm_payload(),
             "resource_type": "User",
             "operation": "create",
             "resource": {"pk": str(realm_user.pk)},
             "input": {"userName": data["userName"], "externalId": data["externalId"]},
             "status": "success",
             "status_code": 201},
            {"realms_realm": [str(self.realm.pk)], "realm_user": [str(realm_user.pk)]},
        )
        self.assertNotIn(data["password"], json.dumps(event.serialize()))

    def test_create_group_request_event(self):
        self.set_provision_realm()
        url = reverse("realms_public:scim_groups", args=(self.realm.pk,))
        data = {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
                "displayName": get_random_string(12),
                "externalId": get_random_string(12)}
        response, events = self._request_events("post", url, data)
        self.assertEqual(response.status_code, 201)
        group_pk = response.json()["id"]
        self._assert_request_event(
            events, "POST", url,
            {"realm": self._realm_payload(),
             "resource_type": "Group",
             "operation": "create",
             "resource": {"pk": group_pk},
             "input": {"displayName": data["displayName"], "externalId": data["externalId"]},
             "status": "success",
             "status_code": 201},
            {"realms_realm": [str(self.realm.pk)], "realms_realm_group": [group_pk]},
        )

    def test_update_user_put_request_event(self):
        _, realm_user = force_realm_user(realm=self.realm)
        self.set_provision_realm()
        url = reverse("realms_public:scim_user", args=(self.realm.pk, realm_user.pk))
        data = self._user_data(username=realm_user.username)
        response, events = self._request_events("put", url, data)
        self.assertEqual(response.status_code, 200)
        self._assert_request_event(
            events, "PUT", url,
            {"realm": self._realm_payload(),
             "resource_type": "User",
             "operation": "replace",
             "resource": {"pk": str(realm_user.pk)},
             "input": {"userName": realm_user.username, "externalId": data["externalId"]},
             "status": "success",
             "status_code": 200},
            {"realms_realm": [str(self.realm.pk)], "realm_user": [str(realm_user.pk)]},
        )

    def test_update_user_patch_request_event(self):
        _, realm_user = force_realm_user(realm=self.realm)
        self.set_provision_realm()
        url = reverse("realms_public:scim_user", args=(self.realm.pk, realm_user.pk))
        display_name = get_random_string(12)
        response, events = self._request_events(
            "patch", url,
            {"schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
             # RFC 7644: the attribute names are case insensitive
             "operations": [{"op": "Replace", "path": "displayName", "value": display_name},
                            {"op": "replace", "value": {"active": False}}]}
        )
        self.assertEqual(response.status_code, 200)
        realm_user.refresh_from_db()
        self.assertEqual(realm_user.full_name, display_name)
        event = self._assert_request_event(
            events, "PATCH", url,
            {"realm": self._realm_payload(),
             "resource_type": "User",
             "operation": "patch",
             "resource": {"pk": str(realm_user.pk)},
             "patch_operations": [{"op": "Replace", "path": "displayName"}, {"op": "replace"}],
             "status": "success",
             "status_code": 200},
            {"realms_realm": [str(self.realm.pk)], "realm_user": [str(realm_user.pk)]},
        )
        self.assertNotIn(display_name, json.dumps(event.serialize()))

    def test_update_user_patch_invalid_operations_request_event(self):
        _, realm_user = force_realm_user(realm=self.realm)
        self.set_provision_realm()
        url = reverse("realms_public:scim_user", args=(self.realm.pk, realm_user.pk))
        response, events = self._request_events(
            "patch", url,
            self._patch_op({"op": "replace", "path": {"displayName": "yolo"}, "value": "fomo"}, "yolo")
        )
        self.assertEqual(response.status_code, 400)
        self._assert_request_event(
            events, "PATCH", url,
            {"realm": self._realm_payload(),
             "resource_type": "User",
             "operation": "patch",
             "resource": {"pk": str(realm_user.pk)},
             "patch_operations": [{"op": "replace"}],
             "status": "failure",
             "status_code": 400,
             "error": {"scim_type": "invalidPath", "detail": "Invalid path."}},
            {"realms_realm": [str(self.realm.pk)], "realm_user": [str(realm_user.pk)]},
        )

    def test_update_user_patch_operations_not_a_list_request_event(self):
        _, realm_user = force_realm_user(realm=self.realm)
        self.set_provision_realm()
        url = reverse("realms_public:scim_user", args=(self.realm.pk, realm_user.pk))
        response, events = self._request_events(
            "patch", url, {"schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"], "Operations": 1}
        )
        self.assertEqual(response.status_code, 400)
        self._assert_request_event(
            events, "PATCH", url,
            {"realm": self._realm_payload(),
             "resource_type": "User",
             "operation": "patch",
             "resource": {"pk": str(realm_user.pk)},
             "status": "failure",
             "status_code": 400,
             "error": {"scim_type": "invalidSyntax", "detail": "Missing operations."}},
            {"realms_realm": [str(self.realm.pk)], "realm_user": [str(realm_user.pk)]},
        )

    def test_update_user_put_patch_body_request_event(self):
        _, realm_user = force_realm_user(realm=self.realm)
        self.set_provision_realm()
        url = reverse("realms_public:scim_user", args=(self.realm.pk, realm_user.pk))
        with self.assertLogs("zentral.realms", "ERROR"):
            response, events = self._request_events(
                "put", url, self._patch_op({"op": "Replace", "path": "displayName", "value": "yolo"})
            )
        self.assertEqual(response.status_code, 400)
        # no patch_operations
        self._assert_request_event(
            events, "PUT", url,
            {"realm": self._realm_payload(),
             "resource_type": "User",
             "operation": "replace",
             "resource": {"pk": str(realm_user.pk)},
             "status": "failure",
             "status_code": 400,
             "error": {"scim_type": "invalidSyntax",
                       "detail": "Invalid input.",
                       "errors": [{"attribute": "schemas", "message": "Unsupported schemas"},
                                  {"attribute": "userName", "message": "This field is required."},
                                  {"attribute": "active", "message": "This field is required."}]}},
            {"realms_realm": [str(self.realm.pk)], "realm_user": [str(realm_user.pk)]},
        )

    @patch("zentral.contrib.mdm.inventory.update_realm_tags")
    def test_update_group_patch_request_event(self, update_realm_tags):
        group = force_realm_group(realm=self.realm)
        _, realm_user = force_realm_user(realm=self.realm)
        self.set_provision_realm()
        url = reverse("realms_public:scim_group", args=(self.realm.pk, group.pk))
        response, events = self._request_events(
            "patch", url, self._patch_op({"op": "Add", "path": "members", "value": [{"value": str(realm_user.pk)}]})
        )
        self.assertEqual(response.status_code, 204)
        self._assert_request_event(
            events, "PATCH", url,
            {"realm": self._realm_payload(),
             "resource_type": "Group",
             "operation": "patch",
             "resource": {"pk": str(group.pk)},
             "patch_operations": [{"op": "Add", "path": "members"}],
             "status": "success",
             "status_code": 204},
            {"realms_realm": [str(self.realm.pk)], "realms_realm_group": [str(group.pk)]},
        )

    def test_delete_user_request_event(self):
        _, realm_user = force_realm_user(realm=self.realm)
        self.set_provision_realm()
        url = reverse("realms_public:scim_user", args=(self.realm.pk, realm_user.pk))
        response, events = self._request_events("delete", url)
        self.assertEqual(response.status_code, 204)
        self._assert_request_event(
            events, "DELETE", url,
            {"realm": self._realm_payload(),
             "resource_type": "User",
             "operation": "delete",
             "resource": {"pk": str(realm_user.pk)},
             "status": "success",
             "status_code": 204},
            {"realms_realm": [str(self.realm.pk)], "realm_user": [str(realm_user.pk)]},
        )

    @patch("zentral.contrib.mdm.inventory.update_realm_tags")
    def test_delete_group_request_event(self, update_realm_tags):
        group = force_realm_group(realm=self.realm)
        self.set_provision_realm()
        url = reverse("realms_public:scim_group", args=(self.realm.pk, group.pk))
        response, events = self._request_events("delete", url)
        self.assertEqual(response.status_code, 204)
        self.assertFalse(RealmGroup.objects.filter(pk=group.pk).exists())
        self._assert_request_event(
            events, "DELETE", url,
            {"realm": self._realm_payload(),
             "resource_type": "Group",
             "operation": "delete",
             "resource": {"pk": str(group.pk)},
             "status": "success",
             "status_code": 204},
            {"realms_realm": [str(self.realm.pk)], "realms_realm_group": [str(group.pk)]},
        )

    def test_create_user_invalid_request_event(self):
        self.set_provision_realm()
        url = reverse("realms_public:scim_users", args=(self.realm.pk,))
        username = get_random_string(12)
        with self.assertLogs("zentral.realms.scim_views", "ERROR"):
            response, events = self._request_events("post", url, {"userName": username, "externalId": 1})
        self.assertEqual(response.status_code, 400)
        self._assert_request_event(
            events, "POST", url,
            {"realm": self._realm_payload(),
             "resource_type": "User",
             "operation": "create",
             "input": {"userName": username},
             "status": "failure",
             "status_code": 400,
             "error": {"scim_type": "invalidSyntax",
                       "detail": "Invalid input.",
                       "errors": [{"attribute": "schemas", "message": "This field is required."},
                                  {"attribute": "active", "message": "This field is required."}]}},
            {"realms_realm": [str(self.realm.pk)]},
        )

    def test_create_user_nested_errors_request_event(self):
        self.set_provision_realm()
        url = reverse("realms_public:scim_users", args=(self.realm.pk,))
        data = self._user_data()
        # DRF gives a list of messages for most attributes, but an object for a list that is not a list,
        # and an object by index for the items of a list: a list of messages, or an object
        data["schemas"] = "urn:ietf:params:scim:schemas:core:2.0:User"
        data["emails"].extend([None, {"primary": False}])
        with self.assertLogs("zentral.realms.scim_views", "ERROR"):
            response, events = self._request_events("post", url, data)
        self.assertEqual(response.status_code, 400)
        self._assert_request_event(
            events, "POST", url,
            {"realm": self._realm_payload(),
             "resource_type": "User",
             "operation": "create",
             "input": {"userName": data["userName"], "externalId": data["externalId"]},
             "status": "failure",
             "status_code": 400,
             "error": {"scim_type": "invalidSyntax",
                       "detail": "Invalid input.",
                       "errors": [{"attribute": "schemas",
                                   "message": 'Expected a list of items but got type "str".'},
                                  {"attribute": "emails.1", "message": "This field may not be null."},
                                  {"attribute": "emails.2.value", "message": "This field is required."}]}},
            {"realms_realm": [str(self.realm.pk)]},
        )

    def test_update_group_put_invalid_request_event(self):
        group = force_realm_group(realm=self.realm)
        self.set_provision_realm()
        url = reverse("realms_public:scim_group", args=(self.realm.pk, group.pk))
        with self.assertLogs("zentral.realms.scim_views", "ERROR"):
            response, events = self._request_events("put", url, [{"displayName": get_random_string(12)}])
        self.assertEqual(response.status_code, 400)
        self._assert_request_event(
            events, "PUT", url,
            {"realm": self._realm_payload(),
             "resource_type": "Group",
             "operation": "replace",
             "resource": {"pk": str(group.pk)},
             "status": "failure",
             "status_code": 400,
             "error": {"scim_type": "invalidSyntax",
                       "detail": "Invalid input.",
                       "errors": [{"message": "Invalid data. Expected a dictionary, but got list."}]}},
            {"realms_realm": [str(self.realm.pk)], "realms_realm_group": [str(group.pk)]},
        )

    def test_create_user_conflict_request_event(self):
        _, realm_user = force_realm_user(realm=self.realm)
        self.set_provision_realm()
        url = reverse("realms_public:scim_users", args=(self.realm.pk,))
        data = self._user_data(username=realm_user.username)
        response, events = self._request_events("post", url, data)
        self.assertEqual(response.status_code, 409)
        self._assert_request_event(
            events, "POST", url,
            {"realm": self._realm_payload(),
             "resource_type": "User",
             "operation": "create",
             "input": {"userName": realm_user.username, "externalId": data["externalId"]},
             "status": "failure",
             "status_code": 409,
             "error": {"scim_type": "uniqueness", "detail": "A user with this userName already exists."}},
            {"realms_realm": [str(self.realm.pk)]},
        )

    def test_unknown_user_request_event(self):
        self.set_provision_realm()
        realm_user_pk = str(uuid.uuid4())
        url = reverse("realms_public:scim_user", args=(self.realm.pk, realm_user_pk))
        response, events = self._request_events("get", url)
        self.assertEqual(response.status_code, 404)
        self._assert_request_event(
            events, "GET", url,
            {"realm": self._realm_payload(),
             "resource_type": "User",
             "operation": "get",
             "resource": {"pk": realm_user_pk},
             "status": "failure",
             "status_code": 404,
             "error": {"detail": "User not found."}},
            {"realms_realm": [str(self.realm.pk)], "realm_user": [realm_user_pk]},
        )

    def test_unknown_realm_request_event(self):
        self.set_provision_realm()
        url = reverse("realms_public:scim_groups", args=(uuid.uuid4(),))
        response, events = self._request_events("get", url)
        self.assertEqual(response.status_code, 404)
        self._assert_request_event(
            events, "GET", url,
            {"resource_type": "Group",
             "operation": "list",
             "list": {"start_index": 1, "count": 100},
             "status": "failure",
             "status_code": 404,
             "error": {"detail": "Unknown Realm."}},
        )

    def test_not_a_service_account_request_event(self):
        user = force_user()
        _, api_token = APIToken.objects.create_for_user(user=user)
        url = reverse("realms_public:scim_users", args=(self.realm.pk,))
        data = self._user_data()
        with patch("zentral.core.queues.backends.kombu.EventQueues.post_event") as post_event, \
             self.assertLogs("zentral.realms.scim_views", "WARNING") as cm:
            response = self.client.post(url, json.dumps(data), content_type="application/scim+json",
                                        HTTP_AUTHORIZATION=f"Bearer {api_token}")
        self.assertEqual(response.status_code, 403)
        self.assertEqual(
            cm.output,
            [f"WARNING:zentral.realms.scim_views:Permission denied: SCIM caller {user.pk} is not a service account"]
        )
        # the realm and the body are not read before the refusal
        self._assert_request_event(
            self._posted_request_events(post_event), "POST", url,
            {"resource_type": "User",
             "operation": "create",
             "status": "failure",
             "status_code": 403,
             "error": {"detail": "You do not have permission to perform this action."}},
            user=user,
        )

    def test_policy_refused_request_event(self):
        group = force_realm_group(realm=self.realm)
        url = reverse("realms_public:scim_group", args=(self.realm.pk, group.pk))
        data = {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"], "displayName": get_random_string(12)}
        with self.assertLogs("zentral.pbac.utils", "WARNING"):
            response, events = self._request_events("put", url, data)
        self.assertEqual(response.status_code, 403)
        self._assert_request_event(
            events, "PUT", url,
            {"realm": self._realm_payload(),
             "resource_type": "Group",
             "operation": "replace",
             "resource": {"pk": str(group.pk)},
             "status": "failure",
             "status_code": 403,
             "error": {"detail": "You do not have permission to perform this action."}},
            {"realms_realm": [str(self.realm.pk)], "realms_realm_group": [str(group.pk)]},
        )

    def test_policy_refused_body_not_parsed_request_event(self):
        url = reverse("realms_public:scim_users", args=(self.realm.pk,))
        with self.assertLogs("zentral.pbac.utils", "WARNING"), \
             patch("realms.scim_views.SCIMParser.parse") as parse:
            response, events = self._request_events("post", url, self._user_data())
        self.assertEqual(response.status_code, 403)
        # the event does not parse a body that the view did not read
        parse.assert_not_called()
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].payload["status_code"], 403)
        self.assertNotIn("input", events[0].payload)

    def test_unsupported_media_type_request_event(self):
        _, realm_user = force_realm_user(realm=self.realm)
        self.set_provision_realm()
        url = reverse("realms_public:scim_user", args=(self.realm.pk, realm_user.pk))
        response, events = self._request_events("put", url, self._user_data(), content_type="text/plain")
        self.assertEqual(response.status_code, 415)
        self._assert_request_event(
            events, "PUT", url,
            {"realm": self._realm_payload(),
             "resource_type": "User",
             "operation": "replace",
             "resource": {"pk": str(realm_user.pk)},
             "status": "failure",
             "status_code": 415,
             "error": {"detail": 'Unsupported media type "text/plain" in request.'}},
            {"realms_realm": [str(self.realm.pk)], "realm_user": [str(realm_user.pk)]},
        )

    def test_method_not_allowed_request_event(self):
        self.set_provision_realm()
        url = reverse("realms_public:scim_users", args=(self.realm.pk,))
        response, events = self._request_events("delete", url)
        self.assertEqual(response.status_code, 405)
        self._assert_request_event(
            events, "DELETE", url,
            {"realm": self._realm_payload(),
             "resource_type": "User",
             "status": "failure",
             "status_code": 405,
             "error": {"detail": 'Method "DELETE" not allowed.'}},
            {"realms_realm": [str(self.realm.pk)]},
        )

    def test_success_request_event_after_commit(self):
        self.set_provision_realm()
        url = reverse("realms_public:scim_users", args=(self.realm.pk,))
        with patch("zentral.core.queues.backends.kombu.EventQueues.post_event") as post_event:
            with self.captureOnCommitCallbacks() as callbacks:
                response = self.post(url, self._user_data())
            self.assertEqual(response.status_code, 201)
            # the commit can fail
            self.assertEqual(self._posted_request_events(post_event), [])
            for callback in callbacks:
                callback()
        events = self._posted_request_events(post_event)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].payload["status_code"], 201)

    def test_unauthorized_no_request_event(self):
        url = reverse("realms_public:scim_users", args=(self.realm.pk,))
        for headers in ({}, {"HTTP_AUTHORIZATION": "Bearer yolo"}):
            with self.subTest(headers=headers), \
                 patch("zentral.core.queues.backends.kombu.EventQueues.post_event") as post_event:
                response = self.client.post(url, json.dumps(self._user_data()), content_type="application/scim+json",
                                            **headers)
                self.assertEqual(response.status_code, 401)
                post_event.assert_not_called()

    def test_authentication_error_no_request_event(self):
        url = reverse("realms_public:scim_users", args=(self.realm.pk,))
        with patch("zentral.core.queues.backends.kombu.EventQueues.post_event") as post_event, \
             patch("accounts.models.APITokenManager.get_active_with_key",
                   side_effect=ValueError("yolo")) as get_active_with_key, \
             self.assertLogs("django.request", "ERROR"), \
             self.assertRaisesMessage(ValueError, "yolo"):
            self.get(url)
        # the event does not run the authentication again
        get_active_with_key.assert_called_once()
        post_event.assert_not_called()

    def test_server_error_request_event(self):
        self.set_provision_realm()
        url = reverse("realms_public:scim_users", args=(self.realm.pk,))
        data = self._user_data()
        with patch("zentral.core.queues.backends.kombu.EventQueues.post_event") as post_event, \
             patch.object(SCIMUser, "save", side_effect=ValueError("yolo")), \
             self.assertLogs("django.request", "ERROR"), \
             self.assertRaisesMessage(ValueError, "yolo"):
            self.post(url, data)
        self._assert_request_event(
            self._posted_request_events(post_event), "POST", url,
            {"realm": self._realm_payload(),
             "resource_type": "User",
             "operation": "create",
             "input": {"userName": data["userName"], "externalId": data["externalId"]},
             "status": "failure",
             "status_code": 500},
            {"realms_realm": [str(self.realm.pk)]},
        )

    @override_settings(DATA_UPLOAD_MAX_MEMORY_SIZE=10)
    def test_body_too_large_request_event(self):
        self.set_provision_realm()
        url = reverse("realms_public:scim_users", args=(self.realm.pk,))
        with self.assertLogs("zentral.realms.scim_views", "WARNING") as cm:
            response, events = self._request_events("post", url, self._user_data())
        self.assertEqual(
            cm.output,
            ["WARNING:zentral.realms.scim_views:Invalid SCIM request: RequestDataTooBig: "
             "Request body exceeded settings.DATA_UPLOAD_MAX_MEMORY_SIZE."]
        )
        self.assertEqual(response.status_code, 413)
        self.assertEqual(
            response.json(),
            {"detail": "Request body too large.",
             "schemas": ["urn:ietf:params:scim:api:messages:2.0:Error"],
             "status": 413}
        )
        self._assert_request_event(
            events, "POST", url,
            {"realm": self._realm_payload(),
             "resource_type": "User",
             "operation": "create",
             "status": "failure",
             "status_code": 413,
             "error": {"detail": "Request body too large."}},
            {"realms_realm": [str(self.realm.pk)]},
        )

    @override_settings(DATA_UPLOAD_MAX_NUMBER_FIELDS=2)
    def test_too_many_query_parameters_no_request_event(self):
        self.set_provision_realm()
        url = reverse("realms_public:scim_users", args=(self.realm.pk,))
        with self.assertLogs("zentral.realms.scim_views", "WARNING") as cm:
            response, events = self._request_events("get", url, {"startIndex": 1, "count": 2, "yolo": "fomo"})
        self.assertEqual(
            cm.output,
            ["WARNING:zentral.realms.scim_views:Invalid SCIM request: TooManyFieldsSent: "
             "The number of GET/POST parameters exceeded settings.DATA_UPLOAD_MAX_NUMBER_FIELDS."]
        )
        self.assertEqual(response.status_code, 400)
        self.assertEqual(
            response.json(),
            {"detail": "Invalid request.",
             "schemas": ["urn:ietf:params:scim:api:messages:2.0:Error"],
             "status": 400}
        )
        # DRF reads the query string to select the renderer, before the authentication
        self.assertEqual(events, [])

    # provisionRealm

    def test_user_with_provision_realm_refused(self):
        user = force_user()
        user.groups.set([self.group])
        _, api_token = APIToken.objects.create_for_user(user=user)
        # no type test in the policy: the engine alone would allow the user
        self.set_policy(
            f'permit (principal in Role::"{self.group.pk}", action == Realms::Action::"provisionRealm", resource);'
        )
        with self.assertLogs("zentral.realms.scim_views", "WARNING") as cm:
            response = self.client.get(reverse("realms_public:scim_users", args=(self.realm.pk,)),
                                       HTTP_AUTHORIZATION=f"Bearer {api_token}")
        self.assertEqual(response.status_code, 403)
        self.assertEqual(
            cm.output,
            [f"WARNING:zentral.realms.scim_views:Permission denied: SCIM caller {user.pk} is not a service account"]
        )

    def test_legacy_realm_permissions_refused(self):
        self.set_permissions(*LEGACY_REALM_PERMS)
        with self.assertLogs("zentral.pbac.utils", "WARNING") as cm:
            response = self.get(reverse("realms_public:scim_users", args=(self.realm.pk,)))
        self.assertEqual(response.status_code, 403)
        self.assertEqual(len(cm.output), 1)
        self.assertIn('Realms::Action::"provisionRealm"', cm.output[0])

    def test_provision_realm_on_another_realm(self):
        other_realm = force_realm()
        other_realm.scim_enabled = True
        other_realm.save()
        self.set_provision_realm(other_realm)
        with self.assertLogs("zentral.pbac.utils", "WARNING"):
            response = self.get(reverse("realms_public:scim_users", args=(self.realm.pk,)))
        self.assertEqual(response.status_code, 403)
        response = self.get(reverse("realms_public:scim_users", args=(other_realm.pk,)))
        self.assertEqual(response.status_code, 200)

    def test_provision_realm_bare_action(self):
        self.set_policy(f'permit (principal in Role::"{self.group.pk}", action, resource);')
        response = self.get(reverse("realms_public:scim_users", args=(self.realm.pk,)))
        self.assertEqual(response.status_code, 200)

    def test_provision_realm_not_in_the_admin_actions(self):
        self.set_policy(
            f'permit (principal in Role::"{self.group.pk}", action in Action::"GlobalAdminActions", resource);'
        )
        with self.assertLogs("zentral.pbac.utils", "WARNING"):
            response = self.get(reverse("realms_public:scim_users", args=(self.realm.pk,)))
        self.assertEqual(response.status_code, 403)

    def test_provision_realm_forbid_on_the_realm(self):
        self.set_policy(
            f'permit (principal in Role::"{self.group.pk}", action == Realms::Action::"provisionRealm", resource);\n'
            f'forbid (principal, action, resource == Realms::Realm::"{self.realm.pk}");'
        )
        with self.assertLogs("zentral.pbac.utils", "WARNING"):
            response = self.get(reverse("realms_public:scim_users", args=(self.realm.pk,)))
        self.assertEqual(response.status_code, 403)

    def test_provision_realm_forbid_on_another_action(self):
        self.set_policy(
            f'permit (principal in Role::"{self.group.pk}", action == Realms::Action::"provisionRealm", resource);\n'
            'forbid (principal, action == Realms::Action::"createRealmUser", resource);'
        )
        response = self.get(reverse("realms_public:scim_users", args=(self.realm.pk,)))
        self.assertEqual(response.status_code, 200)

    # pagination

    def test_users_pagination(self):
        realm_users = [force_realm_user(realm=self.realm)[1] for _ in range(3)]
        self.set_provision_realm()
        response = self.get(reverse("realms_public:scim_users", args=(self.realm.pk,)),
                            {"startIndex": 2, "count": 1})
        self.assertEqual(response.status_code, 200)
        response_json = response.json()
        self.assertEqual(response_json["totalResults"], 3)
        self.assertEqual(response_json["startIndex"], 2)
        self.assertEqual(response_json["itemsPerPage"], 1)
        self.assertEqual([r["id"] for r in response_json["Resources"]], [str(realm_users[1].pk)])

    def test_users_pagination_count_zero(self):
        force_realm_user(realm=self.realm)
        self.set_provision_realm()
        response = self.get(reverse("realms_public:scim_users", args=(self.realm.pk,)),
                            {"startIndex": -1, "count": -1})
        self.assertEqual(response.status_code, 200)
        response_json = response.json()
        self.assertEqual(response_json["totalResults"], 1)
        self.assertEqual(response_json["startIndex"], 1)
        self.assertEqual(response_json["itemsPerPage"], 0)
        self.assertEqual(response_json["Resources"], [])

    def test_users_pagination_invalid_params(self):
        force_realm_user(realm=self.realm)
        self.set_provision_realm()
        response = self.get(reverse("realms_public:scim_users", args=(self.realm.pk,)),
                            {"startIndex": "yolo", "count": "fomo"})
        self.assertEqual(response.status_code, 200)
        response_json = response.json()
        self.assertEqual(response_json["startIndex"], 1)
        self.assertEqual(response_json["itemsPerPage"], 1)

    # Entra ID

    def _entra_user(self, username=None, email=None):
        username = username or get_random_string(12)
        return {
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User",
                        "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"],
            "externalId": get_random_string(12),
            "userName": username,
            "active": True,
            "addresses": None,
            "displayName": "Joy Young",
            "emails": [{"type": "work", "value": email or f"{username}@zentral.com", "primary": True}],
            "meta": {"resourceType": "User"},
            "name": {"familyName": "Young", "givenName": "Joy"},
            "phoneNumbers": None,
            "preferredLanguage": None,
            "title": None,
            "department": None,
            "manager": None,
            "roles": [],
        }

    # enterprise manager

    def test_create_user_entra_manager_forms(self):
        self.set_provision_realm()
        for manager in ("26118915-6090-4610-87e4-49d8ca9f808d",
                        [{"$ref": None, "value": "26118915-6090-4610-87e4-49d8ca9f808d"}],
                        {"value": "26118915-6090-4610-87e4-49d8ca9f808d"}):
            data = self._entra_user()
            data["urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"] = {
                "department": "IT",
                "manager": manager,
            }
            response = self.post(reverse("realms_public:scim_users", args=(self.realm.pk,)), data)
            self.assertEqual(response.status_code, 201)

    # create

    def test_create_user_entra(self):
        data = self._entra_user()
        self.set_provision_realm()
        response = self.post(reverse("realms_public:scim_users", args=(self.realm.pk,)), data)
        self.assertEqual(response.status_code, 201)
        realm_user = RealmUser.objects.get(realm=self.realm, username=data["userName"])
        self.assertEqual(realm_user.scim_external_id, data["externalId"])
        self.assertEqual(realm_user.email, data["emails"][0]["value"])
        self.assertEqual(realm_user.first_name, "Joy")
        self.assertEqual(realm_user.last_name, "Young")

    def test_create_user_entra_no_emails_no_name(self):
        data = self._entra_user()
        data.pop("emails")
        data.pop("name")
        data["displayName"] = None
        data["urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"] = {"department": None, "manager": None}
        self.set_provision_realm()
        response = self.post(reverse("realms_public:scim_users", args=(self.realm.pk,)), data)
        self.assertEqual(response.status_code, 201)
        realm_user = RealmUser.objects.get(realm=self.realm, username=data["userName"])
        self.assertEqual(realm_user.email, "")
        self.assertEqual(realm_user.first_name, "")
        self.assertEqual(realm_user.realmemail_set.count(), 0)

    def test_create_user_entra_null_emails(self):
        data = self._entra_user()
        data["emails"] = None
        self.set_provision_realm()
        response = self.post(reverse("realms_public:scim_users", args=(self.realm.pk,)), data)
        self.assertEqual(response.status_code, 201)

    @patch("zentral.contrib.mdm.inventory.update_realm_tags")
    def test_create_group_entra(self, update_realm_tags):
        self.set_provision_realm()
        display_name = get_random_string(12)
        response = self.post(
            reverse("realms_public:scim_groups", args=(self.realm.pk,)),
            {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group",
                         "http://schemas.microsoft.com/2006/11/ResourceManagement/ADSCIM/2.0/Group"],
             "externalId": str(uuid.uuid4()),
             "displayName": display_name,
             "meta": {"resourceType": "Group"}}
        )
        self.assertEqual(response.status_code, 201)
        self.assertEqual(response.json()["members"], [])
        self.assertTrue(RealmGroup.objects.filter(realm=self.realm, display_name=display_name).exists())

    def test_create_group_invalid_member(self):
        self.set_provision_realm()
        response = self.post(
            reverse("realms_public:scim_groups", args=(self.realm.pk,)),
            {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
             "displayName": get_random_string(12),
             "members": [{"value": "yolo"}]}
        )
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json()["scimType"], "invalidSyntax")

    # full name

    def test_create_user_display_name_before_formatted_name(self):
        data = self._entra_user()
        data["name"]["formatted"] = "Joy B. Young"
        self.set_provision_realm()
        response = self.post(reverse("realms_public:scim_users", args=(self.realm.pk,)), data)
        self.assertEqual(response.status_code, 201)
        realm_user = RealmUser.objects.get(realm=self.realm, username=data["userName"])
        self.assertEqual(realm_user.full_name, "Joy Young")

    def test_create_user_formatted_name(self):
        data = self._entra_user()
        data.pop("displayName")
        data["name"]["formatted"] = "Joy B. Young"
        self.set_provision_realm()
        response = self.post(reverse("realms_public:scim_users", args=(self.realm.pk,)), data)
        self.assertEqual(response.status_code, 201)
        realm_user = RealmUser.objects.get(realm=self.realm, username=data["userName"])
        self.assertEqual(realm_user.full_name, "Joy B. Young")

    def test_update_user_display_name_before_formatted_name(self):
        _, realm_user = force_realm_user(realm=self.realm)
        self.set_provision_realm()
        url = reverse("realms_public:scim_user", args=(self.realm.pk, realm_user.pk))
        for display_name, formatted, full_name in (("Joy Young", "Joy B. Young", "Joy Young"),
                                                   (None, "Joy B. Young", "Joy B. Young"),
                                                   (None, None, "")):
            data = self._entra_user(username=realm_user.username)
            data["displayName"] = display_name
            if formatted:
                data["name"]["formatted"] = formatted
            response = self.put(url, data)
            self.assertEqual(response.status_code, 200)
            realm_user.refresh_from_db()
            self.assertEqual(realm_user.full_name, full_name)

    # filters

    def test_users_external_id_filter(self):
        force_realm_user(realm=self.realm)
        _, user = force_realm_user(realm=self.realm)
        self.set_provision_realm()
        response = self.get(reverse("realms_public:scim_users", args=(self.realm.pk,)),
                            {"filter": f'externalid EQ "{user.scim_external_id}"'})
        self.assertEqual(response.status_code, 200)
        response_json = response.json()
        self.assertEqual(response_json["totalResults"], 1)
        self.assertEqual(response_json["Resources"][0]["id"], str(user.pk))

    def test_users_filter_escaped_quote(self):
        _, user = force_realm_user(realm=self.realm)
        user.username = 'un"deux'
        user.save()
        self.set_provision_realm()
        response = self.get(reverse("realms_public:scim_users", args=(self.realm.pk,)),
                            {"filter": 'userName eq "un\\"deux"'})
        self.assertEqual(response.status_code, 200)
        self.assertEqual([r["id"] for r in response.json()["Resources"]], [str(user.pk)])

    def test_users_filter_unescaped_backslash(self):
        _, user = force_realm_user(realm=self.realm)
        user.username = "CORP\\tom"
        user.save()
        self.set_provision_realm()
        response = self.get(reverse("realms_public:scim_users", args=(self.realm.pk,)),
                            {"filter": 'userName eq "CORP\\tom"'})
        self.assertEqual(response.status_code, 200)
        self.assertEqual([r["id"] for r in response.json()["Resources"]], [str(user.pk)])

    def test_users_filter_escaped_backslash(self):
        _, user = force_realm_user(realm=self.realm)
        user.scim_external_id = "CORP\\tom"
        user.save()
        self.set_provision_realm()
        response = self.get(reverse("realms_public:scim_users", args=(self.realm.pk,)),
                            {"filter": 'externalId eq "CORP\\\\tom"'})
        self.assertEqual(response.status_code, 200)
        self.assertEqual([r["id"] for r in response.json()["Resources"]], [str(user.pk)])

    def test_users_filter_unknown_attribute(self):
        self.set_provision_realm()
        response = self.get(reverse("realms_public:scim_users", args=(self.realm.pk,)),
                            {"filter": 'displayName eq "yolo"'})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json()["scimType"], "invalidFilter")

    def test_users_entra_test_connection(self):
        self.set_provision_realm()
        response = self.get(reverse("realms_public:scim_users", args=(self.realm.pk,)),
                            {"filter": f'userName eq "{uuid.uuid4()}"'})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.json(),
            {'Resources': [],
             'itemsPerPage': 0,
             'schemas': ['urn:ietf:params:scim:api:messages:2.0:ListResponse'],
             'startIndex': 1,
             'totalResults': 0}
        )

    def test_groups_external_id_filter(self):
        force_realm_group(realm=self.realm)
        group = force_realm_group(realm=self.realm)
        self.set_provision_realm()
        response = self.get(reverse("realms_public:scim_groups", args=(self.realm.pk,)),
                            {"filter": f'externalId eq "{group.scim_external_id}"'})
        self.assertEqual(response.status_code, 200)
        self.assertEqual([r["id"] for r in response.json()["Resources"]], [str(group.pk)])

    # excluded attributes

    def test_groups_excluded_members(self):
        group = force_realm_group(realm=self.realm)
        force_realm_user(realm=self.realm, group=group)
        self.set_provision_realm()
        response = self.get(reverse("realms_public:scim_groups", args=(self.realm.pk,)),
                            {"excludedAttributes": "members",
                             "filter": f'displayName eq "{group.display_name}"'})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.json()["Resources"],
            [{'displayName': group.display_name,
              'externalId': group.scim_external_id,
              'id': str(group.pk),
              'meta': {'created': self.serialize_datetime(group.created_at),
                       'last_modified': self.serialize_datetime(group.updated_at),
                       'location': f'https://zentral/public/realms/{self.realm.pk}/scim/v2/Groups/{group.pk}',
                       'resourceType': 'Group'},
              'schemas': ['urn:ietf:params:scim:schemas:core:2.0:Group']}]
        )

    def test_group_get_excluded_members(self):
        group = force_realm_group(realm=self.realm)
        force_realm_user(realm=self.realm, group=group)
        self.set_provision_realm()
        response = self.get(reverse("realms_public:scim_group", args=(self.realm.pk, group.pk)),
                            {"excludedAttributes": "displayName, Members"})
        self.assertEqual(response.status_code, 200)
        self.assertNotIn("members", response.json())

    # update user patch

    def _patch_op(self, *operations):
        return {"schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
                "Operations": list(operations)}

    def test_update_user_patch_unauthorized(self):
        _, realm_user = force_realm_user(realm=self.realm)
        response = self.patch(reverse("realms_public:scim_user", args=(self.realm.pk, realm_user.pk)),
                              {}, include_token=False)
        self.assertEqual(response.status_code, 401)

    def test_update_user_patch_permission_denied(self):
        _, realm_user = force_realm_user(realm=self.realm)
        self.set_permissions(*LEGACY_REALM_PERMS)
        response = self.patch(reverse("realms_public:scim_user", args=(self.realm.pk, realm_user.pk)),
                              self._patch_op({"op": "Replace", "path": "active", "value": "False"}))
        self.assertEqual(response.status_code, 403)
        realm_user.refresh_from_db()
        self.assertTrue(realm_user.scim_active)

    def test_update_user_patch_not_found(self):
        self.set_provision_realm()
        response = self.patch(reverse("realms_public:scim_user", args=(self.realm.pk, uuid.uuid4())),
                              self._patch_op({"op": "Replace", "path": "active", "value": "False"}))
        self.assertEqual(response.status_code, 404)

    def test_update_user_patch_entra(self):
        _, realm_user = force_realm_user(realm=self.realm, email_count=1)
        scim_updated_at = realm_user.scim_updated_at
        user_to_update = force_user(username=realm_user.username, active=True, remote=True)
        self.realm.enabled_for_login = True
        self.realm.save()
        username = get_random_string(12)
        email = f"{username}@zentral.com"
        family_name = get_random_string(12)
        self.set_provision_realm()
        response = self.patch(
            reverse("realms_public:scim_user", args=(self.realm.pk, realm_user.pk)),
            self._patch_op(
                {"op": "Replace", "path": 'emails[type eq "work"].value', "value": email},
                {"op": "Replace", "path": "name.familyName", "value": family_name},
                {"op": "Replace", "path": "userName", "value": username},
                {"op": "Replace", "path": "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:employeeNumber",
                 "value": "1234"},
                {"op": "Add", "path": "title", "value": "Boss"},
                {"op": "Add", "path": 'addresses[type eq "work"].locality', "value": "Paris"},
                {"op": "Replace", "path": "active", "value": "False"},
            )
        )
        self.assertEqual(response.status_code, 200)
        realm_user.refresh_from_db()
        self.assertEqual(
            response.json(),
            {'active': False,
             'displayName': f'{realm_user.first_name} {family_name}',
             'emails': [{'primary': True,
                         'type': 'work',
                         'value': email}],
             'groups': [],
             'externalId': realm_user.scim_external_id,
             'id': str(realm_user.pk),
             'meta': {'created': self.serialize_datetime(realm_user.created_at),
                      'last_modified': self.serialize_datetime(realm_user.updated_at),
                      'location': f'https://zentral/public/realms/{self.realm.pk}/scim/v2/Users/{realm_user.pk}',
                      'resourceType': 'User'},
             'name': {'familyName': family_name,
                      'formatted': f'{realm_user.first_name} {family_name}',
                      'givenName': realm_user.first_name},
             'schemas': ['urn:ietf:params:scim:schemas:core:2.0:User'],
             'userName': username}
        )
        self.assertEqual(realm_user.email, email)
        self.assertEqual(realm_user.full_name, "")
        self.assertFalse(realm_user.scim_active)
        self.assertTrue(scim_updated_at < realm_user.scim_updated_at)
        user_to_update.refresh_from_db()
        self.assertEqual(user_to_update.username, username)
        self.assertEqual(user_to_update.email, email)
        self.assertEqual(user_to_update.last_name, family_name)
        self.assertFalse(user_to_update.is_active)

    def test_update_user_patch_entra_aadoptscim062020(self):
        _, realm_user = force_realm_user(realm=self.realm, email_count=1)
        self.set_provision_realm()
        response = self.patch(
            reverse("realms_public:scim_user", args=(self.realm.pk, realm_user.pk)),
            self._patch_op(
                {"op": "replace",
                 "value": {"displayName": "Trois Quatre",
                           "name.givenName": "Trois",
                           "name.familyName": "Quatre",
                           "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:employeeNumber": "1234"}},
                {"op": "replace", "path": "active", "value": False},
            )
        )
        self.assertEqual(response.status_code, 200)
        realm_user.refresh_from_db()
        self.assertEqual(realm_user.full_name, "Trois Quatre")
        self.assertEqual(realm_user.first_name, "Trois")
        self.assertEqual(realm_user.last_name, "Quatre")
        self.assertFalse(realm_user.scim_active)

    def test_update_user_patch_okta_deactivation(self):
        _, realm_user = force_realm_user(realm=self.realm, email_count=1)
        self.set_provision_realm()
        response = self.patch(reverse("realms_public:scim_user", args=(self.realm.pk, realm_user.pk)),
                              self._patch_op({"op": "replace", "value": {"active": False}}))
        self.assertEqual(response.status_code, 200)
        realm_user.refresh_from_db()
        self.assertFalse(realm_user.scim_active)
        self.assertEqual(realm_user.realmemail_set.count(), 1)

    def test_update_user_patch_display_name_kept(self):
        _, realm_user = force_realm_user(realm=self.realm)
        realm_user.full_name = "Un Deux"
        realm_user.save()
        self.set_provision_realm()
        response = self.patch(reverse("realms_public:scim_user", args=(self.realm.pk, realm_user.pk)),
                              self._patch_op({"op": "Replace", "path": "name.givenName", "value": "Trois"},
                                             {"op": "Replace", "path": "name.formatted", "value": "Trois Deux"}))
        self.assertEqual(response.status_code, 200)
        realm_user.refresh_from_db()
        self.assertEqual(realm_user.first_name, "Trois")
        self.assertEqual(realm_user.full_name, "Un Deux")
        response = self.patch(reverse("realms_public:scim_user", args=(self.realm.pk, realm_user.pk)),
                              self._patch_op({"op": "Replace", "path": "displayName", "value": "Quatre"}))
        self.assertEqual(response.status_code, 200)
        realm_user.refresh_from_db()
        self.assertEqual(realm_user.full_name, "Quatre")

    def test_update_user_patch_remove_names(self):
        _, realm_user = force_realm_user(realm=self.realm)
        self.set_provision_realm()
        response = self.patch(reverse("realms_public:scim_user", args=(self.realm.pk, realm_user.pk)),
                              self._patch_op({"op": "Remove", "path": "name.givenName"},
                                             {"op": "Remove", "path": "name.familyName"}))
        self.assertEqual(response.status_code, 200)
        realm_user.refresh_from_db()
        self.assertEqual(realm_user.first_name, "")
        self.assertEqual(realm_user.last_name, "")

    def test_update_user_patch_attribute_name_case(self):
        _, realm_user = force_realm_user(realm=self.realm)
        realm_user.first_name = ""
        realm_user.save()
        first_name = get_random_string(12)
        self.set_provision_realm()
        # RFC 7644: the attribute names are case insensitive. The stored user has no givenName
        response = self.patch(reverse("realms_public:scim_user", args=(self.realm.pk, realm_user.pk)),
                              self._patch_op({"op": "Add", "path": "Name.GivenName", "value": first_name}))
        self.assertEqual(response.status_code, 200)
        realm_user.refresh_from_db()
        self.assertEqual(realm_user.first_name, first_name)

    def test_update_user_patch_remove_name(self):
        _, realm_user = force_realm_user(realm=self.realm)
        self.set_provision_realm()
        response = self.patch(reverse("realms_public:scim_user", args=(self.realm.pk, realm_user.pk)),
                              self._patch_op({"op": "Remove", "path": "name"}))
        self.assertEqual(response.status_code, 200)
        realm_user.refresh_from_db()
        self.assertEqual(realm_user.first_name, "")
        self.assertEqual(realm_user.last_name, "")
        self.assertEqual(response.json()["name"], {"formatted": realm_user.username})

    def test_update_user_patch_remove_external_id(self):
        _, realm_user = force_realm_user(realm=self.realm)
        self.assertIsNotNone(realm_user.scim_external_id)
        self.set_provision_realm()
        response = self.patch(reverse("realms_public:scim_user", args=(self.realm.pk, realm_user.pk)),
                              self._patch_op({"op": "Remove", "path": "externalId"}))
        self.assertEqual(response.status_code, 200)
        realm_user.refresh_from_db()
        self.assertIsNone(realm_user.scim_external_id)
        self.assertIsNone(response.json()["externalId"])

    def test_update_user_patch_remove_work_email(self):
        _, realm_user = force_realm_user(realm=self.realm, email_count=1)
        self.set_provision_realm()
        response = self.patch(reverse("realms_public:scim_user", args=(self.realm.pk, realm_user.pk)),
                              self._patch_op({"op": "Remove", "path": 'emails[type eq "work"].value'}))
        self.assertEqual(response.status_code, 200)
        realm_user.refresh_from_db()
        self.assertEqual(realm_user.email, "")
        self.assertEqual(realm_user.realmemail_set.count(), 0)
        self.assertEqual(response.json()["emails"], [])

    def test_update_user_patch_first_work_email(self):
        _, realm_user = force_realm_user(realm=self.realm)
        self.assertEqual(realm_user.realmemail_set.count(), 0)
        email = f"{get_random_string(12)}@zentral.com"
        self.set_provision_realm()
        response = self.patch(reverse("realms_public:scim_user", args=(self.realm.pk, realm_user.pk)),
                              self._patch_op({"op": "Add", "path": 'emails[type eq "work"].value', "value": email}))
        self.assertEqual(response.status_code, 200)
        realm_user.refresh_from_db()
        self.assertEqual(realm_user.email, email)
        realm_email = realm_user.realmemail_set.get()
        self.assertEqual((realm_email.type, realm_email.email, realm_email.primary), ("work", email, False))

    def test_update_user_patch_email_attributes(self):
        _, realm_user = force_realm_user(realm=self.realm, email_count=1)
        email = realm_user.email
        self.set_provision_realm()
        response = self.patch(
            reverse("realms_public:scim_user", args=(self.realm.pk, realm_user.pk)),
            self._patch_op({"op": "Replace", "path": f'emails[value eq "{email}"]',
                            "value": {"primary": False, "type": "home"}})
        )
        self.assertEqual(response.status_code, 200)
        realm_email = realm_user.realmemail_set.get()
        self.assertEqual((realm_email.email, realm_email.primary, realm_email.type), (email, False, "home"))

    def test_update_user_patch_replace_without_value(self):
        _, realm_user = force_realm_user(realm=self.realm, email_count=1)
        self.set_provision_realm()
        response = self.patch(reverse("realms_public:scim_user", args=(self.realm.pk, realm_user.pk)),
                              self._patch_op({"op": "Replace", "path": "emails"}))
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json()["scimType"], "invalidValue")
        self.assertEqual(realm_user.realmemail_set.count(), 1)

    def test_update_user_patch_unhashable_email_value(self):
        _, realm_user = force_realm_user(realm=self.realm, email_count=1)
        self.set_provision_realm()
        with self.assertLogs("zentral.realms.scim_views", "ERROR"):
            response = self.patch(reverse("realms_public:scim_user", args=(self.realm.pk, realm_user.pk)),
                                  self._patch_op({"op": "Add", "path": "emails",
                                                  "value": [{"type": "home", "value": {"un": "deux"}}]}))
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json()["scimType"], "invalidValue")
        self.assertEqual(realm_user.realmemail_set.count(), 1)

    def test_update_user_patch_enterprise_schema(self):
        _, realm_user = force_realm_user(realm=self.realm, email_count=1)
        self.set_provision_realm()
        response = self.patch(
            reverse("realms_public:scim_user", args=(self.realm.pk, realm_user.pk)),
            self._patch_op(
                {"op": "Add", "path": "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User",
                 "value": {"department": "IT", "manager": {"value": "26118915-6090-4610-87e4-49d8ca9f808d"}}},
                {"op": "Replace",
                 "value": {"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User": {"employeeNumber": "1"},
                           "active": False}},
            )
        )
        self.assertEqual(response.status_code, 200)
        realm_user.refresh_from_db()
        self.assertFalse(realm_user.scim_active)

    def test_update_user_patch_entra_manager_forms(self):
        _, realm_user = force_realm_user(realm=self.realm, email_count=1)
        self.set_provision_realm()
        for manager in ("26118915-6090-4610-87e4-49d8ca9f808d",
                        [{"$ref": None, "value": "26118915-6090-4610-87e4-49d8ca9f808d"}]):
            response = self.patch(
                reverse("realms_public:scim_user", args=(self.realm.pk, realm_user.pk)),
                self._patch_op({"op": "Add",
                                "path": "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:manager",
                                "value": manager})
            )
            self.assertEqual(response.status_code, 200)

    def test_update_user_patch_invalid_request(self):
        _, realm_user = force_realm_user(realm=self.realm)
        self.set_provision_realm()
        response = self.patch(reverse("realms_public:scim_user", args=(self.realm.pk, realm_user.pk)),
                              {"Operations": [{"op": "Replace", "path": "active", "value": False}]})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(
            response.json(),
            {'detail': 'Missing PatchOp schema.',
             'schemas': ['urn:ietf:params:scim:api:messages:2.0:Error'],
             'scimType': 'invalidSyntax',
             'status': 400}
        )

    def test_update_user_patch_invalid_value(self):
        _, realm_user = force_realm_user(realm=self.realm)
        self.set_provision_realm()
        with self.assertLogs("zentral.realms.scim_views", "ERROR"):
            response = self.patch(reverse("realms_public:scim_user", args=(self.realm.pk, realm_user.pk)),
                                  self._patch_op({"op": "Remove", "path": "userName"}))
        self.assertEqual(response.status_code, 400)
        self.assertEqual(
            response.json(),
            {'detail': 'Invalid input.',
             'schemas': ['urn:ietf:params:scim:api:messages:2.0:Error'],
             'scimType': 'invalidValue',
             'status': 400}
        )

    def test_update_user_patch_username_conflict(self):
        _, realm_user = force_realm_user(realm=self.realm)
        _, other_realm_user = force_realm_user(realm=self.realm)
        self.set_provision_realm()
        response = self.patch(reverse("realms_public:scim_user", args=(self.realm.pk, realm_user.pk)),
                              self._patch_op({"op": "Replace", "path": "userName",
                                              "value": other_realm_user.username}))
        self.assertEqual(response.status_code, 409)
        self.assertEqual(response.json()["scimType"], "uniqueness")

    def test_update_user_patch_local_user_credentials(self):
        _, realm_user = force_realm_user(realm=self.realm)
        user_to_update = force_user(email=realm_user.email, active=True)
        username = user_to_update.username
        email = user_to_update.email
        self.realm.enabled_for_login = True
        self.realm.save()
        self.set_provision_realm()
        response = self.patch(
            reverse("realms_public:scim_user", args=(self.realm.pk, realm_user.pk)),
            self._patch_op({"op": "Replace", "path": "userName", "value": get_random_string(12)},
                           {"op": "Add", "path": 'emails[type eq "work"].value',
                            "value": f"{get_random_string(12)}@zentral.com"},
                           {"op": "Replace", "path": "active", "value": "False"})
        )
        self.assertEqual(response.status_code, 200)
        user_to_update.refresh_from_db()
        self.assertEqual(user_to_update.username, username)
        self.assertEqual(user_to_update.email, email)
        self.assertFalse(user_to_update.is_active)

    # update group patch

    def test_update_group_patch_unauthorized(self):
        group = force_realm_group(realm=self.realm)
        response = self.patch(reverse("realms_public:scim_group", args=(self.realm.pk, group.pk)),
                              {}, include_token=False)
        self.assertEqual(response.status_code, 401)

    def test_update_group_patch_permission_denied(self):
        group = force_realm_group(realm=self.realm)
        display_name = group.display_name
        self.set_permissions(*LEGACY_REALM_PERMS)
        response = self.patch(reverse("realms_public:scim_group", args=(self.realm.pk, group.pk)),
                              self._patch_op({"op": "Replace", "path": "displayName", "value": "yolo"}))
        self.assertEqual(response.status_code, 403)
        group.refresh_from_db()
        self.assertEqual(group.display_name, display_name)

    def test_update_group_patch_not_found(self):
        self.set_provision_realm()
        response = self.patch(reverse("realms_public:scim_group", args=(self.realm.pk, uuid.uuid4())),
                              self._patch_op({"op": "Replace", "path": "displayName", "value": "yolo"}))
        self.assertEqual(response.status_code, 404)

    @patch("zentral.contrib.mdm.inventory.update_realm_tags")
    def test_update_group_patch_display_name(self, update_realm_tags):
        group = force_realm_group(realm=self.realm)
        _, realm_user = force_realm_user(realm=self.realm, group=group)
        display_name = get_random_string(12)
        self.set_provision_realm()
        response = self.patch(reverse("realms_public:scim_group", args=(self.realm.pk, group.pk)),
                              self._patch_op({"op": "Replace", "path": "displayName", "value": display_name}))
        self.assertEqual(response.status_code, 204)
        self.assertEqual(response.content, b"")
        group.refresh_from_db()
        self.assertEqual(group.display_name, display_name)
        self.assertEqual(list(group.realmuser_set.all()), [realm_user])
        update_realm_tags.assert_not_called()

    @patch("zentral.contrib.mdm.inventory.update_realm_tags")
    def test_update_group_patch_okta_rename(self, update_realm_tags):
        group = force_realm_group(realm=self.realm)
        display_name = get_random_string(12)
        self.set_provision_realm()
        response = self.patch(reverse("realms_public:scim_group", args=(self.realm.pk, group.pk)),
                              self._patch_op({"op": "replace", "value": {"id": str(group.pk),
                                                                         "displayName": display_name}}))
        self.assertEqual(response.status_code, 204)
        group.refresh_from_db()
        self.assertEqual(group.display_name, display_name)

    @patch("zentral.contrib.mdm.inventory.update_realm_tags")
    def test_update_group_patch_add_members(self, update_realm_tags):
        group = force_realm_group(realm=self.realm)
        _, member = force_realm_user(realm=self.realm, group=group)
        _, realm_user = force_realm_user(realm=self.realm)
        child_group = force_realm_group(realm=self.realm)
        self.set_provision_realm()
        response = self.patch(
            reverse("realms_public:scim_group", args=(self.realm.pk, group.pk)),
            self._patch_op({"op": "Add", "path": "members", "value": [
                {"$ref": None, "value": str(realm_user.pk)},
                {"$ref": None, "value": str(child_group.pk)},
            ]})
        )
        self.assertEqual(response.status_code, 204)
        self.assertEqual(set(group.realmuser_set.all()), {member, realm_user})
        child_group.refresh_from_db()
        self.assertEqual(child_group.parent, group)
        self.assertEqual(len(update_realm_tags.call_args_list), 1)
        args = update_realm_tags.call_args_list[0].args
        self.assertEqual(args[0], self.realm)
        self.assertIsInstance(args[1], Request)

    @patch("zentral.contrib.mdm.inventory.update_realm_tags")
    def test_update_group_patch_remove_members(self, update_realm_tags):
        group = force_realm_group(realm=self.realm)
        _, member = force_realm_user(realm=self.realm, group=group)
        _, removed_member = force_realm_user(realm=self.realm, group=group)
        child_group = force_realm_group(realm=self.realm, parent=group)
        self.set_provision_realm()
        response = self.patch(
            reverse("realms_public:scim_group", args=(self.realm.pk, group.pk)),
            self._patch_op(
                {"op": "Remove", "path": "members", "value": [{"$ref": None, "value": str(removed_member.pk)}]},
                {"op": "remove", "path": f'members[value eq "{child_group.pk}"]'},
            )
        )
        self.assertEqual(response.status_code, 204)
        self.assertEqual(list(group.realmuser_set.all()), [member])
        child_group.refresh_from_db()
        self.assertIsNone(child_group.parent)
        self.assertEqual(len(update_realm_tags.call_args_list), 1)

    @patch("zentral.contrib.mdm.inventory.update_realm_tags")
    def test_update_group_patch_remove_all_members(self, update_realm_tags):
        group = force_realm_group(realm=self.realm)
        force_realm_user(realm=self.realm, group=group)
        child_group = force_realm_group(realm=self.realm, parent=group)
        self.set_provision_realm()
        response = self.patch(reverse("realms_public:scim_group", args=(self.realm.pk, group.pk)),
                              self._patch_op({"op": "Remove", "path": "members"}))
        self.assertEqual(response.status_code, 204)
        self.assertEqual(group.realmuser_set.count(), 0)
        child_group.refresh_from_db()
        self.assertIsNone(child_group.parent)
        self.assertEqual(len(update_realm_tags.call_args_list), 1)

    @patch("zentral.contrib.mdm.inventory.update_realm_tags")
    def test_update_group_patch_locks_child_groups(self, update_realm_tags):
        group = force_realm_group(realm=self.realm)
        force_realm_group(realm=self.realm, parent=group)
        self.set_provision_realm()
        with CaptureQueriesContext(connection) as ctx:
            response = self.patch(reverse("realms_public:scim_group", args=(self.realm.pk, group.pk)),
                                  self._patch_op({"op": "Replace", "path": "displayName",
                                                  "value": get_random_string(12)}))
        self.assertEqual(response.status_code, 204)
        child_group_queries = [query["sql"] for query in ctx.captured_queries
                               if 'FROM "realms_realmgroup"' in query["sql"] and '"parent_id" =' in query["sql"]]
        # the first one reads the members of the PATCH
        self.assertIn("FOR UPDATE", child_group_queries[0])

    @patch("zentral.contrib.mdm.inventory.update_realm_tags")
    def test_update_group_patch_invalid_member(self, update_realm_tags):
        group = force_realm_group(realm=self.realm)
        self.set_provision_realm()
        with self.assertLogs("zentral.realms.scim_views", "ERROR"):
            response = self.patch(reverse("realms_public:scim_group", args=(self.realm.pk, group.pk)),
                                  self._patch_op({"op": "Add", "path": "members", "value": [{"value": "yolo"}]}))
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json()["scimType"], "invalidValue")
        update_realm_tags.assert_not_called()

    @patch("zentral.contrib.mdm.inventory.update_realm_tags")
    def test_update_group_patch_unhashable_member_value(self, update_realm_tags):
        group = force_realm_group(realm=self.realm)
        _, member = force_realm_user(realm=self.realm, group=group)
        self.set_provision_realm()
        response = self.patch(reverse("realms_public:scim_group", args=(self.realm.pk, group.pk)),
                              self._patch_op({"op": "Remove", "path": "members", "value": [{"value": ["yolo"]}]}))
        self.assertEqual(response.status_code, 204)
        self.assertEqual(list(group.realmuser_set.all()), [member])
        with self.assertLogs("zentral.realms.scim_views", "ERROR"):
            response = self.patch(reverse("realms_public:scim_group", args=(self.realm.pk, group.pk)),
                                  self._patch_op({"op": "Add", "path": "members", "value": [{"value": {"a": 1}}]}))
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json()["scimType"], "invalidValue")
        update_realm_tags.assert_not_called()

    def test_update_group_patch_remove_external_id(self):
        group = force_realm_group(realm=self.realm)
        self.assertIsNotNone(group.scim_external_id)
        self.set_provision_realm()
        response = self.patch(reverse("realms_public:scim_group", args=(self.realm.pk, group.pk)),
                              self._patch_op({"op": "Remove", "path": "externalId"}))
        self.assertEqual(response.status_code, 204)
        group.refresh_from_db()
        self.assertIsNone(group.scim_external_id)

    def test_update_group_patch_display_name_conflict(self):
        group = force_realm_group(realm=self.realm)
        other_group = force_realm_group(realm=self.realm)
        self.set_provision_realm()
        response = self.patch(reverse("realms_public:scim_group", args=(self.realm.pk, group.pk)),
                              self._patch_op({"op": "Replace", "path": "displayName",
                                              "value": other_group.display_name}))
        self.assertEqual(response.status_code, 409)

    # email type

    def test_create_user_email_without_type(self):
        data = self._user_data()
        email = data["emails"][0]["value"]
        other_email = f"{get_random_string(12)}@zentral.com"
        data["emails"] = [{"primary": True, "value": email},
                          {"type": None, "value": other_email}]
        self.set_provision_realm()
        response = self.post(reverse("realms_public:scim_users", args=(self.realm.pk,)), data)
        self.assertEqual(response.status_code, 201)
        realm_user = RealmUser.objects.get(pk=response.json()["id"])
        self.assertEqual(realm_user.email, email)
        self.assertEqual(sorted(realm_user.realmemail_set.values_list("email", "type")),
                         sorted([(email, "work"), (other_email, "work")]))
        self.assertEqual({e["type"] for e in response.json()["emails"]}, {"work"})

    def test_update_user_put_email_without_type(self):
        _, realm_user = force_realm_user(realm=self.realm, email_count=1)
        email = realm_user.email
        realm_user.realmemail_set.update(type="home")
        other_email = f"{get_random_string(12)}@zentral.com"
        response = self._put_update_user(realm_user, realm_user.username, email, True,
                                         emails=[{"primary": True, "value": email},
                                                 {"type": None, "value": other_email}])
        self.assertEqual(response.status_code, 200)
        self.assertEqual(sorted(realm_user.realmemail_set.values_list("email", "type")),
                         sorted([(email, "work"), (other_email, "work")]))

    def test_update_user_patch_work_email_without_type(self):
        self.set_provision_realm()
        response = self.post(reverse("realms_public:scim_users", args=(self.realm.pk,)),
                             self._user_data() | {"emails": [{"value": f"{get_random_string(12)}@zentral.com"}]})
        self.assertEqual(response.status_code, 201)
        realm_user = RealmUser.objects.get(pk=response.json()["id"])
        email = f"{get_random_string(12)}@zentral.com"
        response = self.patch(reverse("realms_public:scim_user", args=(self.realm.pk, realm_user.pk)),
                              self._patch_op({"op": "Replace", "path": 'emails[type eq "work"].value',
                                              "value": email}))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(list(realm_user.realmemail_set.values_list("email", "type")), [(email, "work")])


class SCIMFirstLinkRaceTestCase(TransactionTestCase):
    def test_two_first_links_of_the_same_user(self):
        realm = force_realm(enabled_for_login=True)
        realm.scim_enabled = True
        realm.save()
        _, realm_user1 = force_realm_user(realm=realm)
        user = force_user(email=realm_user1.email, remote=True)
        _, realm_user2 = force_realm_user(realm=realm)
        RealmUser.objects.filter(pk=realm_user2.pk).update(email=user.email)
        linked = threading.Event()
        release = threading.Event()
        self.addCleanup(release.set)
        results = {}

        def first_link(key, realm_user, wait_for=None, wait=None):
            try:
                if wait_for:
                    wait_for.wait(timeout=10)
                with transaction.atomic():
                    # the lock of the SCIM views: the realm user only, not its realm
                    locked_realm_user = (RealmUser.objects.select_related("realm")
                                                          .select_for_update(of=("self",))
                                                          .get(pk=realm_user.pk))
                    scim_user = SCIMUser(realm=realm, resource=locked_realm_user, request=None)
                    results[key] = scim_user.get_user_for_update()
                    locked_realm_user.save()
                    if wait:
                        linked.set()
                        wait.wait(timeout=10)
            except Exception as exception:
                results[f"{key}_error"] = exception
            finally:
                linked.set()
                connections.close_all()

        thread1 = threading.Thread(target=first_link, args=("first", realm_user1), kwargs={"wait": release})
        thread2 = threading.Thread(target=first_link, args=("second", realm_user2), kwargs={"wait_for": linked})
        with self.assertLogs("zentral.realms.scim", level="WARNING") as cm:
            thread1.start()
            thread2.start()
            # give the second first link the time to block on the user lock before the first one commits
            thread2.join(timeout=1)
            self.assertTrue(thread2.is_alive(), "the second first link did not wait for the first one")
            release.set()
            thread1.join(timeout=10)
            thread2.join(timeout=10)
        self.assertFalse(thread1.is_alive())
        self.assertFalse(thread2.is_alive())
        self.assertEqual(cm.output, [f"WARNING:zentral.realms.scim:Realm user {realm_user2.pk} not linked: "
                                     "the matching users have other realm users"])
        self.assertEqual(results, {"first": user, "second": None})
        realm_user1.refresh_from_db()
        self.assertEqual(realm_user1.user, user)
        realm_user2.refresh_from_db()
        self.assertIsNone(realm_user2.user)
