import html
import json
from io import BytesIO
from unittest.mock import Mock, patch

from django.contrib.auth.models import Group
from django.test import TestCase
from django.urls import reverse
from django.utils import timezone
from django.utils.crypto import get_random_string
from ldap import LDAPError

from accounts.models import User
from realms.backends.registry import backend_classes
from realms.forms import AddRealmUserToGroupForm
from realms.models import (
    Realm,
    RealmAuthenticationSession,
    RealmGroup,
    RealmGroupMapping,
    RealmUserGroupMembership,
    RoleMapping,
)
from tests.zentral_test_utils.login_case import LoginCase
from zentral.conf import settings
from zentral.core.events.base import AuditEvent
from .utils import (
    force_group,
    force_realm,
    force_realm_authentication_session,
    force_realm_group,
    force_realm_group_mapping,
    force_realm_user,
    force_role_mapping,
    force_user,
)


class RealmViewsTestCase(TestCase, LoginCase):
    maxDiff = None

    @classmethod
    def setUpTestData(cls):
        # ui user
        cls.ui_user = User.objects.create_user(get_random_string(12),
                                               "{}@zentral.io".format(get_random_string(12)),
                                               get_random_string(12),
                                               is_superuser=False)
        # ui group
        cls.ui_group = Group.objects.create(name=get_random_string(12))
        cls.ui_user.groups.set([cls.ui_group])

    # LoginCase implementation

    def _get_user(self):
        return self.ui_user

    def _get_group(self):
        return self.ui_group

    def _get_url_namespace(self):
        return "realms"

    def _promote_ui_user_to_superuser(self):
        self.ui_user.is_superuser = True
        self.ui_user.save()

    def _login_superuser(self):
        self._promote_ui_user_to_superuser()
        self.login()

    def _login_admin(self):
        self.login_with_policy('permit (principal, action in Action::"GlobalAdminActions", resource);')

    # index

    def test_index_permission_denied(self):
        self.login()
        response = self.client.get(reverse("realms:index"))
        self.assertEqual(response.status_code, 403)

    def test_index_zero_links(self):
        self.login("realms.add_realmgroup")
        response = self.client.get(reverse("realms:index"))
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "realms/index.html")
        for view_name in ("list", "groups", "users", "realm_group_mappings", "role_mappings"):
            self.assertNotContains(response, reverse(f"realms:{view_name}"))

    def test_index_all_links(self):
        self.login(
            "realms.view_realm",
            "realms.view_realmgroup",
            "realms.view_realmuser",
            "realms.view_realmgroupmapping",
            "realms.view_rolemapping"
        )
        response = self.client.get(reverse("realms:index"))
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "realms/index.html")
        for view_name in ("list", "groups", "users", "realm_group_mappings", "role_mappings"):
            self.assertContains(response, reverse(f"realms:{view_name}"))

    # realm list

    def test_realm_list_permission_denied(self):
        self.login()
        response = self.client.get(reverse("realms:list"))
        self.assertEqual(response.status_code, 403)

    def test_realm_list_local_no_perms_no_create_links(self):
        self.login("realms.view_realm")
        realm = force_realm()
        response = self.client.get(reverse("realms:list"))
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "realms/realm_list.html")
        self.assertContains(response, realm.name)
        slugs = sorted(backend_classes.keys())
        self.assertEqual(slugs, ['ldap', 'openidc', 'saml'])
        for slug in backend_classes.keys():
            self.assertNotContains(response, reverse("realms:create", args=(slug,)))

    def test_realm_list_admin_no_create_links(self):
        self._login_admin()
        realm = force_realm()
        response = self.client.get(reverse("realms:list"))
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, realm.name)
        self.assertNotContains(response, reverse("realms:update", args=(realm.pk,)))
        for slug in backend_classes.keys():
            self.assertNotContains(response, reverse("realms:create", args=(slug,)))

    @patch("realms.middlewares.get_session")
    def test_realm_list_remote_session_superuser_no_create_links(self, get_session):
        realm, realm_user = force_realm_user()
        ras = RealmAuthenticationSession.objects.create(realm=realm, user=realm_user, callback="")
        get_session.return_value = ras
        self._login_superuser()
        response = self.client.get(reverse("realms:list"))
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "realms/realm_list.html")
        self.assertContains(response, realm.name)
        slugs = sorted(backend_classes.keys())
        self.assertEqual(slugs, ['ldap', 'openidc', 'saml'])
        for slug in backend_classes.keys():
            self.assertNotContains(response, reverse("realms:create", args=(slug,)))

    def test_realm_list_local_superuser_create_links(self):
        self._login_superuser()
        realm = force_realm()
        response = self.client.get(reverse("realms:list"))
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "realms/realm_list.html")
        self.assertContains(response, realm.name)
        slugs = sorted(backend_classes.keys())
        self.assertEqual(slugs, ['ldap', 'openidc', 'saml'])
        for slug in backend_classes.keys():
            self.assertContains(response, reverse("realms:create", args=(slug,)))
        self.assertContains(response, reverse("realms:update", args=(realm.pk,)))

    # create realm

    def test_create_realm_unknown_backend_permission_denied(self):
        self._login_admin()
        response = self.client.get(reverse("realms:create", args=("yolo",)))
        self.assertEqual(response.status_code, 403)

    def test_create_realm_permission_denied(self):
        self.login()
        response = self.client.get(reverse("realms:create", args=("openidc",)))
        self.assertEqual(response.status_code, 403)

    def test_create_realm_admin_permission_denied(self):
        self._login_admin()
        response = self.client.get(reverse("realms:create", args=("openidc",)))
        self.assertEqual(response.status_code, 403)

    @patch("realms.middlewares.get_session")
    def test_create_realm_remote_session_superuser_permission_denied(self, get_session):
        realm, realm_user = force_realm_user()
        ras = RealmAuthenticationSession.objects.create(realm=realm, user=realm_user, callback="")
        get_session.return_value = ras
        self._login_superuser()
        response = self.client.get(reverse("realms:create", args=("saml",)))
        self.assertEqual(response.status_code, 403)

    def test_create_realm_get(self):
        self._login_superuser()
        response = self.client.get(reverse("realms:create", args=("saml",)))
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "realms/realm_form.html")

    def test_create_realm_get_unknown_backend(self):
        self._login_superuser()
        response = self.client.get(reverse("realms:create", args=("yolo",)))
        self.assertEqual(response.status_code, 404)

    @patch("realms.backends.ldap.forms.get_ldap_connection")
    def test_create_ldap_realm_post(self, get_ldap_connection):
        conn = Mock()
        get_ldap_connection.return_value = conn
        payload = {
            k: get_random_string(12)
            for k in ("name", "username_claim", "host", "bind_dn", "bind_password", "users_base_dn")
        }
        self._login_superuser()
        response = self.client.post(reverse("realms:create", args=("ldap",)), payload, follow=True)
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "realms/realm_detail.html")
        self.assertContains(response, payload["name"])
        realm = Realm.objects.get(name=payload["name"])
        self.assertEqual(realm.username_claim, payload["username_claim"])
        for k in ("host", "bind_dn", "bind_password", "users_base_dn"):
            self.assertEqual(realm.config[k], payload[k])
            self.assertContains(response, payload[k])
        get_ldap_connection.assert_called_once_with(payload["host"])
        conn.simple_bind_s.assert_called_once_with(payload["bind_dn"], payload["bind_password"])

    def test_create_openidc_realm_post(self):
        payload = {
            "name": get_random_string(12),
            "username_claim": get_random_string(12),
            "login_session_expiry": 1200,
            "discovery_url": "https://example.com",
            "client_id": "1234",
            "client_secret": "5678",
            "extra_scopes": "un,deux",
        }
        self._login_superuser()
        response = self.client.post(reverse("realms:create", args=("openidc",)), payload, follow=True)
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "realms/realm_detail.html")
        self.assertContains(response, payload["name"])
        realm = Realm.objects.get(name=payload["name"])
        self.assertEqual(realm.login_session_expiry, payload["login_session_expiry"])
        self.assertEqual(realm.username_claim, payload["username_claim"])
        for k in ("discovery_url", "client_id", "client_secret"):
            self.assertEqual(realm.config[k], payload[k])
            self.assertContains(response, payload[k])
        self.assertEqual(realm.config["extra_scopes"], ["un", "deux"])

    def test_create_saml_realm_post_could_not_read_saml_metadata_file(self):
        metadata_file = BytesIO(b"\xe9")
        metadata_file.name = "yolo.metadata"
        payload = {
            "name": get_random_string(12),
            "username_claim": get_random_string(12),
            "login_session_expiry": 1200,
            "metadata_file": metadata_file,
            "enabled_for_login": "on",
            "allow_idp_initiated_login": "on"
        }
        self._login_superuser()
        response = self.client.post(reverse("realms:create", args=("saml",)), payload, follow=True)
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "realms/realm_form.html")
        self.assertFormError(response.context["form"], "metadata_file", "Could not read SAML metadata file")

    @patch("realms.backends.saml.forms.Saml2Client.prepare_for_authenticate")
    @patch("realms.backends.saml.forms.Saml2Config.load")
    def test_create_saml_realm_post(self, load, prepare_for_authenticate):
        metadata_file = BytesIO(b"yolo")
        metadata_file.name = "yolo.metadata"
        payload = {
            "name": get_random_string(12),
            "username_claim": get_random_string(12),
            "login_session_expiry": 1200,
            "metadata_file": metadata_file,
            "enabled_for_login": "on",
            "allow_idp_initiated_login": "on"
        }
        self._login_superuser()
        response = self.client.post(reverse("realms:create", args=("saml",)), payload, follow=True)
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "realms/realm_detail.html")
        self.assertContains(response, payload["name"])
        realm = Realm.objects.get(name=payload["name"])
        self.assertEqual(realm.login_session_expiry, payload["login_session_expiry"])
        self.assertEqual(realm.username_claim, payload["username_claim"])
        self.assertEqual(realm.config["idp_metadata"], "yolo")
        self.assertEqual(realm.config["allow_idp_initiated_login"], True)

    @patch("realms.backends.saml.forms.Saml2Client.prepare_for_authenticate")
    @patch("realms.backends.saml.forms.Saml2Config.load")
    def test_create_saml_realm_post_with_error(self, load, prepare_for_authenticate):
        metadata_file = BytesIO(b"yolo")
        metadata_file.name = "yolo.metadata"
        payload = {
            "name": get_random_string(12),
            "username_claim": get_random_string(12),
            "login_session_expiry": 1200,
            "allow_idp_initiated_login": "on"
        }
        self._login_superuser()
        response = self.client.post(reverse("realms:create", args=("saml",)), payload, follow=True)
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "realms/realm_form.html")
        self.assertContains(
            response,
            html.escape("'Allow IDP initiated login' only available if 'Enable for login' or 'User portal' is set")
        )

    # view realm

    def test_view_realm_permission_denied(self):
        realm = force_realm()
        self.login()
        response = self.client.get(reverse("realms:view", args=(realm.pk,)))
        self.assertEqual(response.status_code, 403)

    def test_view_realm_scim_root_url(self):
        realm = force_realm()
        realm.scim_enabled = True
        realm.save()
        self.login("realms.view_realm")
        response = self.client.get(reverse("realms:view", args=(realm.pk,)))
        self.assertEqual(response.status_code, 200)
        # the operator copies this URL into the IdP, it needs the scheme
        self.assertEqual(
            response.context["scim_root_url"],
            f'https://{settings["api"]["fqdn"]}'
            + reverse("realms_public:scim_resource_types", args=(realm.pk,)).replace("/ResourceTypes", "/")
        )

    def test_view_realm_no_scim_root_url(self):
        realm = force_realm()
        self.login("realms.view_realm")
        response = self.client.get(reverse("realms:view", args=(realm.pk,)))
        self.assertEqual(response.status_code, 200)
        self.assertNotIn("scim_root_url", response.context)

    def test_view_realm_no_link(self):
        realm = force_realm()
        self.login("realms.view_realm")
        response = self.client.get(reverse("realms:view", args=(realm.pk,)))
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "realms/realm_detail.html")
        self.assertNotContains(response, reverse("realms:create_realm_group_mapping"))
        self.assertNotContains(response, reverse("realms:create_role_mapping"))
        self.assertNotContains(response, reverse("realms:update", args=(realm.pk,)))

    def test_view_realm_superuser_update_link(self):
        realm = force_realm()
        self._login_superuser()
        response = self.client.get(reverse("realms:view", args=(realm.pk,)))
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, reverse("realms:update", args=(realm.pk,)))

    def test_view_realm_all_links(self):
        realm = force_realm()
        rmg = force_realm_group_mapping(realm=realm)
        rm = force_role_mapping(realm=realm)
        self._promote_ui_user_to_superuser()
        self.login(
            "realms.view_realm",
            "realms.add_realmgroupmapping",
            "realms.view_realmgroupmapping",
            "realms.add_rolemapping",
            "realms.view_rolemapping",
            "realms.change_realmgroupmapping",
            "realms.change_rolemapping",
        )
        response = self.client.get(reverse("realms:view", args=(realm.pk,)))
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "realms/realm_detail.html")
        self.assertContains(response, reverse("realms:create_realm_group_mapping"))
        self.assertContains(response, reverse("realms:update_realm_group_mapping", args=(rmg.pk,)))
        self.assertContains(response, reverse("realms:update_role_mapping", args=(rm.pk,)))
        self.assertContains(response, reverse("realms:create_role_mapping"))

    def _iter_realms_with_secrets(self):
        for backend, backend_class in backend_classes.items():
            realm = force_realm(backend=backend)
            secrets = {key: get_random_string(24) for key in backend_class.secret_config_keys}
            realm.config.update(secrets)
            realm.save()
            yield realm, list(secrets.values())

    def test_every_backend_but_saml_has_secrets(self):
        self.assertEqual(
            {backend: backend_class.secret_config_keys for backend, backend_class in backend_classes.items()},
            {"ldap": ("bind_password",), "openidc": ("client_secret",), "saml": ()}
        )

    def test_view_realm_local_superuser_secrets(self):
        self._login_superuser()
        for realm, secrets in self._iter_realms_with_secrets():
            response = self.client.get(reverse("realms:view", args=(realm.pk,)))
            self.assertEqual(response.status_code, 200)
            for secret in secrets:
                self.assertIn((secret, True), [(v, h) for _, v, h in response.context["backend_attributes"]])
                self.assertContains(response, secret)

    def _assert_no_secrets(self, response, secrets):
        self.assertEqual(response.status_code, 200)
        attributes = response.context["backend_attributes"]
        for secret in secrets:
            self.assertNotIn(secret, [v for _, v, _ in attributes])
            self.assertNotContains(response, secret)
        self.assertEqual(sum(1 for _, v, _ in attributes if v == "set"), len(secrets))

    @patch("realms.middlewares.get_session")
    def test_view_realm_remote_session_superuser_no_secrets(self, get_session):
        session_realm, realm_user = force_realm_user()
        get_session.return_value = RealmAuthenticationSession.objects.create(
            realm=session_realm, user=realm_user, callback=""
        )
        self._login_superuser()
        for realm, secrets in self._iter_realms_with_secrets():
            self._assert_no_secrets(self.client.get(reverse("realms:view", args=(realm.pk,))), secrets)

    def test_view_realm_view_perm_no_secrets(self):
        self.login("realms.view_realm")
        for realm, secrets in self._iter_realms_with_secrets():
            self._assert_no_secrets(self.client.get(reverse("realms:view", args=(realm.pk,))), secrets)

    def test_view_realm_admin_no_secrets(self):
        self._login_admin()
        for realm, secrets in self._iter_realms_with_secrets():
            self._assert_no_secrets(self.client.get(reverse("realms:view", args=(realm.pk,))), secrets)

    def test_view_realm_local_superuser_no_secret_set(self):
        self._login_superuser()
        for backend, backend_class in backend_classes.items():
            if not backend_class.secret_config_keys:
                continue
            realm = force_realm(backend=backend)
            for key in backend_class.secret_config_keys:
                realm.config.pop(key)
            realm.save()
            response = self.client.get(reverse("realms:view", args=(realm.pk,)))
            self.assertEqual(response.status_code, 200)
            attributes = response.context["backend_attributes"]
            self.assertNotIn(None, [v for _, v, _ in attributes])
            self.assertEqual([h for _, v, h in attributes if v == "-"],
                             [False] * len(backend_class.secret_config_keys))

    def test_view_realm_unknown_backend(self):
        realm = force_realm()
        Realm.objects.filter(pk=realm.pk).update(backend="unknown")
        self._login_superuser()
        response = self.client.get(reverse("realms:view", args=(realm.pk,)))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.context["backend_attributes"], [])
        self.assertNotContains(response, "yolo")
        self.assertNotContains(response, reverse("realms:update", args=(realm.pk,)))

    def test_update_realm_unknown_backend_not_found(self):
        realm = force_realm()
        Realm.objects.filter(pk=realm.pk).update(backend="unknown")
        self._login_superuser()
        response = self.client.get(reverse("realms:update", args=(realm.pk,)))
        self.assertEqual(response.status_code, 404)
        response = self.client.post(reverse("realms:update", args=(realm.pk,)), {"name": get_random_string(12)})
        self.assertEqual(response.status_code, 404)
        realm.refresh_from_db()
        self.assertEqual(realm.backend, "unknown")

    # update realm

    def test_update_realm_permission_denied(self):
        realm = force_realm()
        self.login()
        response = self.client.get(reverse("realms:update", args=(realm.pk,)))
        self.assertEqual(response.status_code, 403)

    def test_update_realm_admin_permission_denied(self):
        realm = force_realm()
        self._login_admin()
        response = self.client.get(reverse("realms:update", args=(realm.pk,)))
        self.assertEqual(response.status_code, 403)

    @patch("realms.middlewares.get_session")
    def test_update_realm_remote_session_superuser_permission_denied(self, get_session):
        realm, realm_user = force_realm_user()
        ras = RealmAuthenticationSession.objects.create(realm=realm, user=realm_user, callback="")
        get_session.return_value = ras
        self._login_superuser()
        response = self.client.get(reverse("realms:update", args=(realm.pk,)))
        self.assertEqual(response.status_code, 403)

    def test_update_realm_get(self):
        realm = force_realm()
        self._login_superuser()
        response = self.client.get(reverse("realms:update", args=(realm.pk,)))
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "realms/realm_form.html")

    @patch("realms.backends.ldap.forms.get_ldap_connection")
    def test_update_realm_post(self, get_ldap_connection):
        conn = Mock()
        get_ldap_connection.return_value = conn
        realm = force_realm()
        self._login_superuser()
        payload = {
            k: get_random_string(12)
            for k in ("name", "host", "bind_dn", "bind_password", "users_base_dn")
        }
        payload["username_claim"] = realm.username_claim
        response = self.client.post(reverse("realms:update", args=(realm.pk,)), payload, follow=True)
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "realms/realm_detail.html")
        realm.refresh_from_db()
        self.assertEqual(realm.name, payload["name"])
        self.assertContains(response, payload["name"])
        for k in ("host", "bind_dn", "bind_password", "users_base_dn"):
            self.assertEqual(realm.config[k], payload[k])
            self.assertContains(response, payload[k])
        get_ldap_connection.assert_called_once_with(payload["host"])
        conn.simple_bind_s.assert_called_once_with(payload["bind_dn"], payload["bind_password"])

    @patch("realms.backends.ldap.forms.get_ldap_connection")
    def test_update_realm_post_connection_ldap_error(self, get_ldap_connection):
        get_ldap_connection.side_effect = LDAPError({"info": "Yolo"})
        realm = force_realm()
        self._login_superuser()
        payload = {
            k: get_random_string(12)
            for k in ("name", "host", "bind_dn", "bind_password", "users_base_dn")
        }
        payload["username_claim"] = realm.username_claim
        response = self.client.post(reverse("realms:update", args=(realm.pk,)), payload, follow=True)
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "realms/realm_form.html")
        self.assertFormError(response.context["form"], "host", "Yolo")

    @patch("realms.backends.ldap.forms.get_ldap_connection")
    def test_update_realm_post_connection_unknown_error(self, get_ldap_connection):
        get_ldap_connection.side_effect = Exception("Fomo")
        realm = force_realm()
        self._login_superuser()
        payload = {
            k: get_random_string(12)
            for k in ("name", "host", "bind_dn", "bind_password", "users_base_dn")
        }
        payload["username_claim"] = realm.username_claim
        response = self.client.post(reverse("realms:update", args=(realm.pk,)), payload, follow=True)
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "realms/realm_form.html")
        self.assertFormError(response.context["form"], "host", "Fomo")

    @patch("realms.backends.ldap.forms.get_ldap_connection")
    def test_update_realm_post_simple_bind_ldap_error(self, get_ldap_connection):
        conn = Mock()
        conn.simple_bind_s.side_effect = LDAPError({"desc": "Yolo"})
        get_ldap_connection.return_value = conn
        realm = force_realm()
        self._login_superuser()
        payload = {
            k: get_random_string(12)
            for k in ("name", "host", "bind_dn", "bind_password", "users_base_dn")
        }
        payload["username_claim"] = realm.username_claim
        response = self.client.post(reverse("realms:update", args=(realm.pk,)), payload, follow=True)
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "realms/realm_form.html")
        self.assertFormError(response.context["form"], "bind_password", "Yolo")

    @patch("realms.backends.ldap.forms.get_ldap_connection")
    def test_update_realm_post_simple_bind_unknown_error(self, get_ldap_connection):
        conn = Mock()
        conn.simple_bind_s.side_effect = Exception("Fomo")
        get_ldap_connection.return_value = conn
        realm = force_realm()
        self._login_superuser()
        payload = {
            k: get_random_string(12)
            for k in ("name", "host", "bind_dn", "bind_password", "users_base_dn")
        }
        payload["username_claim"] = realm.username_claim
        response = self.client.post(reverse("realms:update", args=(realm.pk,)), payload, follow=True)
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "realms/realm_form.html")
        self.assertFormError(response.context["form"], "bind_password", "Fomo")

    # realm group mappings

    def test_realm_group_mappings_permission_denied(self):
        self.login()
        response = self.client.get(reverse("realms:realm_group_mappings"))
        self.assertEqual(response.status_code, 403)

    def test_realm_group_mappings(self):
        rgm = force_realm_group_mapping()
        self.login("realms.view_realmgroupmapping")
        response = self.client.get(reverse("realms:realm_group_mappings"))
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "realms/realmgroupmapping_list.html")
        self.assertContains(response, rgm.realm_group.realm.name)
        self.assertContains(response, rgm.realm_group.display_name)
        self.assertNotContains(response, rgm.realm_group.realm.get_absolute_url())
        self.assertNotContains(response, rgm.realm_group.get_absolute_url())
        self.assertNotContains(response, reverse("realms:create_realm_group_mapping"))
        self.assertNotContains(response, reverse("realms:update_realm_group_mapping", args=(rgm.pk,)))
        self.assertNotContains(response, reverse("realms:delete_realm_group_mapping", args=(rgm.pk,)))

    def test_realm_group_mappings_all_perms(self):
        rgm = force_realm_group_mapping()
        self._promote_ui_user_to_superuser()
        self.login(
            "realms.view_realmgroupmapping",
            "realms.add_realmgroupmapping",
            "realms.change_realmgroupmapping",
            "realms.delete_realmgroupmapping",
            "realms.view_realm",
            "realms.view_realmgroup",
        )
        response = self.client.get(reverse("realms:realm_group_mappings"))
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "realms/realmgroupmapping_list.html")
        self.assertContains(response, rgm.realm_group.realm.name)
        self.assertContains(response, rgm.realm_group.display_name)
        self.assertContains(response, rgm.realm_group.realm.get_absolute_url())
        self.assertContains(response, rgm.realm_group.get_absolute_url())
        self.assertContains(response, reverse("realms:create_realm_group_mapping"))
        self.assertContains(response, reverse("realms:update_realm_group_mapping", args=(rgm.pk,)))
        self.assertContains(response, reverse("realms:delete_realm_group_mapping", args=(rgm.pk,)))

    # create realm group mapping

    def test_create_realm_group_mapping_permission_denied(self):
        self.login()
        response = self.client.get(reverse("realms:create_realm_group_mapping"))
        self.assertEqual(response.status_code, 403)

    @patch("realms.middlewares.get_session")
    def test_create_realm_group_mapping_remote_user_permission_denied(self, get_session):
        realm, realm_user = force_realm_user()
        ras = RealmAuthenticationSession.objects.create(realm=realm, user=realm_user, callback="")
        get_session.return_value = ras
        self.login("realms.add_realmgroupmapping")
        response = self.client.get(reverse("realms:create_realm_group_mapping"))
        self.assertEqual(response.status_code, 403)

    def test_create_realm_group_mapping_get(self):
        self._promote_ui_user_to_superuser()
        self.login("realms.add_realmgroupmapping")
        response = self.client.get(reverse("realms:create_realm_group_mapping"))
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "realms/realmgroupmapping_form.html")

    def test_create_realm_group_mapping_post_no_separator(self):
        realm_group = force_realm_group()
        self._promote_ui_user_to_superuser()
        self.login("realms.add_realmgroupmapping", "realms.view_realmgroupmapping")
        response = self.client.post(
            reverse("realms:create_realm_group_mapping"),
            {"claim": "Yolo",
             "value": "Fomo",
             "realm_group": realm_group.pk},
            follow=True
        )
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "realms/realmgroupmapping_list.html")
        rgm_qs = RealmGroupMapping.objects.all()
        self.assertEqual(rgm_qs.count(), 1)
        rgm = rgm_qs.first()
        self.assertEqual(rgm.realm_group, realm_group)
        self.assertEqual(rgm.separator, "")
        self.assertContains(response, realm_group.realm.name)
        self.assertContains(response, realm_group.display_name)
        # a superuser has each permission
        self.assertContains(response, reverse("realms:update_realm_group_mapping", args=(rgm.pk,)))
        self.assertContains(response, realm_group.realm.get_absolute_url())
        self.assertContains(response, realm_group.get_absolute_url())

    def test_create_realm_group_mapping_post_separator_view_perm(self):
        self._promote_ui_user_to_superuser()
        self.login(
            "realms.add_realmgroupmapping",
            "realms.change_realmgroupmapping",
            "realms.view_realm",
            "realms.view_realmgroup",
            "realms.view_realmgroupmapping"
        )
        realm_group = force_realm_group()
        RoleMapping.objects.create(realm_group=realm_group, group=self.ui_group)
        separator = get_random_string(13)
        response = self.client.post(
            reverse("realms:create_realm_group_mapping"),
            {"claim": "Yolo",
             "separator": separator,
             "value": "Fomo",
             "realm_group": realm_group.pk},
            follow=True
        )
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "realms/realmgroupmapping_list.html")
        rgm_qs = RealmGroupMapping.objects.all()
        self.assertEqual(rgm_qs.count(), 1)
        rgm = rgm_qs.first()
        self.assertEqual(rgm.realm_group, realm_group)
        self.assertEqual(rgm.separator, separator)
        self.assertContains(response, realm_group.realm.name)
        self.assertContains(response, realm_group.display_name)
        self.assertContains(response, reverse("realms:update_realm_group_mapping", args=(rgm.pk,)))
        self.assertContains(response, realm_group.realm.get_absolute_url())
        self.assertContains(response, realm_group.get_absolute_url())

    def test_create_realm_group_mapping_post_superuser_role_not_held(self):
        self.ui_user.is_superuser = True
        self.ui_user.save()
        role_mapping = force_role_mapping()
        self.login()
        response = self.client.post(
            reverse("realms:create_realm_group_mapping"),
            {"claim": "Yolo",
             "value": "Fomo",
             "realm_group": role_mapping.realm_group.pk},
            follow=True
        )
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "realms/realmgroupmapping_list.html")
        self.assertEqual(RealmGroupMapping.objects.get().realm_group, role_mapping.realm_group)

    # update realm group mapping

    def test_update_realm_group_mapping_permission_denied(self):
        rgm = force_realm_group_mapping()
        self.login()
        response = self.client.get(reverse("realms:update_realm_group_mapping", args=(rgm.pk,)))
        self.assertEqual(response.status_code, 403)

    def test_update_realm_group_mapping_remote_user_permission_denied(self):
        rgm = force_realm_group_mapping()
        self.ui_user.is_remote = True
        self.ui_user.save()
        self.login("realms.change_realmgroupmapping")
        response = self.client.get(reverse("realms:update_realm_group_mapping", args=(rgm.pk,)))
        self.assertEqual(response.status_code, 403)

    def test_update_realm_group_mapping_get(self):
        rgm = force_realm_group_mapping()
        self._promote_ui_user_to_superuser()
        self.login("realms.change_realmgroupmapping")
        response = self.client.get(reverse("realms:update_realm_group_mapping", args=(rgm.pk,)))
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "realms/realmgroupmapping_form.html")

    def test_update_realm_group_mapping_post(self):
        rgm = force_realm_group_mapping()
        self._promote_ui_user_to_superuser()
        self.login(
            "realms.change_realmgroupmapping",
            "realms.view_realmgroupmapping"
        )
        realm_group = force_realm_group()
        separator = get_random_string(13)
        response = self.client.post(
            reverse("realms:update_realm_group_mapping", args=(rgm.pk,)),
            {"claim": "Yolo",
             "separator": separator,
             "value": "Fomo",
             "realm_group": realm_group.pk},
            follow=True
        )
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "realms/realmgroupmapping_list.html")
        rgm_qs = RealmGroupMapping.objects.all()
        self.assertEqual(rgm_qs.count(), 1)
        self.assertEqual(rgm_qs.first(), rgm)
        rgm.refresh_from_db()
        self.assertEqual(rgm.realm_group, realm_group)
        self.assertEqual(rgm.separator, separator)

    # delete realm group mapping

    def test_delete_realm_group_mapping_permission_denied(self):
        rgm = force_realm_group_mapping()
        self.login()
        response = self.client.get(reverse("realms:delete_realm_group_mapping", args=(rgm.pk,)))
        self.assertEqual(response.status_code, 403)

    def test_delete_realm_group_mapping_remote_user_permission_denied(self):
        rgm = force_realm_group_mapping()
        self.ui_user.is_remote = True
        self.ui_user.save()
        self.login("realms.delete_realmgroupmapping")
        response = self.client.get(reverse("realms:delete_realm_group_mapping", args=(rgm.pk,)))
        self.assertEqual(response.status_code, 403)

    def test_delete_realm_group_mapping_get(self):
        rgm = force_realm_group_mapping()
        self._promote_ui_user_to_superuser()
        self.login("realms.delete_realmgroupmapping")
        response = self.client.get(reverse("realms:delete_realm_group_mapping", args=(rgm.pk,)))
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "realms/realmgroupmapping_confirm_delete.html")

    def test_delete_realm_group_mapping_post(self):
        rgm = force_realm_group_mapping()
        self._promote_ui_user_to_superuser()
        self.login("realms.delete_realmgroupmapping", "realms.view_realmgroupmapping")
        response = self.client.post(reverse("realms:delete_realm_group_mapping", args=(rgm.pk,)), follow=True)
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "realms/realmgroupmapping_list.html")
        rgm_qs = RealmGroupMapping.objects.all()
        self.assertEqual(rgm_qs.count(), 0)

    # role mappings

    def test_role_mappings_permission_denied(self):
        self.login()
        response = self.client.get(reverse("realms:role_mappings"))
        self.assertEqual(response.status_code, 403)

    def test_role_mappings(self):
        rm = force_role_mapping()
        self.login("realms.view_rolemapping")
        response = self.client.get(reverse("realms:role_mappings"))
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "realms/rolemapping_list.html")
        self.assertContains(response, rm.realm_group.realm.name)
        self.assertContains(response, rm.realm_group.display_name)
        self.assertContains(response, rm.group.name)
        self.assertNotContains(response, rm.realm_group.realm.get_absolute_url())
        self.assertNotContains(response, rm.realm_group.get_absolute_url())
        self.assertNotContains(response, reverse("accounts:group", args=(rm.group.pk,)))
        self.assertNotContains(response, reverse("realms:create_role_mapping"))
        self.assertNotContains(response, reverse("realms:update_role_mapping", args=(rm.pk,)))
        self.assertNotContains(response, reverse("realms:delete_role_mapping", args=(rm.pk,)))

    def test_role_mappings_all_perms(self):
        rm = force_role_mapping()
        self._promote_ui_user_to_superuser()
        self.login(
            "auth.view_group",
            "realms.view_rolemapping",
            "realms.add_rolemapping",
            "realms.change_rolemapping",
            "realms.delete_rolemapping",
            "realms.view_realm",
            "realms.view_realmgroup",
        )
        response = self.client.get(reverse("realms:role_mappings"))
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "realms/rolemapping_list.html")
        self.assertContains(response, rm.realm_group.realm.name)
        self.assertContains(response, rm.realm_group.display_name)
        self.assertContains(response, rm.group.name)
        self.assertContains(response, rm.realm_group.realm.get_absolute_url())
        self.assertContains(response, rm.realm_group.get_absolute_url())
        self.assertContains(response, reverse("accounts:group", args=(rm.group.pk,)))
        self.assertContains(response, reverse("realms:create_role_mapping"))
        self.assertContains(response, reverse("realms:update_role_mapping", args=(rm.pk,)))
        self.assertContains(response, reverse("realms:delete_role_mapping", args=(rm.pk,)))

    # create role mapping

    def test_create_role_mapping_permission_denied(self):
        self.login()
        response = self.client.get(reverse("realms:create_role_mapping"))
        self.assertEqual(response.status_code, 403)

    @patch("realms.middlewares.get_session")
    def test_create_role_mapping_remote_user_permission_denied(self, get_session):
        realm, realm_user = force_realm_user()
        ras = RealmAuthenticationSession.objects.create(realm=realm, user=realm_user, callback="")
        get_session.return_value = ras
        self.login("realms.add_rolemapping")
        response = self.client.get(reverse("realms:create_role_mapping"))
        self.assertEqual(response.status_code, 403)

    def test_create_role_mapping_get(self):
        self._promote_ui_user_to_superuser()
        self.login("realms.add_rolemapping")
        response = self.client.get(reverse("realms:create_role_mapping"))
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "realms/rolemapping_form.html")

    def test_create_role_mapping_post(self):
        group = self.ui_group
        realm_group = force_realm_group()
        self._promote_ui_user_to_superuser()
        self.login("realms.add_rolemapping", "realms.view_rolemapping")
        response = self.client.post(
            reverse("realms:create_role_mapping"),
            {"group": group.pk,
             "realm_group": realm_group.pk},
            follow=True
        )
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "realms/rolemapping_list.html")
        rm_qs = RoleMapping.objects.all()
        self.assertEqual(rm_qs.count(), 1)
        rm = rm_qs.first()
        self.assertEqual(rm.group, group)
        self.assertEqual(rm.realm_group, realm_group)
        self.assertContains(response, realm_group.realm.name)
        self.assertContains(response, realm_group.display_name)
        self.assertContains(response, group.name)
        # a superuser has each permission
        self.assertContains(response, reverse("realms:update_role_mapping", args=(rm.pk,)))
        self.assertContains(response, realm_group.realm.get_absolute_url())
        self.assertContains(response, realm_group.get_absolute_url())
        self.assertContains(response, reverse("accounts:group", args=(group.pk,)))

    def test_create_role_mapping_superuser_role_not_held(self):
        self.ui_user.is_superuser = True
        self.ui_user.save()
        group = force_group()
        realm_group = force_realm_group()
        self.login()
        response = self.client.post(
            reverse("realms:create_role_mapping"),
            {"group": group.pk,
             "realm_group": realm_group.pk},
            follow=True
        )
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "realms/rolemapping_list.html")
        role_mapping = RoleMapping.objects.get()
        self.assertEqual(role_mapping.group, group)
        self.assertEqual(role_mapping.realm_group, realm_group)

    # update role mapping

    def test_update_role_mapping_permission_denied(self):
        rm = force_role_mapping()
        self.login()
        response = self.client.get(reverse("realms:update_role_mapping", args=(rm.pk,)))
        self.assertEqual(response.status_code, 403)

    def test_update_role_mapping_remote_user_permission_denied(self):
        rm = force_role_mapping()
        self.ui_user.is_remote = True
        self.ui_user.save()
        self.login("realms.change_rolemapping")
        response = self.client.get(reverse("realms:update_role_mapping", args=(rm.pk,)))
        self.assertEqual(response.status_code, 403)

    def test_update_role_mapping_get(self):
        rm = force_role_mapping()
        self._promote_ui_user_to_superuser()
        self.login("realms.change_rolemapping")
        response = self.client.get(reverse("realms:update_role_mapping", args=(rm.pk,)))
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "realms/rolemapping_form.html")

    def test_update_role_mapping_post(self):
        rm = force_role_mapping()
        self._promote_ui_user_to_superuser()
        self.login(
            "realms.change_rolemapping",
            "realms.view_rolemapping"
        )
        group = self.ui_group
        realm_group = force_realm_group()
        response = self.client.post(
            reverse("realms:update_role_mapping", args=(rm.pk,)),
            {"group": group.pk,
             "realm_group": realm_group.pk},
            follow=True
        )
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "realms/rolemapping_list.html")
        rm_qs = RoleMapping.objects.all()
        self.assertEqual(rm_qs.count(), 1)
        self.assertEqual(rm_qs.first(), rm)
        rm.refresh_from_db()
        self.assertEqual(rm.group, group)
        self.assertEqual(rm.realm_group, realm_group)

    # delete role mapping

    def test_delete_role_mapping_permission_denied(self):
        rm = force_role_mapping()
        self.login()
        response = self.client.get(reverse("realms:delete_role_mapping", args=(rm.pk,)))
        self.assertEqual(response.status_code, 403)

    def test_delete_role_mapping_remote_user_permission_denied(self):
        rm = force_role_mapping()
        self.ui_user.is_remote = True
        self.ui_user.save()
        self.login("realms.delete_rolemapping")
        response = self.client.get(reverse("realms:delete_role_mapping", args=(rm.pk,)))
        self.assertEqual(response.status_code, 403)

    def test_delete_role_mapping_get(self):
        rm = force_role_mapping()
        self._promote_ui_user_to_superuser()
        self.login("realms.delete_rolemapping")
        response = self.client.get(reverse("realms:delete_role_mapping", args=(rm.pk,)))
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "realms/rolemapping_confirm_delete.html")

    def test_delete_role_mapping_post(self):
        rm = force_role_mapping()
        self._promote_ui_user_to_superuser()
        self.login("realms.delete_rolemapping", "realms.view_rolemapping")
        response = self.client.post(reverse("realms:delete_role_mapping", args=(rm.pk,)), follow=True)
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "realms/rolemapping_list.html")
        rm_qs = RoleMapping.objects.all()
        self.assertEqual(rm_qs.count(), 0)

    # realm groups

    def test_realm_groups_permission_denied(self):
        self.login()
        response = self.client.get(reverse("realms:groups"))
        self.assertEqual(response.status_code, 403)

    def test_realm_groups(self):
        self.login("realms.view_realmgroup")
        group = force_realm_group()
        response = self.client.get(reverse("realms:groups"))
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "realms/realmgroup_list.html")
        self.assertContains(response, group.display_name)
        self.assertContains(response, group.get_absolute_url())
        self.assertContains(response, "Group (1)")
        self.assertNotContains(response, "We didn't find any item related to your search")

    def test_realm_groups_no_results(self):
        self.login("realms.view_realmgroup")
        group = force_realm_group()
        response = self.client.get(reverse("realms:groups"), {"display_name": get_random_string(12)})
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "realms/realmgroup_list.html")
        self.assertNotContains(response, group.display_name)
        self.assertNotContains(response, group.get_absolute_url())
        self.assertContains(response, "Groups (0)")
        self.assertContains(response, "We didn't find any item related to your search")

    def test_realm_groups_one_result_realm_link(self):
        self.login("realms.view_realm", "realms.view_realmgroup")
        force_realm_group()
        group = force_realm_group()
        response = self.client.get(reverse("realms:groups"), {"display_name": group.display_name.upper()[:6],
                                                              "realm": group.realm.pk})
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "realms/realmgroup_list.html")
        self.assertContains(response, group.display_name)
        self.assertContains(response, group.get_absolute_url())
        self.assertContains(response, group.realm.name)
        self.assertContains(response, group.realm.get_absolute_url())
        self.assertContains(response, "Group (1)")
        self.assertNotContains(response, "We didn't find any item related to your search")

    def test_realm_groups_one_result_no_realm_link(self):
        self.login("realms.view_realmgroup")
        force_realm_group()
        group = force_realm_group()
        response = self.client.get(reverse("realms:groups"), {"display_name": group.display_name.upper()[:6],
                                                              "realm": group.realm.pk})
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "realms/realmgroup_list.html")
        self.assertContains(response, group.display_name)
        self.assertContains(response, group.get_absolute_url())
        self.assertContains(response, group.realm.name)
        self.assertNotContains(response, group.realm.get_absolute_url())
        self.assertContains(response, "Group (1)")
        self.assertNotContains(response, "We didn't find any item related to your search")

    def test_realm_groups_update_delete_links(self):
        self._promote_ui_user_to_superuser()
        self.login("realms.view_realmgroup", "realms.change_realmgroup", "realms.delete_realmgroup")
        group = force_realm_group()
        response = self.client.get(reverse("realms:groups"))
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "realms/realmgroup_list.html")
        self.assertContains(response, reverse("realms:update_group", args=(group.pk,)))
        self.assertContains(response, reverse("realms:delete_group", args=(group.pk,)))

    def test_realm_groups_no_update_delete_links(self):
        self.login("realms.view_realmgroup")
        group = force_realm_group()
        response = self.client.get(reverse("realms:groups"))
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "realms/realmgroup_list.html")
        self.assertNotContains(response, reverse("realms:update_group", args=(group.pk,)))
        self.assertNotContains(response, reverse("realms:delete_group", args=(group.pk,)))

    # realm group

    def test_realm_group_permission_denied(self):
        group = force_realm_group()
        self.login("realms.view_realmuser")
        response = self.client.get(reverse("realms:group", args=(group.pk,)))
        self.assertEqual(response.status_code, 403)

    def test_realm_group_all_links(self):
        parent = force_realm_group()
        group = force_realm_group(realm=parent.realm, parent=parent)
        child = force_realm_group(realm=group.realm, parent=group)
        force_realm_user(realm=group.realm, group=group)
        self.login("realms.view_realm", "realms.view_realmgroup", "realms.view_realmuser")
        response = self.client.get(reverse("realms:group", args=(group.pk,)))
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "realms/realmgroup_detail.html")
        self.assertContains(response, group.display_name)
        self.assertContains(response, group.realm.name)
        self.assertContains(response, group.realm.get_absolute_url())
        self.assertContains(response, parent.get_absolute_url())
        self.assertContains(response, "Child (1)")
        self.assertContains(response, child.get_absolute_url())
        self.assertContains(response, "User (1)")
        self.assertContains(response, reverse("realms:users") + f"?realm={group.realm.pk}&realm_group={group.pk}")

    def test_realm_group_no_users_realm_links(self):
        group = force_realm_group()
        force_realm_user(realm=group.realm, group=group)
        self.login("realms.view_realmgroup")
        response = self.client.get(reverse("realms:group", args=(group.pk,)))
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "realms/realmgroup_detail.html")
        self.assertContains(response, group.display_name)
        self.assertContains(response, group.realm.name)
        self.assertNotContains(response, group.realm.get_absolute_url())
        self.assertContains(response, "Children (0)")
        self.assertContains(response, "User (1)")
        self.assertNotContains(response, reverse("realms:users") + f"?realm={group.realm.pk}&realm_group={group.pk}")

    # create realm group

    def test_create_realm_group_permission_denied(self):
        self.login("realms.view_realmuser")
        response = self.client.get(reverse("realms:create_group"))
        self.assertEqual(response.status_code, 403)

    def test_create_realm_group_get(self):
        self._promote_ui_user_to_superuser()
        self.login("realms.add_realmgroup")
        response = self.client.get(reverse("realms:create_group"))
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "realms/realmgroup_form.html")
        self.assertContains(response, "Create group")

    def test_create_realm_group_post(self):
        realm = force_realm()
        display_name = get_random_string(12)
        self._promote_ui_user_to_superuser()
        self.login("realms.add_realmgroup", "realms.view_realmgroup")
        response = self.client.post(
            reverse("realms:create_group"),
            {"realm": realm.pk,
             "display_name": display_name},
            follow=True,
        )
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "realms/realmgroup_detail.html")
        self.assertContains(response, display_name)

    # update realm group

    def test_update_realm_group_permission_denied(self):
        realm_group = force_realm_group()
        self.login("realms.view_realmuser")
        response = self.client.get(reverse("realms:update_group", args=(realm_group.pk,)))
        self.assertEqual(response.status_code, 403)

    def test_update_realm_group_get(self):
        realm_group = force_realm_group()
        self._promote_ui_user_to_superuser()
        self.login("realms.change_realmgroup")
        response = self.client.get(reverse("realms:update_group", args=(realm_group.pk,)))
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "realms/realmgroup_form.html")
        self.assertContains(response, "Update group")

    def test_update_realm_group_post(self):
        realm_group = force_realm_group()
        new_display_name = get_random_string(12)
        self._promote_ui_user_to_superuser()
        self.login("realms.change_realmgroup", "realms.view_realmgroup")
        response = self.client.post(
            reverse("realms:update_group", args=(realm_group.pk,)),
            {"display_name": new_display_name},
            follow=True,
        )
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "realms/realmgroup_detail.html")
        self.assertContains(response, new_display_name)
        realm_group.refresh_from_db()
        self.assertEqual(realm_group.display_name, new_display_name)

    # delete realm group

    def test_delete_realm_group_permission_denied(self):
        realm_group = force_realm_group()
        self.login("realms.change_realmgroup")
        response = self.client.get(reverse("realms:delete_group", args=(realm_group.pk,)))
        self.assertEqual(response.status_code, 403)

    def test_delete_realm_group_get(self):
        realm_group = force_realm_group()
        self._promote_ui_user_to_superuser()
        self.login("realms.delete_realmgroup")
        response = self.client.get(reverse("realms:delete_group", args=(realm_group.pk,)))
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "realms/realmgroup_confirm_delete.html")
        self.assertContains(response, "Delete group")

    def test_delete_realm_group_post(self):
        realm_group = force_realm_group()
        self._promote_ui_user_to_superuser()
        self.login("realms.delete_realmgroup", "realms.view_realmgroup")
        response = self.client.post(reverse("realms:delete_group", args=(realm_group.pk,)), follow=True)
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "realms/realmgroup_list.html")
        self.assertNotContains(response, realm_group.display_name)

    def _assert_realm_group_not_deletable(self, realm_group):
        self._promote_ui_user_to_superuser()
        self.login("realms.delete_realmgroup", "realms.view_realmgroup")
        for method in (self.client.get, self.client.post):
            response = method(reverse("realms:delete_group", args=(realm_group.pk,)))
            self.assertEqual(response.status_code, 404)
        self.assertTrue(RealmGroup.objects.filter(pk=realm_group.pk).exists())
        self.assertFalse(realm_group.can_be_deleted())
        response = self.client.get(reverse("realms:group", args=(realm_group.pk,)))
        self.assertNotContains(response, reverse("realms:delete_group", args=(realm_group.pk,)))
        self.assertContains(response, "To delete this group, remove its mappings and its child groups first.")
        response = self.client.get(reverse("realms:groups"))
        self.assertNotContains(response, reverse("realms:delete_group", args=(realm_group.pk,)))

    def test_delete_realm_group_with_realm_group_mapping_not_found(self):
        self._assert_realm_group_not_deletable(force_realm_group_mapping().realm_group)

    def test_delete_realm_group_with_role_mapping_not_found(self):
        self._assert_realm_group_not_deletable(force_role_mapping().realm_group)

    def test_delete_realm_group_with_child_group_not_found(self):
        realm_group = force_realm_group()
        force_realm_group(realm=realm_group.realm, parent=realm_group)
        self._assert_realm_group_not_deletable(realm_group)

    def test_realm_group_delete_note(self):
        realm_group = force_role_mapping().realm_group
        # without the superuser status
        self.login("realms.view_realmgroup", "realms.delete_realmgroup")
        response = self.client.get(reverse("realms:group", args=(realm_group.pk,)))
        self.assertNotContains(response, "To delete this group")
        # a SCIM group is never deleted in the console
        realm_group.scim_managed = True
        realm_group.save()
        self._promote_ui_user_to_superuser()
        self.login("realms.view_realmgroup", "realms.delete_realmgroup")
        response = self.client.get(reverse("realms:group", args=(realm_group.pk,)))
        self.assertNotContains(response, "To delete this group")
        # a deletable group
        realm_group = force_realm_group()
        response = self.client.get(reverse("realms:group", args=(realm_group.pk,)))
        self.assertContains(response, reverse("realms:delete_group", args=(realm_group.pk,)))
        self.assertNotContains(response, "To delete this group")

    def test_delete_realm_group_child_group(self):
        parent = force_realm_group()
        realm_group = force_realm_group(realm=parent.realm, parent=parent)
        self.assertTrue(realm_group.can_be_deleted())

    # until the delegated administration, only a superuser writes the realm groups, their members and the mappings

    def test_realm_writes_need_a_superuser(self):
        realm_group = force_realm_group()
        _, realm_user = force_realm_user(realm=realm_group.realm)
        RealmUserGroupMembership.objects.create(user=realm_user, group=realm_group)
        realm_group_mapping = force_realm_group_mapping()
        role_mapping = force_role_mapping()
        # each action, the write actions of the realm groups and of the mappings included
        self._login_admin()
        for url_name, args in (("create_group", ()),
                               ("update_group", (realm_group.pk,)),
                               ("delete_group", (realm_group.pk,)),
                               ("add_user_to_group", (realm_user.pk,)),
                               ("remove_user_from_group", (realm_user.pk, realm_group.pk))):
            url = reverse(f"realms:{url_name}", args=args)
            for method in (self.client.get, self.client.post):
                with self.subTest(url_name=url_name, method=method.__name__):
                    self.assertEqual(method(url).status_code, 403)
        for url_name, args in (("create_realm_group_mapping", ()),
                               ("update_realm_group_mapping", (realm_group_mapping.pk,)),
                               ("delete_realm_group_mapping", (realm_group_mapping.pk,)),
                               ("create_role_mapping", ()),
                               ("update_role_mapping", (role_mapping.pk,)),
                               ("delete_role_mapping", (role_mapping.pk,))):
            url = reverse(f"realms:{url_name}", args=args)
            for method in (self.client.get, self.client.post):
                with self.subTest(url_name=url_name, method=method.__name__):
                    self.assertEqual(method(url).status_code, 403)
        self.assertTrue(RealmUserGroupMembership.objects.filter(user=realm_user, group=realm_group).exists())
        self.assertTrue(RealmGroupMapping.objects.filter(pk=realm_group_mapping.pk).exists())
        self.assertTrue(RoleMapping.objects.filter(pk=role_mapping.pk).exists())
        # no link to a page that would refuse the request
        response = self.client.get(reverse("realms:group", args=(realm_group.pk,)))
        self.assertNotContains(response, reverse("realms:update_group", args=(realm_group.pk,)))
        self.assertNotContains(response, reverse("realms:create_realm_group_mapping"))
        self.assertNotContains(response, reverse("realms:create_role_mapping"))
        response = self.client.get(reverse("realms:user", args=(realm_user.pk,)))
        self.assertNotContains(response, reverse("realms:add_user_to_group", args=(realm_user.pk,)))

    # realm users

    def test_realm_users_permission_denied(self):
        self.login("realms.view_realmgroup")
        response = self.client.get(reverse("realms:users"))
        self.assertEqual(response.status_code, 403)

    def test_realm_users(self):
        self.login("realms.view_realmuser")
        _, user = force_realm_user()
        response = self.client.get(reverse("realms:users"))
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "realms/realmuser_list.html")
        self.assertContains(response, user.username)
        self.assertContains(response, user.get_absolute_url())
        self.assertContains(response, "User (1)")
        self.assertNotContains(response, "We didn't find any item related to your search")

    def test_realm_users_deleted(self):
        self.login("realms.view_realmuser")
        realm, deleted_user = force_realm_user()
        deleted_user.deleted_at = timezone.now()
        deleted_user.save()
        _, user = force_realm_user(realm=realm, username=deleted_user.username)
        response = self.client.get(reverse("realms:users"), {"q": user.username})
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, deleted_user.get_absolute_url())
        self.assertContains(response, user.get_absolute_url())
        self.assertContains(response, " (deleted)", count=1)

    def test_realm_users_no_results(self):
        self.login("realms.view_realmuser")
        _, user = force_realm_user()
        response = self.client.get(reverse("realms:users"), {"q": get_random_string(12)})
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "realms/realmuser_list.html")
        self.assertNotContains(response, user.username)
        self.assertNotContains(response, user.get_absolute_url())
        self.assertContains(response, "Users (0)")
        self.assertContains(response, "We didn't find any item related to your search")

    def test_realm_users_one_result_no_realm_link(self):
        self.login("realms.view_realmuser")
        group = force_realm_group()
        force_realm_user(realm=group.realm, group=group)
        _, user = force_realm_user(realm=group.realm, group=group)
        response = self.client.get(reverse("realms:users"), {"q": user.username.upper()[:6],
                                                             "realm_group": group.pk,
                                                             "realm": user.realm.pk})
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "realms/realmuser_list.html")
        self.assertContains(response, user.username)
        self.assertContains(response, user.get_absolute_url())
        self.assertContains(response, "User (1)")
        self.assertContains(response, group.realm.name)
        self.assertNotContains(response, group.realm.get_absolute_url())
        self.assertNotContains(response, "We didn't find any item related to your search")

    def test_realm_users_one_result_realm_link(self):
        self.login("realms.view_realm", "realms.view_realmuser")
        group = force_realm_group()
        force_realm_user(realm=group.realm, group=group)
        _, user = force_realm_user(realm=group.realm, group=group)
        response = self.client.get(reverse("realms:users"), {"q": user.username.upper()[:6],
                                                             "realm_group": group.pk,
                                                             "realm": user.realm.pk})
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "realms/realmuser_list.html")
        self.assertContains(response, user.username)
        self.assertContains(response, user.get_absolute_url())
        self.assertContains(response, "User (1)")
        self.assertContains(response, group.realm.name)
        self.assertContains(response, group.realm.get_absolute_url())
        self.assertNotContains(response, "We didn't find any item related to your search")

    # realm user

    def test_realm_user_permission_denied(self):
        _, user = force_realm_user()
        self.login("realms.view_realmgroup")
        response = self.client.get(reverse("realms:user", args=(user.pk,)))
        self.assertEqual(response.status_code, 403)

    def test_realm_user_all_links(self):
        group = force_realm_group()
        _, user = force_realm_user(realm=group.realm, group=group)
        self.login("realms.view_realm", "realms.view_realmgroup", "realms.view_realmuser")
        response = self.client.get(reverse("realms:user", args=(user.pk,)))
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "realms/realmuser_detail.html")
        self.assertContains(response, user.username)
        self.assertContains(response, user.email)
        self.assertContains(response, group.realm.get_absolute_url())
        self.assertContains(response, group.realm.name)
        self.assertContains(response, group.get_absolute_url())
        self.assertContains(response, group.display_name)
        self.assertContains(response, "direct")
        self.assertContains(response, "<td>Zentral user</td>\n        <td>\n          \n          -", html=False)
        # no link on a realm that is not enabled for login
        self.assertNotContains(response, "Matching Zentral user")

    def test_realm_user_scim(self):
        realm = force_realm(enabled_for_login=True)
        realm.scim_enabled = True
        realm.save()
        _, user = force_realm_user(realm=realm)
        self.login("realms.view_realmuser")
        response = self.client.get(reverse("realms:user", args=(user.pk,)))
        self.assertContains(response, "<td>SCIM active?</td>\n        <td>yes</td>", html=False)
        self.assertContains(response, "minutes ago</span>")

    def test_realm_user_no_scim(self):
        _, user = force_realm_user()
        self.login("realms.view_realmuser")
        response = self.client.get(reverse("realms:user", args=(user.pk,)))
        self.assertContains(response, "<td>SCIM active?</td>\n        <td>-</td>", html=False)
        self.assertNotContains(response, "ago</span>")

    def test_realm_user_deleted(self):
        _, user = force_realm_user()
        user.deleted_at = timezone.now()
        user.save()
        self._promote_ui_user_to_superuser()
        self.login("realms.view_realmuser")
        response = self.client.get(reverse("realms:user", args=(user.pk,)))
        self.assertContains(response, "<td>Deleted</td>", html=False)
        self.assertNotContains(response, reverse("realms:add_user_to_group", args=(user.pk,)))

    def test_realm_user_not_deleted(self):
        _, user = force_realm_user()
        self._promote_ui_user_to_superuser()
        self.login("realms.view_realmuser")
        response = self.client.get(reverse("realms:user", args=(user.pk,)))
        self.assertNotContains(response, "<td>Deleted</td>", html=False)
        self.assertContains(response, reverse("realms:add_user_to_group", args=(user.pk,)))

    def test_realm_user_no_group_realm_links(self):
        group = force_realm_group()
        _, user = force_realm_user(realm=group.realm, group=group)
        self.login("realms.view_realmuser")
        response = self.client.get(reverse("realms:user", args=(user.pk,)))
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "realms/realmuser_detail.html")
        self.assertContains(response, user.username)
        self.assertContains(response, user.email)
        self.assertNotContains(response, group.realm.get_absolute_url())
        self.assertContains(response, group.realm.name)
        self.assertNotContains(response, group.get_absolute_url())
        self.assertContains(response, group.display_name)
        self.assertContains(response, "direct")
        self.assertNotContains(response, "Matching Zentral user")

    def test_realm_user_linked_user(self):
        realm = force_realm(enabled_for_login=True)
        _, realm_user = force_realm_user(realm=realm)
        user = force_user()
        realm_user.user = user
        realm_user.save()
        matching_user = force_user(email=realm_user.email)
        self.login("realms.view_realmuser", "accounts.view_user")
        response = self.client.get(reverse("realms:user", args=(realm_user.pk,)))
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "realms/realmuser_detail.html")
        self.assertContains(response, f'<a href="{user.get_absolute_url()}">{user}</a>')
        self.assertNotContains(response, matching_user.get_absolute_url())
        self.assertNotContains(response, "Matching Zentral user")
        self.assertNotIn("matching_users", response.context)

    def test_realm_user_linked_user_no_user_link(self):
        realm = force_realm(enabled_for_login=True)
        _, realm_user = force_realm_user(realm=realm)
        user = force_user()
        realm_user.user = user
        realm_user.save()
        self.login("realms.view_realmuser")
        response = self.client.get(reverse("realms:user", args=(realm_user.pk,)))
        self.assertEqual(response.status_code, 200)
        self.assertNotContains(response, user.get_absolute_url())
        self.assertContains(response, str(user))

    def test_realm_user_matching_user_link(self):
        realm = force_realm(enabled_for_login=True)
        _, realm_user = force_realm_user(realm=realm)
        user = force_user(username=realm_user.username, email=realm_user.email)
        self.login("realms.view_realmuser", "accounts.view_user")
        response = self.client.get(reverse("realms:user", args=(realm_user.pk,)))
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "realms/realmuser_detail.html")
        self.assertContains(response, user.get_absolute_url())
        self.assertContains(response, "Matching Zentral user (1)")
        self.assertEqual(response.context["matching_users"], [(user, [])])
        # only a local superuser links
        self.assertNotContains(response, "Link to this account")

    def test_realm_user_matching_user_no_user_link(self):
        realm = force_realm(enabled_for_login=True)
        _, realm_user = force_realm_user(realm=realm)
        user = force_user(username=realm_user.username, email=realm_user.email)
        self.login("realms.view_realmuser")
        response = self.client.get(reverse("realms:user", args=(realm_user.pk,)))
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "realms/realmuser_detail.html")
        self.assertNotContains(response, user.get_absolute_url())
        self.assertContains(response, "Matching Zentral user (1)")

    def test_realm_user_no_link_reason(self):
        realm = force_realm(enabled_for_login=True)
        _, realm_user = force_realm_user(realm=realm)
        user = force_user(email=realm_user.email, active=False, remote=True)
        superuser = force_user(username=realm_user.username, superuser=True)
        # the realm users of the realm that link to the user, deleted ones included
        _, deleted_realm_user = force_realm_user(realm=realm)
        deleted_realm_user.user = user
        deleted_realm_user.deleted_at = timezone.now()
        deleted_realm_user.save()
        _, linked_realm_user = force_realm_user(realm=realm)
        linked_realm_user.user = superuser
        linked_realm_user.save()
        # not a realm user of the realm
        _, other_realm_user = force_realm_user(realm=force_realm(enabled_for_login=True))
        other_realm_user.user = user
        other_realm_user.save()
        self.login("realms.view_realmuser", "accounts.view_user")
        response = self.client.get(reverse("realms:user", args=(realm_user.pk,)))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            sorted(response.context["matching_users"], key=lambda t: t[0].pk),
            sorted([(user, [deleted_realm_user]), (superuser, [linked_realm_user])], key=lambda t: t[0].pk)
        )
        self.assertContains(response, "Matching Zentral users (2)")
        self.assertContains(response, deleted_realm_user.get_absolute_url())
        self.assertContains(response, "(deleted <span")
        self.assertContains(response, linked_realm_user.get_absolute_url())
        self.assertNotContains(response, other_realm_user.get_absolute_url())
        self.assertContains(response, '<span class="badge text-bg-secondary">inactive</span>', count=1)
        self.assertContains(response, '<span class="badge text-bg-secondary">superuser</span>', count=1)

    def test_realm_user_link_buttons(self):
        realm = force_realm(enabled_for_login=True)
        _, realm_user = force_realm_user(realm=realm)
        user = force_user(email=realm_user.email)
        link_url = reverse("realms:link_user", args=(realm_user.pk, user.pk))
        self._login_superuser()
        response = self.client.get(reverse("realms:user", args=(realm_user.pk,)))
        self.assertContains(response, f'action="{link_url}"')
        self.assertContains(response, "Link to this account")
        # not for a deleted realm user
        realm_user.deleted_at = timezone.now()
        realm_user.save()
        response = self.client.get(reverse("realms:user", args=(realm_user.pk,)))
        self.assertContains(response, "Matching Zentral user (1)")
        self.assertNotContains(response, link_url)

    # link realm user

    def _login_superuser_with_realm_session(self):
        self._promote_ui_user_to_superuser()
        realm, realm_user = force_realm_user(realm=force_realm(enabled_for_login=True))
        ras = RealmAuthenticationSession.objects.create(realm=realm, user=realm_user,
                                                        callback="realms.utils.login_callback")
        self.enterContext(patch("realms.middlewares.get_session", return_value=ras))
        self.client.force_login(self.ui_user)

    def test_link_realm_user_permission_matrix(self):
        realm = force_realm(enabled_for_login=True)
        _, realm_user = force_realm_user(realm=realm)
        user = force_user(email=realm_user.email)
        url = reverse("realms:link_user", args=(realm_user.pk, user.pk))
        # anonymous
        response = self.client.post(url)
        self.assertRedirects(response, "{u}?next={n}".format(u=reverse("login"), n=url))
        # not a superuser, with all the actions
        self._login_admin()
        self.assertEqual(self.client.post(url).status_code, 403)
        # a superuser logged in with a realm
        self._login_superuser_with_realm_session()
        self.assertEqual(self.client.post(url).status_code, 403)
        self.assertNotContains(self.client.get(reverse("realms:user", args=(realm_user.pk,))), url)
        realm_user.refresh_from_db()
        self.assertIsNone(realm_user.user)

    def test_link_realm_user_get_not_allowed(self):
        realm = force_realm(enabled_for_login=True)
        _, realm_user = force_realm_user(realm=realm)
        user = force_user(email=realm_user.email)
        self._login_superuser()
        response = self.client.get(reverse("realms:link_user", args=(realm_user.pk, user.pk)))
        self.assertEqual(response.status_code, 405)
        realm_user.refresh_from_db()
        self.assertIsNone(realm_user.user)

    def test_link_realm_user_matching_users_only(self):
        realm = force_realm(enabled_for_login=True)
        _, realm_user = force_realm_user(realm=realm)
        service_account = force_user(username=realm_user.username, service_account=True)
        for user in (force_user(), service_account):
            with self.subTest(user=user):
                self._login_superuser()
                response = self.client.post(reverse("realms:link_user", args=(realm_user.pk, user.pk)))
                self.assertEqual(response.status_code, 404)
                realm_user.refresh_from_db()
                self.assertIsNone(realm_user.user)

    def test_link_realm_user_realm_not_enabled_for_login_404(self):
        _, realm_user = force_realm_user()
        user = force_user(email=realm_user.email)
        self._login_superuser()
        response = self.client.post(reverse("realms:link_user", args=(realm_user.pk, user.pk)))
        self.assertEqual(response.status_code, 404)

    def test_link_realm_user_deleted_or_linked_404(self):
        realm = force_realm(enabled_for_login=True)
        _, deleted_realm_user = force_realm_user(realm=realm)
        deleted_realm_user.deleted_at = timezone.now()
        deleted_realm_user.save()
        _, linked_realm_user = force_realm_user(realm=realm)
        linked_user = force_user()
        linked_realm_user.user = linked_user
        linked_realm_user.save()
        self._login_superuser()
        for realm_user in (deleted_realm_user, linked_realm_user):
            with self.subTest(realm_user=realm_user):
                user = force_user(email=realm_user.email)
                response = self.client.post(reverse("realms:link_user", args=(realm_user.pk, user.pk)))
                self.assertEqual(response.status_code, 404)
                self.assertEqual(user.realmuser_set.count(), 0)

    def test_link_realm_user(self):
        realm = force_realm(enabled_for_login=True)
        _, realm_user = force_realm_user(realm=realm)
        user = force_user(email=realm_user.email, active=False, remote=True)
        first_name = user.first_name
        # the other realm users keep their link
        _, deleted_realm_user = force_realm_user(realm=realm)
        deleted_realm_user.user = user
        deleted_realm_user.deleted_at = timezone.now()
        deleted_realm_user.save()
        prev_value = realm_user.serialize_for_event()
        self._login_superuser()
        with patch("zentral.core.queues.backends.kombu.EventQueues.post_event") as post_event, \
             self.captureOnCommitCallbacks(execute=True):
            response = self.client.post(reverse("realms:link_user", args=(realm_user.pk, user.pk)), follow=True)
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "realms/realmuser_detail.html")
        self.assertContains(response, f"Realm user linked to {user}")
        realm_user.refresh_from_db()
        self.assertEqual(realm_user.user, user)
        deleted_realm_user.refresh_from_db()
        self.assertEqual(deleted_realm_user.user, user)
        events = [c.args[0] for c in post_event.call_args_list]
        self._assert_audit_event(events, "updated", realm_user, {"realm_user": [str(realm_user.pk)]}, prev_value)
        self.assertNotIn("user", prev_value)
        self.assertEqual(events[0].payload["object"]["new_value"]["user"], {"pk": user.pk, "username": user.username})
        # not a SCIM realm: the user is not changed
        user.refresh_from_db()
        self.assertFalse(user.is_active)
        self.assertEqual(user.first_name, first_name)

    def _force_scim_realm_user(self, scim_active=True, scim_updated_at=True):
        realm = force_realm(enabled_for_login=True)
        realm.scim_enabled = True
        realm.save()
        _, realm_user = force_realm_user(realm=realm)
        realm_user.scim_active = scim_active
        if not scim_updated_at:
            realm_user.scim_updated_at = None
        realm_user.save()
        return realm_user

    def test_link_realm_user_scim_state(self):
        realm_user = self._force_scim_realm_user()
        user = force_user(email=realm_user.email, active=False, remote=True)
        user_prev_value = user.serialize_for_event()
        self._login_superuser()
        with patch("zentral.core.queues.backends.kombu.EventQueues.post_event") as post_event, \
             self.captureOnCommitCallbacks(execute=True):
            response = self.client.post(reverse("realms:link_user", args=(realm_user.pk, user.pk)), follow=True)
        self.assertContains(response, f"Realm user linked to {user}")
        realm_user.refresh_from_db()
        self.assertEqual(realm_user.user, user)
        user.refresh_from_db()
        self.assertTrue(user.is_active)
        self.assertEqual(user.username, realm_user.username)
        self.assertEqual(user.first_name, realm_user.first_name)
        events = [c.args[0] for c in post_event.call_args_list]
        self.assertEqual(len(events), 2)
        self.assertEqual(events[0].payload["object"]["model"], "realms.realmuser")
        self.assertEqual(events[1].payload,
                         {"action": "updated",
                          "object": {"model": "accounts.user",
                                     "pk": str(user.pk),
                                     "prev_value": user_prev_value,
                                     "new_value": user.serialize_for_event()}})

    def test_link_realm_user_scim_never_wrote_the_realm_user(self):
        realm_user = self._force_scim_realm_user(scim_active=False, scim_updated_at=False)
        user = force_user(email=realm_user.email, remote=True)
        self._login_superuser()
        response = self.client.post(reverse("realms:link_user", args=(realm_user.pk, user.pk)), follow=True)
        self.assertContains(response, f"Realm user linked to {user}")
        realm_user.refresh_from_db()
        self.assertEqual(realm_user.user, user)
        user.refresh_from_db()
        self.assertTrue(user.is_active)

    def test_link_realm_user_scim_conflict(self):
        realm_user = self._force_scim_realm_user()
        user = force_user(email=realm_user.email, active=False, remote=True)
        # another user has the username of the realm user
        force_user(username=realm_user.username)
        self._login_superuser()
        with patch("zentral.core.queues.backends.kombu.EventQueues.post_event") as post_event, \
             self.captureOnCommitCallbacks(execute=True):
            response = self.client.post(reverse("realms:link_user", args=(realm_user.pk, user.pk)), follow=True)
        self.assertContains(response, "Realm user not linked: A Zentral user with this userName already exists.")
        realm_user.refresh_from_db()
        self.assertIsNone(realm_user.user)
        user.refresh_from_db()
        self.assertFalse(user.is_active)
        post_event.assert_not_called()

    # add realm user to group

    def test_add_realm_user_to_group_permission_denied(self):
        _, user = force_realm_user()
        self.login("realms.view_realmuser")
        response = self.client.get(reverse("realms:add_user_to_group", args=(user.pk,)))
        self.assertEqual(response.status_code, 403)

    def test_add_deleted_realm_user_to_group_404(self):
        group = force_realm_group()
        _, user = force_realm_user(realm=group.realm)
        user.deleted_at = timezone.now()
        user.save()
        self._promote_ui_user_to_superuser()
        self.login("realms.change_realmgroup")
        response = self.client.get(reverse("realms:add_user_to_group", args=(user.pk,)))
        self.assertEqual(response.status_code, 404)
        response = self.client.post(reverse("realms:add_user_to_group", args=(user.pk,)),
                                    {"realm_group": group.pk})
        self.assertEqual(response.status_code, 404)
        self.assertEqual(user.groups.count(), 0)

    def test_add_realm_user_to_group_get(self):
        existing_group = force_realm_group()
        realm, user = force_realm_user(realm=existing_group.realm, group=existing_group)
        available_group = force_realm_group(realm=realm)
        scim_group = force_realm_group(realm=realm)
        scim_group.scim_managed = True
        scim_group.save()
        other_group = force_realm_group()
        self._promote_ui_user_to_superuser()
        self.login("realms.change_realmgroup")
        response = self.client.get(reverse("realms:add_user_to_group", args=(user.pk,)))
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "realms/realmuser_add_to_group.html")
        self.assertNotContains(response, existing_group.display_name)
        self.assertContains(response, available_group.display_name)
        self.assertNotContains(response, scim_group.display_name)
        self.assertNotContains(response, other_group.display_name)

    @patch("realms.views.realm_group_members_updated.send_robust")
    def test_add_realm_user_to_group_post(self, send_robust):
        scim_group = force_realm_group()
        scim_group.scim_managed = True
        scim_group.save()
        realm, user = force_realm_user(realm=scim_group.realm, group=scim_group)
        group = force_realm_group(realm=realm)
        self._promote_ui_user_to_superuser()
        self.login("realms.change_realmgroup", "realms.view_realmuser")
        response = self.client.post(reverse("realms:add_user_to_group", args=(user.pk,)),
                                    {"realm_group": str(group.pk)},
                                    follow=True)
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "realms/realmuser_detail.html")
        self.assertNotContains(response, reverse("realms:remove_user_from_group", args=(user.pk, scim_group.pk)))
        self.assertContains(response, reverse("realms:remove_user_from_group", args=(user.pk, group.pk)))
        send_robust.assert_called_once()

    # remove realm user from group

    def test_remove_realm_user_from_group_permission_denied(self):
        group = force_realm_group()
        _, user = force_realm_user(realm=group.realm, group=group)
        self.login("realms.view_realmuser")
        response = self.client.get(reverse("realms:remove_user_from_group", args=(user.pk, group.pk)))
        self.assertEqual(response.status_code, 403)

    def test_remove_realm_user_from_group_get(self):
        group = force_realm_group()
        _, user = force_realm_user(realm=group.realm, group=group)
        self._promote_ui_user_to_superuser()
        self.login("realms.change_realmgroup")
        response = self.client.get(reverse("realms:remove_user_from_group", args=(user.pk, group.pk)))
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "realms/realmuser_remove_from_group.html")

    @patch("realms.views.realm_group_members_updated.send_robust")
    def test_remove_realm_user_from_group_post(self, send_robust):
        group = force_realm_group()
        _, user = force_realm_user(realm=group.realm, group=group)
        self._promote_ui_user_to_superuser()
        self.login("realms.change_realmgroup", "realms.view_realmuser")
        response = self.client.post(reverse("realms:remove_user_from_group", args=(user.pk, group.pk)),
                                    follow=True)
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "realms/realmuser_detail.html")
        self.assertNotContains(response, group.display_name)
        send_robust.assert_called_once()

    @patch("realms.views.realm_group_members_updated.send_robust")
    def test_remove_realm_user_from_group_post_not_a_member(self, send_robust):
        group = force_realm_group()
        _, user = force_realm_user(realm=group.realm)
        self._promote_ui_user_to_superuser()
        self.login("realms.change_realmgroup", "realms.view_realmuser")
        events = self._post_audit_events(reverse("realms:remove_user_from_group", args=(user.pk, group.pk)))
        self.assertEqual(events, [])
        send_robust.assert_not_called()

    # audit events

    def _post_audit_events(self, url, data=None):
        with patch("zentral.core.queues.backends.kombu.EventQueues.post_event") as post_event, \
             self.captureOnCommitCallbacks(execute=True):
            response = self.client.post(url, data or {}, follow=True)
        self.assertEqual(response.status_code, 200)
        return [c.args[0] for c in post_event.call_args_list if isinstance(c.args[0], AuditEvent)]

    def _assert_audit_event(self, events, action, instance, objects, prev_value=None):
        self.assertEqual(len(events), 1)
        event = events[0]
        expected_object = {"model": instance._meta.label_lower, "pk": str(instance.pk)}
        if prev_value:
            expected_object["prev_value"] = prev_value
        if action != "deleted":
            expected_object["new_value"] = instance.serialize_for_event()
        self.assertEqual(event.payload, {"action": action, "object": expected_object})
        metadata = event.metadata.serialize()
        self.assertEqual(metadata["objects"], objects)
        self.assertEqual(sorted(metadata["tags"]), ["realms", "zentral"])

    @patch("realms.backends.ldap.forms.get_ldap_connection")
    def test_create_realm_audit_event(self, get_ldap_connection):
        get_ldap_connection.return_value = Mock()
        payload = {
            k: get_random_string(12)
            for k in ("name", "username_claim", "host", "bind_dn", "bind_password", "users_base_dn")
        }
        self._login_superuser()
        events = self._post_audit_events(reverse("realms:create", args=("ldap",)), payload)
        realm = Realm.objects.get(name=payload["name"])
        self.assertEqual(len(events), 1)
        event = events[0]
        self.assertEqual(event.payload["action"], "created")
        self.assertEqual(event.payload["object"]["changed_secrets"], ["bind_password"])
        self.assertEqual(event.payload["object"]["new_value"], realm.serialize_for_event())
        self.assertNotIn(payload["bind_password"], json.dumps(event.serialize()))
        self.assertEqual(event.metadata.serialize()["objects"], {"realms_realm": [str(realm.pk)]})

    @patch("realms.backends.ldap.forms.get_ldap_connection")
    def test_update_realm_secret_audit_event(self, get_ldap_connection):
        get_ldap_connection.return_value = Mock()
        realm = force_realm()
        prev_value = realm.serialize_for_event()
        payload = {k: realm.config[k] for k in ("host", "bind_dn", "users_base_dn")}
        payload.update({"name": realm.name, "username_claim": realm.username_claim,
                        "bind_password": get_random_string(24)})
        self._login_superuser()
        events = self._post_audit_events(reverse("realms:update", args=(realm.pk,)), payload)
        realm.refresh_from_db()
        self.assertEqual(len(events), 1)
        event = events[0]
        self.assertEqual(event.payload["action"], "updated")
        self.assertEqual(event.payload["object"]["changed_secrets"], ["bind_password"])
        self.assertEqual(event.payload["object"]["prev_value"], prev_value)
        self.assertEqual(event.payload["object"]["new_value"], realm.serialize_for_event())
        serialized_event = json.dumps(event.serialize())
        self.assertNotIn(payload["bind_password"], serialized_event)
        self.assertNotIn('"yolo"', serialized_event)

    @patch("realms.backends.ldap.forms.get_ldap_connection")
    def test_update_realm_no_secret_change_audit_event(self, get_ldap_connection):
        get_ldap_connection.return_value = Mock()
        realm = force_realm()
        payload = {k: realm.config[k] for k in ("host", "bind_dn", "bind_password", "users_base_dn")}
        payload.update({"name": get_random_string(12), "username_claim": realm.username_claim})
        self._login_superuser()
        events = self._post_audit_events(reverse("realms:update", args=(realm.pk,)), payload)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].payload["action"], "updated")
        self.assertNotIn("changed_secrets", events[0].payload["object"])
        self.assertEqual(events[0].payload["object"]["new_value"]["name"], payload["name"])

    def test_create_realm_group_audit_event(self):
        realm = force_realm()
        self._promote_ui_user_to_superuser()
        self.login("realms.add_realmgroup", "realms.view_realmgroup")
        events = self._post_audit_events(reverse("realms:create_group"),
                                         {"realm": realm.pk, "display_name": get_random_string(12)})
        realm_group = RealmGroup.objects.get(realm=realm)
        self._assert_audit_event(events, "created", realm_group, {"realms_realm_group": [str(realm_group.pk)]})

    def test_update_realm_group_audit_event(self):
        realm_group = force_realm_group()
        prev_value = realm_group.serialize_for_event()
        self._promote_ui_user_to_superuser()
        self.login("realms.change_realmgroup", "realms.view_realmgroup")
        events = self._post_audit_events(reverse("realms:update_group", args=(realm_group.pk,)),
                                         {"display_name": get_random_string(12)})
        realm_group.refresh_from_db()
        self._assert_audit_event(events, "updated", realm_group, {"realms_realm_group": [str(realm_group.pk)]},
                                 prev_value)

    @patch("realms.views.realm_group_members_updated.send_robust")
    def test_delete_realm_group_audit_event(self, send_robust):
        realm_group = force_realm_group()
        prev_value = realm_group.serialize_for_event()
        self._promote_ui_user_to_superuser()
        self.login("realms.delete_realmgroup", "realms.view_realmgroup")
        events = self._post_audit_events(reverse("realms:delete_group", args=(realm_group.pk,)))
        self.assertFalse(RealmGroup.objects.filter(pk=realm_group.pk).exists())
        self._assert_audit_event(events, "deleted", realm_group, {"realms_realm_group": [str(realm_group.pk)]},
                                 prev_value)
        send_robust.assert_called_once()

    @patch("realms.views.realm_group_members_updated.send_robust")
    def test_add_realm_user_to_group_audit_event(self, send_robust):
        group = force_realm_group()
        _, user = force_realm_user(realm=group.realm)
        self._promote_ui_user_to_superuser()
        self.login("realms.change_realmgroup", "realms.view_realmuser")
        events = self._post_audit_events(reverse("realms:add_user_to_group", args=(user.pk,)),
                                         {"realm_group": str(group.pk)})
        membership = RealmUserGroupMembership.objects.get(user=user, group=group)
        self._assert_audit_event(events, "created", membership,
                                 {"realms_realm_group": [str(group.pk)],
                                  "realm_user": [str(user.pk)],
                                  "realms_realm_user_group_membership": [str(membership.pk)]})
        self.assertEqual(events[0].payload["object"]["new_value"]["realm_user"]["username"], user.username)

    def test_add_realm_user_to_group_form_no_duplicate(self):
        # two requests that both validate before either saves, a double submit for example
        group = force_realm_group()
        _, user = force_realm_user(realm=group.realm)
        forms = [AddRealmUserToGroupForm({"realm_group": str(group.pk)}, realm_user=user)
                 for _ in range(2)]
        for form in forms:
            self.assertTrue(form.is_valid())
        membership = forms[0].save()
        self.assertEqual(membership.user, user)
        self.assertEqual(membership.group, group)
        self.assertIsNone(forms[1].save())
        self.assertEqual(RealmUserGroupMembership.objects.filter(user=user, group=group).count(), 1)

    @patch("realms.views.realm_group_members_updated.send_robust")
    def test_remove_realm_user_from_group_audit_event(self, send_robust):
        group = force_realm_group()
        _, user = force_realm_user(realm=group.realm, group=group)
        membership = RealmUserGroupMembership.objects.get(user=user, group=group)
        prev_value = membership.serialize_for_event()
        self._promote_ui_user_to_superuser()
        self.login("realms.change_realmgroup", "realms.view_realmuser")
        events = self._post_audit_events(reverse("realms:remove_user_from_group", args=(user.pk, group.pk)))
        self.assertFalse(user.groups.exists())
        self._assert_audit_event(events, "deleted", membership,
                                 {"realms_realm_group": [str(group.pk)],
                                  "realm_user": [str(user.pk)],
                                  "realms_realm_user_group_membership": [str(membership.pk)]},
                                 prev_value)

    def test_create_realm_group_mapping_audit_event(self):
        realm_group = force_realm_group()
        self._promote_ui_user_to_superuser()
        self.login("realms.add_realmgroupmapping", "realms.view_realmgroupmapping")
        events = self._post_audit_events(reverse("realms:create_realm_group_mapping"),
                                         {"claim": "Yolo", "value": "Fomo", "realm_group": realm_group.pk})
        rgm = RealmGroupMapping.objects.get(realm_group=realm_group)
        self._assert_audit_event(events, "created", rgm,
                                 {"realms_realm_group": [str(realm_group.pk)],
                                  "realms_realm_group_mapping": [str(rgm.pk)]})

    def test_update_realm_group_mapping_audit_event(self):
        rgm = force_realm_group_mapping()
        prev_value = rgm.serialize_for_event()
        realm_group = force_realm_group()
        self._promote_ui_user_to_superuser()
        self.login("realms.change_realmgroupmapping", "realms.view_realmgroupmapping")
        events = self._post_audit_events(reverse("realms:update_realm_group_mapping", args=(rgm.pk,)),
                                         {"claim": "Yolo", "value": "Fomo", "realm_group": realm_group.pk})
        rgm.refresh_from_db()
        self.assertEqual(rgm.realm_group, realm_group)
        self._assert_audit_event(events, "updated", rgm,
                                 {"realms_realm_group": [str(realm_group.pk)],
                                  "realms_realm_group_mapping": [str(rgm.pk)]},
                                 prev_value)

    def test_delete_realm_group_mapping_audit_event(self):
        rgm = force_realm_group_mapping()
        prev_value = rgm.serialize_for_event()
        self._promote_ui_user_to_superuser()
        self.login("realms.delete_realmgroupmapping", "realms.view_realmgroupmapping")
        events = self._post_audit_events(reverse("realms:delete_realm_group_mapping", args=(rgm.pk,)))
        self.assertFalse(RealmGroupMapping.objects.filter(pk=rgm.pk).exists())
        self._assert_audit_event(events, "deleted", rgm,
                                 {"realms_realm_group": [str(rgm.realm_group.pk)],
                                  "realms_realm_group_mapping": [str(rgm.pk)]},
                                 prev_value)

    def test_create_role_mapping_audit_event(self):
        realm_group = force_realm_group()
        self._promote_ui_user_to_superuser()
        self.login("realms.add_rolemapping", "realms.view_rolemapping")
        events = self._post_audit_events(reverse("realms:create_role_mapping"),
                                         {"realm_group": realm_group.pk, "group": self.ui_group.pk})
        rm = RoleMapping.objects.get(realm_group=realm_group)
        self._assert_audit_event(events, "created", rm,
                                 {"auth_group": [str(self.ui_group.pk)],
                                  "realms_realm_group": [str(realm_group.pk)],
                                  "realms_role_mapping": [str(rm.pk)]})
        self.assertEqual(events[0].payload["object"]["new_value"]["role"],
                         {"pk": self.ui_group.pk, "name": self.ui_group.name})

    def test_update_role_mapping_audit_event(self):
        rm = force_role_mapping()
        prev_value = rm.serialize_for_event()
        realm_group = force_realm_group()
        self._promote_ui_user_to_superuser()
        self.login("realms.change_rolemapping", "realms.view_rolemapping")
        events = self._post_audit_events(reverse("realms:update_role_mapping", args=(rm.pk,)),
                                         {"realm_group": realm_group.pk, "group": self.ui_group.pk})
        rm.refresh_from_db()
        self._assert_audit_event(events, "updated", rm,
                                 {"auth_group": [str(self.ui_group.pk)],
                                  "realms_realm_group": [str(realm_group.pk)],
                                  "realms_role_mapping": [str(rm.pk)]},
                                 prev_value)

    def test_delete_role_mapping_audit_event(self):
        rm = force_role_mapping()
        prev_value = rm.serialize_for_event()
        self._promote_ui_user_to_superuser()
        self.login("realms.delete_rolemapping", "realms.view_rolemapping")
        events = self._post_audit_events(reverse("realms:delete_role_mapping", args=(rm.pk,)))
        self.assertFalse(RoleMapping.objects.filter(pk=rm.pk).exists())
        self._assert_audit_event(events, "deleted", rm,
                                 {"auth_group": [str(rm.group.pk)],
                                  "realms_realm_group": [str(rm.realm_group.pk)],
                                  "realms_role_mapping": [str(rm.pk)]},
                                 prev_value)

    # test realm

    def test_realm_permission_denied(self):
        realm = force_realm(enabled_for_login=True)
        self.login()
        response = self.client.post(reverse("realms:test", args=(realm.pk,)))
        self.assertEqual(response.status_code, 403)

    def test_realm(self):
        realm = force_realm(enabled_for_login=True)
        self.login("realms.view_realm")
        response = self.client.post(reverse("realms:test", args=(realm.pk,)))
        ras = realm.realmauthenticationsession_set.first()
        self.assertRedirects(response, reverse("realms_public:ldap_login", args=(realm.pk, ras.pk)))

    # authentication session

    def test_authentication_session_permission_denied(self):
        ras = force_realm_authentication_session()
        self.login()
        response = self.client.get(reverse("realms:authentication_session", args=(ras.realm.pk, ras.pk)))
        self.assertEqual(response.status_code, 403)

    def test_authentication_session(self):
        ras = force_realm_authentication_session()
        self.login("realms.view_realm")
        response = self.client.get(reverse("realms:authentication_session", args=(ras.realm.pk, ras.pk)))
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "realms/realmauthenticationsession_detail.html")
        self.assertContains(response, "IdP claims")
