import threading
from unittest.mock import patch
from django.db import IntegrityError, connections, transaction
from django.test import TestCase, TransactionTestCase
from django.utils import timezone
from django.utils.crypto import get_random_string
from tests.zentral_test_utils.assertions.serialization_assertions import SerializeForEventAssertions
from realms.backends.registry import backend_classes
from realms.exceptions import RealmUserError
from realms.models import Realm, RealmUser, RealmUserGroupMembership, RoleMapping
from .utils import (force_group, force_realm, force_realm_group, force_realm_group_mapping, force_realm_user,
                    force_role_mapping, force_user)


class RealmModelsTestCase(TestCase, SerializeForEventAssertions):
    maxDiff = None

    def test_serialize_for_event_is_json_native(self):
        realm = force_realm()
        realm_group = force_realm_group(realm=realm)
        _, realm_user = force_realm_user(realm=realm, group=realm_group)
        for obj in (realm, realm_group,
                    RealmUserGroupMembership.objects.get(user=realm_user, group=realm_group),
                    force_realm_group_mapping(realm_group=realm_group),
                    force_role_mapping(realm=realm)):
            with self.subTest(obj._meta.model_name):
                self.assert_serialize_for_event_is_json_native(obj)

    def test_realm_iter_user_claim_mappings(self):
        realm = force_realm()
        self.assertEqual(
            list(realm.iter_user_claim_mappings()),
            [('username', 'username'),
             ('email', 'email'),
             ('first_name', ''),
             ('last_name', ''),
             ('full_name', ''),
             ('custom_attr_1', ''),
             ('custom_attr_2', '')]
        )

    def test_realm_serialize_for_event(self):
        realm = force_realm()
        self.assertEqual(
            realm.serialize_for_event(),
            {'backend': 'ldap',
             'config': {
                 'bind_dn': 'uid=zentral,ou=Users,o=yolo,dc=example,dc=com',
                 'host': 'ldap.example.com',
                 'users_base_dn': 'ou=Users,o=yolo,dc=example,dc=com'
             },
             'created_at': realm.created_at.isoformat(),
             'custom_attr_1_claim': '',
             'custom_attr_2_claim': '',
             'email_claim': 'email',
             'enabled_for_login': False,
             'first_name_claim': '',
             'full_name_claim': '',
             'last_name_claim': '',
             'login_session_expiry': 0,
             'name': realm.name,
             'pk': str(realm.pk),
             'scim_enabled': False,
             'updated_at': realm.updated_at.isoformat(),
             'username_claim': 'username'}
        )

    def test_realm_serialize_for_event_no_secrets(self):
        for backend, backend_class in backend_classes.items():
            realm = force_realm(backend=backend)
            config = realm.config
            config.update({key: get_random_string(24) for key in backend_class.secret_config_keys})
            realm.save()
            self.assertEqual(
                realm.serialize_for_event()["config"],
                {k: v for k, v in config.items() if k not in backend_class.secret_config_keys}
            )

    def test_realm_changed_secret_config_keys(self):
        realm = force_realm(backend="openidc")
        prev_config = dict(realm.config)
        self.assertEqual(realm.changed_secret_config_keys(prev_config), [])
        self.assertEqual(realm.changed_secret_config_keys({}), ["client_secret"])
        realm.config.pop("client_secret")
        self.assertEqual(realm.changed_secret_config_keys(prev_config), ["client_secret"])

    def test_realm_unknown_backend_no_config(self):
        realm = force_realm()
        Realm.objects.filter(pk=realm.pk).update(backend="unknown")
        realm = Realm.objects.get(pk=realm.pk)
        self.assertEqual(realm.serialize_for_event()["config"], {})

    def test_realm_group_serialize_for_event(self):
        parent_realm_group = force_realm_group()
        realm_group = force_realm_group(realm=parent_realm_group.realm, parent=parent_realm_group)
        self.assertEqual(
            realm_group.serialize_for_event(),
            {'created_at': realm_group.created_at.isoformat(),
             'display_name': realm_group.display_name,
             'parent': {'display_name': parent_realm_group.display_name,
                        'pk': str(parent_realm_group.pk),
                        'realm': {
                            'name': realm_group.realm.name,
                            'pk': str(realm_group.realm.pk),
                        }},
             'pk': str(realm_group.pk),
             'realm': {'name': realm_group.realm.name,
                       'pk': str(realm_group.realm.pk)},
             'scim_managed': False,
             'scim_external_id': None,
             'updated_at': realm_group.updated_at.isoformat()}
        )

    def test_realm_group_mapped_roles(self):
        parent_realm_group = force_realm_group()
        realm_group = force_realm_group(realm=parent_realm_group.realm, parent=parent_realm_group)
        # a loop in the parents
        parent_realm_group.parent = realm_group
        parent_realm_group.save()
        parent_role = force_group()
        role = force_group()
        RoleMapping.objects.create(realm_group=parent_realm_group, group=parent_role)
        RoleMapping.objects.create(realm_group=realm_group, group=parent_role)
        RoleMapping.objects.create(realm_group=realm_group, group=role)
        mapped_roles = list(realm_group.mapped_roles())
        self.assertEqual(len(mapped_roles), 2)
        self.assertEqual(set(mapped_roles), {parent_role, role})
        self.assertEqual(list(force_realm_group().mapped_roles()), [])

    def test_realm_user_serialize_for_event_keys_only(self):
        realm, realm_user = force_realm_user()
        self.assertEqual(
            realm_user.serialize_for_event(keys_only=True),
            {'pk': str(realm_user.pk),
             'realm': {'name': realm.name,
                       'pk': str(realm.pk)},
             'username': realm_user.username}
        )

    def test_realm_user_serialize_for_event(self):
        realm, realm_user = force_realm_user()
        self.assertEqual(
            realm_user.serialize_for_event(),
            {'pk': str(realm_user.pk),
             'realm': {'name': realm.name,
                       'pk': str(realm.pk)},
             'username': realm_user.username,
             'email': realm_user.email,
             'first_name': realm_user.first_name,
             'last_name': realm_user.last_name,
             'scim_external_id': None,
             'scim_active': False,
             'deleted_at': None}
        )

    def test_linked_realm_user_serialize_for_event(self):
        realm, realm_user = force_realm_user()
        user = force_user()
        realm_user.user = user
        realm_user.save()
        d = realm_user.serialize_for_event()
        self.assertEqual(d["user"], {"pk": user.pk, "username": user.username})
        self.assertNotIn("user", realm_user.serialize_for_event(keys_only=True))
        self.assert_serialize_for_event_is_json_native(realm_user)

    def test_deleted_scim_realm_user_serialize_for_event(self):
        realm = force_realm()
        realm.scim_enabled = True
        realm.save()
        _, realm_user = force_realm_user(realm=realm)
        realm_user.deleted_at = timezone.now()
        realm_user.save()
        d = realm_user.serialize_for_event()
        self.assertEqual(d["scim_external_id"], realm_user.scim_external_id)
        self.assertTrue(d["scim_active"])
        self.assertEqual(d["deleted_at"], realm_user.deleted_at.isoformat())
        self.assert_serialize_for_event_is_json_native(realm_user)

    def test_realm_user_group_membership_serialize_for_event_keys_only(self):
        realm_group = force_realm_group()
        _, realm_user = force_realm_user(realm=realm_group.realm, group=realm_group)
        membership = RealmUserGroupMembership.objects.get(user=realm_user, group=realm_group)
        self.assertEqual(
            membership.serialize_for_event(keys_only=True),
            {"pk": membership.pk,
             "realm_user": realm_user.serialize_for_event(keys_only=True),
             "realm_group": realm_group.serialize_for_event(keys_only=True)}
        )

    def test_realm_group_mapping_serialize_for_event_keys_only(self):
        rgm = force_realm_group_mapping()
        self.assertEqual(
            rgm.serialize_for_event(keys_only=True),
            {"pk": str(rgm.pk),
             "claim": rgm.claim,
             "separator": rgm.separator,
             "value": rgm.value,
             "realm_group": rgm.realm_group.serialize_for_event(keys_only=True)}
        )

    def test_role_mapping_serialize_for_event_keys_only(self):
        rm = force_role_mapping()
        self.assertEqual(
            rm.serialize_for_event(keys_only=True),
            {"pk": str(rm.pk),
             "realm_group": rm.realm_group.serialize_for_event(keys_only=True),
             "role": {"pk": rm.group.pk, "name": rm.group.name}}
        )


class RealmUserDeletionTestCase(TestCase):
    def _deleted_realm_user(self, realm):
        _, realm_user = force_realm_user(realm=realm)
        realm_user.deleted_at = timezone.now()
        realm_user.save()
        return realm_user

    def _login(self, realm, username):
        email = f"{username}@zentral.com"
        if realm.backend == "ldap":
            with patch("realms.backends.ldap.LDAPRealmBackend.get_user_info",
                       return_value={"username": [username], "email": [email]}):
                return realm.backend_instance.update_or_create_realm_user(username, None)
        elif realm.backend == "openidc":
            with patch("realms.backends.openidc.get_claims", return_value={"username": username, "email": email}):
                return realm.backend_instance.update_or_create_realm_user("code", None, None)
        else:
            return realm.backend_instance.update_or_create_realm_user(
                {"ava": {"username": [username], "email": [email]}}
            )

    # constraints

    def test_username_unique_not_deleted(self):
        realm, realm_user = force_realm_user()
        with self.assertRaises(IntegrityError), transaction.atomic():
            RealmUser.objects.create(realm=realm, username=realm_user.username)

    def test_scim_external_id_unique_not_deleted(self):
        realm, realm_user = force_realm_user()
        realm_user.scim_external_id = get_random_string(12)
        realm_user.save()
        with self.assertRaises(IntegrityError), transaction.atomic():
            RealmUser.objects.create(realm=realm, username=get_random_string(12),
                                     scim_external_id=realm_user.scim_external_id)

    def test_username_and_scim_external_id_of_deleted_realm_user(self):
        realm = force_realm()
        deleted_realm_user = self._deleted_realm_user(realm)
        deleted_realm_user.scim_external_id = get_random_string(12)
        deleted_realm_user.save()
        realm_user = RealmUser.objects.create(realm=realm, username=deleted_realm_user.username,
                                              scim_external_id=deleted_realm_user.scim_external_id)
        self.assertEqual(list(RealmUser.objects.filter(realm=realm).not_deleted()), [realm_user])

    # logins

    def test_login_creates_realm_user(self):
        for backend in ("ldap", "openidc", "saml"):
            with self.subTest(backend=backend):
                realm = force_realm(backend=backend)
                realm.scim_enabled = True
                realm.save()
                username = get_random_string(12)
                realm_user = self._login(realm, username)
                self.assertEqual(realm_user.realm, realm)
                self.assertEqual(realm_user.username, username)
                self.assertEqual(realm_user.email, f"{username}@zentral.com")
                self.assertIsNone(realm_user.deleted_at)

    def test_login_updates_realm_user_not_deleted(self):
        for backend in ("ldap", "openidc", "saml"):
            with self.subTest(backend=backend):
                realm = force_realm(backend=backend)
                realm.scim_enabled = True
                realm.save()
                deleted_realm_user = self._deleted_realm_user(realm)
                _, realm_user = force_realm_user(realm=realm, username=deleted_realm_user.username)
                self.assertEqual(self._login(realm, realm_user.username), realm_user)
                self.assertEqual(RealmUser.objects.filter(realm=realm).count(), 2)

    def test_scim_realm_login_deleted_realm_user_refused(self):
        for backend in ("ldap", "openidc", "saml"):
            with self.subTest(backend=backend):
                realm = force_realm(backend=backend)
                realm.scim_enabled = True
                realm.save()
                deleted_realm_user = self._deleted_realm_user(realm)
                with self.assertRaises(RealmUserError) as cm:
                    self._login(realm, deleted_realm_user.username)
                self.assertEqual(str(cm.exception), "Realm user deleted by the IdP")
                self.assertEqual(cm.exception.claims["username"], deleted_realm_user.username)
                self.assertEqual(RealmUser.objects.filter(realm=realm).count(), 1)

    def test_realm_without_scim_login_deleted_realm_user_new_realm_user(self):
        for backend in ("ldap", "openidc", "saml"):
            with self.subTest(backend=backend):
                realm = force_realm(backend=backend)
                self.assertFalse(realm.scim_enabled)
                deleted_realm_user = self._deleted_realm_user(realm)
                realm_user = self._login(realm, deleted_realm_user.username)
                self.assertNotEqual(realm_user, deleted_realm_user)
                self.assertIsNone(realm_user.deleted_at)
                deleted_realm_user.refresh_from_db()
                self.assertIsNotNone(deleted_realm_user.deleted_at)


class RealmUserDeletionLoginRaceTestCase(TransactionTestCase):
    def test_scim_realm_login_waits_for_the_deletion(self):
        realm = force_realm(backend="saml")
        realm.scim_enabled = True
        realm.save()
        _, realm_user = force_realm_user(realm=realm)
        deleted = threading.Event()
        release = threading.Event()
        self.addCleanup(release.set)
        results = {}

        def scim_delete():
            # a SCIM DELETE, stalled after it marked the realm user deleted
            try:
                with transaction.atomic():
                    locked_realm_user = RealmUser.objects.select_for_update().get(pk=realm_user.pk)
                    locked_realm_user.deleted_at = timezone.now()
                    locked_realm_user.save()
                    deleted.set()
                    release.wait(timeout=10)
            except Exception as exception:
                results["delete_error"] = exception
            finally:
                deleted.set()
                connections.close_all()

        def login():
            try:
                deleted.wait(timeout=10)
                results["login"] = RealmUser.objects.update_or_create_from_login(
                    realm, realm_user.username, {"email": realm_user.email}
                )
            except Exception as exception:
                results["login_error"] = exception
            finally:
                connections.close_all()

        delete_thread = threading.Thread(target=scim_delete)
        login_thread = threading.Thread(target=login)
        delete_thread.start()
        login_thread.start()
        # give the login the time to block on the realm user lock before the deletion commits
        login_thread.join(timeout=1)
        self.assertTrue(login_thread.is_alive(), "the login did not wait for the deletion")
        release.set()
        delete_thread.join(timeout=10)
        login_thread.join(timeout=10)
        self.assertFalse(delete_thread.is_alive())
        self.assertFalse(login_thread.is_alive())
        self.assertIsNone(results.get("delete_error"))
        self.assertNotIn("login", results)
        self.assertIsInstance(results.get("login_error"), RealmUserError)
        self.assertEqual(RealmUser.objects.filter(realm=realm).count(), 1)
