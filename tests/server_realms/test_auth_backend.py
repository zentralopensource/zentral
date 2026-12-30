from unittest.mock import patch
from django.contrib.auth.models import AnonymousUser
from django.db import IntegrityError, connection
from django.test import RequestFactory, TestCase
from django.test.utils import CaptureQueriesContext
from django.utils import timezone
from django.utils.crypto import get_random_string
from accounts.models import User
from realms.auth_backends import RealmBackend
from realms.exceptions import RealmLoginRefused
from realms.models import RealmUser
from zentral.core.events.base import AuditEvent
from .utils import force_realm, force_realm_user, force_user


class RealmBackendTestCase(TestCase):
    maxDiff = None

    def setUp(self):
        # Every test needs access to the request factory.
        self.factory = RequestFactory()
        self.backend = RealmBackend()
        self.realm = force_realm(enabled_for_login=True)

    def _authenticate(self, realm_user):
        request = self.factory.get("/")
        request.user = AnonymousUser()
        request.session = self.client.session
        with patch("zentral.core.queues.backends.kombu.EventQueues.post_event") as post_event, \
             self.captureOnCommitCallbacks(execute=True):
            user = self.backend.authenticate(request, realm_user)
        return user, [c.args[0] for c in post_event.call_args_list]

    def _assert_refused(self, realm_user, reason, matching_users=None, log_level="WARNING"):
        with self.assertRaises(RealmLoginRefused) as cm, \
             self.assertLogs("server.accounts.auth_backends", level=log_level):
            self._authenticate(realm_user)
        self.assertEqual(cm.exception.args, (RealmLoginRefused.message,))
        self.assertEqual(cm.exception.reason, reason)
        self.assertEqual(cm.exception.realm_user, realm_user)
        self.assertEqual(cm.exception.matching_users, matching_users)
        return cm.exception

    def _assert_link_event(self, events, realm_user, user):
        self.assertEqual(len(events), 1)
        event = events[0]
        self.assertIsInstance(event, AuditEvent)
        realm_user.refresh_from_db()
        self.assertEqual(realm_user.user, user)
        prev_value = realm_user.serialize_for_event()
        prev_value.pop("user")
        self.assertEqual(
            event.payload,
            {"action": "updated",
             "object": {"model": "realms.realmuser",
                        "pk": str(realm_user.pk),
                        "prev_value": prev_value,
                        "new_value": realm_user.serialize_for_event()}}
        )
        self.assertEqual(event.payload["object"]["new_value"]["user"], {"pk": user.pk, "username": user.username})
        self.assertEqual(event.metadata.serialize()["objects"], {"realm_user": [str(realm_user.pk)]})

    def _assert_not_linked(self, realm_user):
        self.assertIsNone(RealmUser.objects.get(pk=realm_user.pk).user)

    def test_no_realm_user(self):
        request = self.factory.get("/")
        self.assertIsNone(self.backend.authenticate(request, None))

    def test_not_for_login_realm_user(self):
        request = self.factory.get("/")
        _, realm_user = force_realm_user()
        self.assertFalse(realm_user.realm.enabled_for_login)
        with self.assertRaises(ValueError) as cm:
            self.backend.authenticate(request, realm_user)
        self.assertEqual(cm.exception.args, ("Realm not enabled for login",))

    def test_wrong_realm_user(self):
        request = self.factory.get("/")
        _, realm_user = force_realm_user(realm=self.realm)
        realm_user.email = ""
        with self.assertRaises(ValueError) as cm:
            self.backend.authenticate(request, realm_user)
        self.assertEqual(cm.exception.args, ("Cannot authenticate user with empty email or username",))

    # first link

    def test_create_user(self):
        _, realm_user = force_realm_user(realm=self.realm)
        user, events = self._authenticate(realm_user)
        self.assertEqual(user.email, realm_user.email)
        self.assertEqual(user.username, realm_user.username)
        self.assertEqual(user.first_name, realm_user.first_name)
        self.assertEqual(user.last_name, realm_user.last_name)
        self.assertTrue(user.is_remote)
        self.assertEqual(realm_user.user, user)
        self._assert_link_event(events, realm_user, user)

    def test_update_not_remote_user(self):
        _, realm_user = force_realm_user(realm=self.realm)
        existing_user = force_user(username=realm_user.username)  # username match, not remote
        self.assertFalse(existing_user.is_remote)
        user, events = self._authenticate(realm_user)
        self.assertEqual(user, existing_user)
        self.assertEqual(user.username, realm_user.username)
        # email not updated
        self.assertEqual(user.email, existing_user.email)
        self.assertNotEqual(user.email, realm_user.email)
        # user is not remote, first and last names not updated
        self.assertEqual(user.first_name, existing_user.first_name)
        self.assertEqual(user.last_name, existing_user.last_name)
        self._assert_link_event(events, realm_user, existing_user)

    def test_update_remote_user(self):
        _, realm_user = force_realm_user(realm=self.realm)
        existing_user = force_user(email=realm_user.email, remote=True)  # email match, remote
        self.assertTrue(existing_user.is_remote)
        user, events = self._authenticate(realm_user)
        self.assertEqual(user, existing_user)
        self.assertEqual(user.email, realm_user.email)
        # username not updated
        self.assertEqual(user.username, existing_user.username)
        self.assertNotEqual(user.username, realm_user.username)
        # user is remote, first and last names updated
        self.assertEqual(user.first_name, realm_user.first_name)
        self.assertEqual(user.last_name, realm_user.last_name)
        self._assert_link_event(events, realm_user, existing_user)

    def test_first_link_superuser(self):
        # a SCIM realm links a superuser, but a login never does
        _, realm_user = force_realm_user(realm=self.realm)
        user = force_user(username=realm_user.username, superuser=True)
        self._assert_refused(realm_user, "superuser", [user])
        self._assert_not_linked(realm_user)

    def test_first_link_inactive_local_user(self):
        _, realm_user = force_realm_user(realm=self.realm)
        user = force_user(username=realm_user.username, active=False)
        self._assert_refused(realm_user, "inactive", [user])
        self._assert_not_linked(realm_user)

    def test_first_link_inactive_remote_user_not_updated(self):
        _, realm_user = force_realm_user(realm=self.realm)
        existing_user = force_user(email=realm_user.email, active=False, remote=True)
        self._assert_refused(realm_user, "inactive", [existing_user])
        first_name = existing_user.first_name
        existing_user.refresh_from_db()
        self.assertEqual(existing_user.first_name, first_name)
        self.assertNotEqual(existing_user.first_name, realm_user.first_name)
        self._assert_not_linked(realm_user)

    def test_first_link_several_accounts(self):
        _, realm_user = force_realm_user(realm=self.realm)
        user1 = force_user(username=realm_user.username)  # username match, not remote
        user2 = force_user(email=realm_user.email, remote=True)  # email match, remote
        exception = self._assert_refused(realm_user, "several_accounts", sorted([user1, user2], key=lambda u: u.pk))
        self.assertEqual(len(exception.matching_users), 2)
        self._assert_not_linked(realm_user)

    def test_first_link_service_account(self):
        _, realm_user = force_realm_user(realm=self.realm)
        service_account = force_user(email=realm_user.email, service_account=True)
        self._assert_refused(realm_user, "service_account", [service_account])
        self._assert_not_linked(realm_user)
        self.assertEqual(User.objects.filter(username=realm_user.username).count(), 0)

    def _force_linked_realm_user(self, user, realm=None, deleted=False):
        _, linked_realm_user = force_realm_user(realm=realm or self.realm)
        linked_realm_user.user = user
        if deleted:
            linked_realm_user.deleted_at = timezone.now()
        linked_realm_user.save()
        return linked_realm_user

    def _enable_scim(self):
        self.realm.scim_enabled = True
        self.realm.save()

    def test_first_link_without_scim_uses_an_account_of_the_realm(self):
        # without SCIM, a new username in the IdP is a new realm user of the same person
        _, realm_user = force_realm_user(realm=self.realm)
        user = force_user(email=realm_user.email, remote=True)
        self._force_linked_realm_user(user)
        authenticated_user, events = self._authenticate(realm_user)
        self.assertEqual(authenticated_user, user)
        self._assert_link_event(events, realm_user, user)

    def test_scim_first_link_account_of_a_deleted_realm_user_refused(self):
        self._enable_scim()
        _, realm_user = force_realm_user(realm=self.realm)
        user = force_user(email=realm_user.email, active=False, remote=True)
        self._force_linked_realm_user(user, deleted=True)
        self._assert_refused(realm_user, "other_realm_user", [user])
        self._assert_not_linked(realm_user)

    def test_scim_first_link_account_of_a_realm_user_refused(self):
        self._enable_scim()
        _, realm_user = force_realm_user(realm=self.realm)
        user = force_user(username=realm_user.username, remote=True)
        self._force_linked_realm_user(user)
        self._assert_refused(realm_user, "other_realm_user", [user])
        self._assert_not_linked(realm_user)

    def test_scim_first_link_account_of_another_realm(self):
        self._enable_scim()
        _, realm_user = force_realm_user(realm=self.realm)
        user = force_user(email=realm_user.email, remote=True)
        self._force_linked_realm_user(user, realm=force_realm(enabled_for_login=True))
        authenticated_user, events = self._authenticate(realm_user)
        self.assertEqual(authenticated_user, user)
        self._assert_link_event(events, realm_user, user)

    def test_scim_first_link_new_account(self):
        self._enable_scim()
        _, realm_user = force_realm_user(realm=self.realm)
        user, events = self._authenticate(realm_user)
        self.assertEqual(user.username, realm_user.username)
        self.assertTrue(user.is_remote)
        self._assert_link_event(events, realm_user, user)

    def test_get_users_skips_the_empty_values(self):
        _, realm_user = force_realm_user(realm=self.realm)
        User.objects.create(username=get_random_string(12), email="")
        User.objects.create(username="", email=f"{get_random_string(12)}@zentral.com")
        user = force_user(email=realm_user.email)
        realm_user.username = ""
        self.assertEqual(list(realm_user.get_users()), [user])
        realm_user.email = ""
        self.assertEqual(list(realm_user.get_users()), [])

    # linked

    def test_linked_user(self):
        _, realm_user = force_realm_user(realm=self.realm)
        user = force_user(remote=True)  # no match
        realm_user.user = user
        realm_user.save()
        authenticated_user, events = self._authenticate(realm_user)
        self.assertEqual(authenticated_user, user)
        self.assertEqual(authenticated_user.first_name, realm_user.first_name)
        self.assertEqual(events, [])

    def test_link_holds_after_the_identifiers_change(self):
        _, realm_user = force_realm_user(realm=self.realm)
        user, _ = self._authenticate(realm_user)
        # another account gets the email and the username of the realm user
        user.email = f"{get_random_string(12)}@zentral.com"
        user.username = get_random_string(12)
        user.save()
        other_user = force_user(username=realm_user.username, email=realm_user.email)
        authenticated_user, events = self._authenticate(realm_user)
        self.assertEqual(authenticated_user, user)
        self.assertEqual(events, [])
        realm_user.refresh_from_db()
        self.assertEqual(realm_user.user, user)
        self.assertEqual(other_user.realmuser_set.count(), 0)

    def test_link_read_under_the_lock(self):
        # a SCIM write linked the realm user after the login loaded it
        _, realm_user = force_realm_user(realm=self.realm)
        user = force_user(remote=True)
        RealmUser.objects.filter(pk=realm_user.pk).update(user=user)
        self.assertIsNone(realm_user.user)
        authenticated_user, events = self._authenticate(realm_user)
        self.assertEqual(authenticated_user, user)
        self.assertEqual(realm_user.user, user)
        self.assertEqual(events, [])

    def test_linked_inactive_user_refused(self):
        _, realm_user = force_realm_user(realm=self.realm)
        user = force_user(active=False, remote=True)
        realm_user.user = user
        realm_user.save()
        # an active account matches, and is not used
        matching_user = force_user(email=realm_user.email)
        self._assert_refused(realm_user, "inactive")
        realm_user.refresh_from_db()
        self.assertEqual(realm_user.user, user)
        self.assertEqual(matching_user.realmuser_set.count(), 0)

    def test_linked_superuser_refused(self):
        _, realm_user = force_realm_user(realm=self.realm)
        user = force_user(username=realm_user.username)
        self._authenticate(realm_user)
        user.is_superuser = True
        user.save()
        self._assert_refused(realm_user, "superuser")
        realm_user.refresh_from_db()
        self.assertEqual(realm_user.user, user)

    def test_linked_service_account_refused(self):
        _, realm_user = force_realm_user(realm=self.realm)
        service_account = force_user(service_account=True)
        realm_user.user = service_account
        realm_user.save()
        self._assert_refused(realm_user, "service_account")

    def test_link_again_after_the_account_deletion(self):
        _, realm_user = force_realm_user(realm=self.realm)
        user, _ = self._authenticate(realm_user)
        user.delete()
        realm_user.refresh_from_db()
        self.assertIsNone(realm_user.user)
        new_user, events = self._authenticate(realm_user)
        self.assertNotEqual(new_user.pk, user.pk)
        self.assertEqual(new_user.username, realm_user.username)
        self._assert_link_event(events, realm_user, new_user)

    def test_lock_order(self):
        _, realm_user = force_realm_user(realm=self.realm)
        user = force_user(remote=True)
        realm_user.user = user
        realm_user.save()
        with CaptureQueriesContext(connection) as queries:
            self._authenticate(realm_user)
        locks = [q["sql"].split(" FROM ")[1].split(" ")[0]
                 for q in queries.captured_queries if q["sql"].endswith("FOR UPDATE")]
        self.assertEqual(locks, ['"realms_realmuser"', '"accounts_user"'])

    # an account created between the lookup and the creation

    def _concurrent_user(self, realm_user, **kwargs):
        user = force_user(**kwargs)
        self.enterContext(patch("realms.models.RealmUser.get_users", return_value=User.objects.none()))
        return user

    def test_concurrent_remote_user(self):
        _, realm_user = force_realm_user(realm=self.realm)
        existing_user = self._concurrent_user(realm_user, email=realm_user.email, remote=True)
        user, events = self._authenticate(realm_user)
        self.assertEqual(user, existing_user)
        self.assertEqual(user.first_name, realm_user.first_name)
        self._assert_link_event(events, realm_user, existing_user)

    def test_concurrent_inactive_user_refused(self):
        _, realm_user = force_realm_user(realm=self.realm)
        user = self._concurrent_user(realm_user, email=realm_user.email, active=False, remote=True)
        self._assert_refused(realm_user, "inactive", [user])
        self._assert_not_linked(realm_user)

    def test_concurrent_superuser_refused(self):
        _, realm_user = force_realm_user(realm=self.realm)
        user = self._concurrent_user(realm_user, email=realm_user.email, superuser=True)
        self._assert_refused(realm_user, "superuser", [user])
        self._assert_not_linked(realm_user)

    def test_scim_concurrent_account_of_a_realm_user_refused(self):
        self._enable_scim()
        _, realm_user = force_realm_user(realm=self.realm)
        user = self._concurrent_user(realm_user, email=realm_user.email, remote=True)
        self._force_linked_realm_user(user, deleted=True)
        self._assert_refused(realm_user, "other_realm_user", [user])
        self._assert_not_linked(realm_user)

    def test_concurrent_multiple_users_refused(self):
        _, realm_user = force_realm_user(realm=self.realm)
        user1 = self._concurrent_user(realm_user, username=realm_user.username)
        user2 = force_user(email=realm_user.email)
        self._assert_refused(realm_user, "several_accounts", sorted([user1, user2], key=lambda u: u.pk))
        self._assert_not_linked(realm_user)

    def test_concurrent_integrity_error_without_user(self):
        request = self.factory.get("/")
        _, realm_user = force_realm_user(realm=self.realm)
        self.enterContext(patch("realms.models.RealmUser.get_users", return_value=User.objects.none()))
        with patch.object(User, "save", side_effect=IntegrityError("yolo")), self.assertRaises(IntegrityError):
            self.backend.authenticate(request, realm_user)
        self._assert_not_linked(realm_user)

    # get_user

    def test_get_user(self):
        user = force_user()
        self.assertEqual(self.backend.get_user(user.pk), user)

    def test_get_user_unknown(self):
        self.assertIsNone(self.backend.get_user(0))

    def test_get_user_inactive(self):
        user = force_user(active=False)
        self.assertIsNone(self.backend.get_user(user.pk))

    def test_get_user_superuser(self):
        # a realm session ends when its user becomes a superuser
        user = force_user(superuser=True)
        self.assertIsNone(self.backend.get_user(user.pk))

    def test_get_user_service_account(self):
        user = force_user(service_account=True)
        self.assertIsNone(self.backend.get_user(user.pk))
