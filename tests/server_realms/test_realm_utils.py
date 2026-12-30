from unittest.mock import patch
from django.contrib.auth.models import AnonymousUser, Group
from django.http import HttpRequest
from django.test import RequestFactory, TestCase
from django.utils import timezone
from django.utils.crypto import get_random_string
from accounts.events import FailedLoginEvent
from accounts.models import User
from realms.backends.views import finalize_session
from realms.exceptions import RealmLoginRefused
from realms.middlewares import SESSION_KEY
from realms.models import RealmAuthenticationSession, RealmGroupMapping, RoleMapping
from realms.utils import (apply_realm_group_mappings, apply_role_mappings,
                          get_realm_user_mapped_groups, get_realm_user_mapped_realm_groups,
                          login_callback)
from .utils import force_realm, force_realm_user, force_realm_group, force_user


class RealmUtilsTestCase(TestCase):

    # apply_role_mappings

    def test_apply_role_mapping_user_not_remote(self):
        realm_group = force_realm_group()
        _, realm_user = force_realm_user(realm=realm_group.realm, group=realm_group)
        user = User.objects.create_user(realm_user.username, realm_user.email, get_random_string(12))
        user.is_remote = False  # groups not updated if user is not remote
        self.assertEqual(user.groups.count(), 0)
        group = Group.objects.create(name=get_random_string(12))
        RoleMapping.objects.create(
            realm_group=realm_group,
            group=group,
        )
        request = HttpRequest()
        request.user = user
        apply_role_mappings(request, realm_user)
        self.assertEqual(user.groups.count(), 0)

    def test_apply_role_mapping(self):
        realm_group = force_realm_group()
        _, realm_user = force_realm_user(realm=realm_group.realm, group=realm_group)
        user = User.objects.create_user(realm_user.username, realm_user.email, get_random_string(12))
        user.is_remote = True  # groups updated if user is remote
        self.assertEqual(user.groups.count(), 0)
        group = Group.objects.create(name=get_random_string(12))
        RoleMapping.objects.create(
            realm_group=realm_group,
            group=group,
        )
        request = HttpRequest()
        request.user = user
        request.session = self.client.session  # for the events
        apply_role_mappings(request, realm_user)
        self.assertEqual(user.groups.count(), 1)
        self.assertEqual(user.groups.first(), group)

    # login_callback

    @patch("zentral.core.queues.backends.kombu.EventQueues.post_event")
    def test_login_callback_inactive_user(self, post_event):
        realm = force_realm(enabled_for_login=True)
        _, realm_user = force_realm_user(realm=realm)
        user = force_user(email=realm_user.email, active=False)
        ras = RealmAuthenticationSession.objects.create(
            realm=realm,
            user=realm_user,
            callback="realms.utils.login_callback",
        )
        request = RequestFactory().get("/")
        request.session = self.client.session
        request.user = AnonymousUser()
        with self.assertRaises(RealmLoginRefused) as cm:
            login_callback(request, ras)
        self.assertEqual(cm.exception.args, ("This Zentral account cannot log in with a realm. "
                                             "Log in with a password, or ask an administrator.",))
        self.assertNotIn(SESSION_KEY, request.session)
        self.assertEqual(len(post_event.call_args_list), 1)
        self.assertIsInstance(post_event.call_args_list[0].args[0], FailedLoginEvent)
        user.refresh_from_db()
        self.assertIsNone(user.last_login)

    @patch("zentral.core.queues.backends.kombu.EventQueues.post_event")
    def test_login_callback_superuser(self, post_event):
        realm = force_realm(enabled_for_login=True)
        _, realm_user = force_realm_user(realm=realm)
        user = force_user(email=realm_user.email, superuser=True)
        ras = RealmAuthenticationSession.objects.create(
            realm=realm,
            user=realm_user,
            callback="realms.utils.login_callback",
        )
        request = RequestFactory().get("/")
        request.session = self.client.session
        request.user = AnonymousUser()
        with self.assertRaises(RealmLoginRefused) as cm, \
             self.assertLogs("server.accounts.auth_backends", level="WARNING"):
            login_callback(request, ras)
        self.assertEqual(cm.exception.args, ("This Zentral account cannot log in with a realm. "
                                             "Log in with a password, or ask an administrator.",))
        self.assertNotIn(SESSION_KEY, request.session)
        self.assertEqual(len(post_event.call_args_list), 1)
        self.assertIsInstance(post_event.call_args_list[0].args[0], FailedLoginEvent)
        user.refresh_from_db()
        self.assertIsNone(user.last_login)
        self.assertTrue(user.is_superuser)

    def _login_callback(self, realm_user):
        ras = RealmAuthenticationSession.objects.create(
            realm=realm_user.realm,
            user=realm_user,
            callback="realms.utils.login_callback",
        )
        request = RequestFactory().get("/")
        request.session = self.client.session
        request.user = AnonymousUser()
        with patch("zentral.core.queues.backends.kombu.EventQueues.post_event") as post_event, \
             self.assertRaises(RealmLoginRefused) as cm, \
             self.assertLogs("server.accounts.auth_backends", level="WARNING"):
            login_callback(request, ras)
        self.assertEqual(cm.exception.args, (RealmLoginRefused.message,))
        self.assertNotIn(SESSION_KEY, request.session)
        self.assertEqual(len(post_event.call_args_list), 1)
        event = post_event.call_args_list[0].args[0]
        self.assertIsInstance(event, FailedLoginEvent)
        self.assertEqual(event.metadata.serialize()["objects"],
                         {"realms_realm": [str(realm_user.realm.pk)], "realm_user": [str(realm_user.pk)]})
        realm_user.refresh_from_db()
        return event.payload

    def _expected_payload(self, realm_user, reason, matching_accounts=None):
        payload = {"realm": {"pk": str(realm_user.realm.pk), "name": realm_user.realm.name},
                   "realm_user": realm_user.serialize_for_event(),
                   "reason": reason}
        if matching_accounts is not None:
            payload["matching_accounts"] = matching_accounts
        return payload

    def test_failed_login_event_first_link_inactive(self):
        realm = force_realm(enabled_for_login=True)
        _, realm_user = force_realm_user(realm=realm)
        user = force_user(email=realm_user.email, active=False, remote=True)
        # the realm users of the realm that link to the user, deleted ones included
        _, deleted_realm_user = force_realm_user(realm=realm)
        deleted_realm_user.user = user
        deleted_realm_user.deleted_at = timezone.now()
        deleted_realm_user.save()
        _, linked_realm_user = force_realm_user(realm=realm)
        linked_realm_user.user = user
        linked_realm_user.save()
        # not a realm user of the realm
        _, other_realm_user = force_realm_user(realm=force_realm(enabled_for_login=True))
        other_realm_user.user = user
        other_realm_user.save()
        payload = self._login_callback(realm_user)
        self.assertIsNone(realm_user.user)
        self.assertNotIn("user", payload["realm_user"])
        self.assertEqual(
            payload,
            self._expected_payload(
                realm_user, "inactive",
                [{"pk": user.pk,
                  "username": user.username,
                  "is_active": False,
                  "linked_realm_users": sorted(
                      [{"pk": str(deleted_realm_user.pk),
                        "username": deleted_realm_user.username,
                        "deleted_at": deleted_realm_user.deleted_at.isoformat()},
                       {"pk": str(linked_realm_user.pk),
                        "username": linked_realm_user.username,
                        "deleted_at": None}],
                      key=lambda d: d["username"]
                  )}]
            )
        )

    def test_failed_login_event_first_link_superuser(self):
        realm = force_realm(enabled_for_login=True)
        _, realm_user = force_realm_user(realm=realm)
        user = force_user(username=realm_user.username, superuser=True)
        payload = self._login_callback(realm_user)
        self.assertEqual(
            payload,
            self._expected_payload(realm_user, "superuser",
                                   [{"pk": user.pk, "username": user.username, "is_active": True,
                                     "linked_realm_users": []}])
        )

    def test_failed_login_event_first_link_service_account(self):
        realm = force_realm(enabled_for_login=True)
        _, realm_user = force_realm_user(realm=realm)
        service_account = force_user(email=realm_user.email, service_account=True)
        payload = self._login_callback(realm_user)
        self.assertEqual(
            payload,
            self._expected_payload(realm_user, "service_account",
                                   [{"pk": service_account.pk, "username": service_account.username,
                                     "is_active": True, "linked_realm_users": []}])
        )

    def test_failed_login_event_several_accounts(self):
        realm = force_realm(enabled_for_login=True)
        _, realm_user = force_realm_user(realm=realm)
        user1 = force_user(username=realm_user.username)
        user2 = force_user(email=realm_user.email, active=False)
        payload = self._login_callback(realm_user)
        self.assertEqual(
            payload,
            self._expected_payload(realm_user, "several_accounts",
                                   [{"pk": user.pk, "username": user.username, "is_active": user.is_active,
                                     "linked_realm_users": []}
                                    for user in sorted([user1, user2], key=lambda u: u.pk)])
        )

    def test_failed_login_event_other_realm_user(self):
        realm = force_realm(enabled_for_login=True)
        realm.scim_enabled = True
        realm.save()
        _, realm_user = force_realm_user(realm=realm)
        user = force_user(email=realm_user.email, remote=True)
        _, deleted_realm_user = force_realm_user(realm=realm)
        deleted_realm_user.user = user
        deleted_realm_user.deleted_at = timezone.now()
        deleted_realm_user.save()
        payload = self._login_callback(realm_user)
        self.assertIsNone(realm_user.user)
        self.assertEqual(
            payload,
            self._expected_payload(realm_user, "other_realm_user",
                                   [{"pk": user.pk, "username": user.username, "is_active": True,
                                     "linked_realm_users": [
                                         {"pk": str(deleted_realm_user.pk),
                                          "username": deleted_realm_user.username,
                                          "deleted_at": deleted_realm_user.deleted_at.isoformat()}
                                     ]}])
        )

    def test_failed_login_event_linked_inactive(self):
        realm = force_realm(enabled_for_login=True)
        _, realm_user = force_realm_user(realm=realm)
        user = force_user(active=False, remote=True)
        realm_user.user = user
        realm_user.save()
        payload = self._login_callback(realm_user)
        self.assertEqual(payload, self._expected_payload(realm_user, "inactive"))
        self.assertEqual(payload["realm_user"]["user"], {"pk": user.pk, "username": user.username})

    def test_failed_login_event_linked_superuser(self):
        realm = force_realm(enabled_for_login=True)
        _, realm_user = force_realm_user(realm=realm)
        user = force_user(superuser=True)
        realm_user.user = user
        realm_user.save()
        payload = self._login_callback(realm_user)
        self.assertEqual(payload, self._expected_payload(realm_user, "superuser"))
        self.assertEqual(payload["realm_user"]["user"], {"pk": user.pk, "username": user.username})

    @patch("realms.utils.authenticate", return_value=None)
    def test_login_callback_no_user(self, authenticate):
        realm = force_realm(enabled_for_login=True)
        _, realm_user = force_realm_user(realm=realm)
        ras = RealmAuthenticationSession.objects.create(realm=realm, user=realm_user,
                                                        callback="realms.utils.login_callback")
        request = RequestFactory().get("/")
        request.session = self.client.session
        request.user = AnonymousUser()
        with patch("zentral.core.queues.backends.kombu.EventQueues.post_event") as post_event, \
             self.assertRaises(RealmLoginRefused) as cm:
            login_callback(request, ras)
        self.assertEqual(cm.exception.args, (RealmLoginRefused.message,))
        self.assertIsNone(cm.exception.reason)
        post_event.assert_not_called()

    def test_login_callback_links_the_user(self):
        realm = force_realm(enabled_for_login=True)
        _, realm_user = force_realm_user(realm=realm)
        user = force_user(email=realm_user.email, remote=True)
        ras = RealmAuthenticationSession.objects.create(realm=realm, user=realm_user,
                                                        callback="realms.utils.login_callback")
        request = RequestFactory().get("/")
        request.session = self.client.session
        request.user = AnonymousUser()
        self.assertEqual(login_callback(request, ras, next_url="/yolo/"), "/yolo/")
        self.assertEqual(request.user, user)
        self.assertEqual(request.session[SESSION_KEY], str(ras.pk))
        realm_user.refresh_from_db()
        self.assertEqual(realm_user.user, user)

    @patch("zentral.core.queues.backends.kombu.EventQueues.post_event")
    def test_finalize_session_refused_login(self, post_event):
        realm = force_realm(enabled_for_login=True)
        _, realm_user = force_realm_user(realm=realm)
        force_user(email=realm_user.email, superuser=True)
        ras = RealmAuthenticationSession.objects.create(
            realm=realm,
            callback="realms.utils.login_callback",
        )
        request = RequestFactory().get("/")
        request.session = self.client.session
        request.user = AnonymousUser()
        with self.assertLogs("server.accounts.auth_backends", level="WARNING"), \
             self.assertNoLogs("zentral.realms.backends.views"):
            response = finalize_session(ras, request, realm_user)
        self.assertEqual(response.status_code, 403)
        self.assertContains(response, "This Zentral account cannot log in with a realm.", status_code=403)

    # get_realm_user_mapped_groups

    def test_realm_user_mapped_groups_no_match(self):
        realm, realm_user = force_realm_user()
        realm_group = force_realm_group(realm=realm)
        group = Group.objects.create(name=get_random_string(12))
        RoleMapping.objects.create(
            realm_group=realm_group,
            group=group,
        )
        self.assertEqual(get_realm_user_mapped_groups(realm_user), set())

    def test_realm_user_mapped_groups_with_parent(self):
        parent_group = force_realm_group()
        child_group = force_realm_group(realm=parent_group.realm, parent=parent_group)
        group = Group.objects.create(name=get_random_string(12))
        _, realm_user = force_realm_user(realm=parent_group.realm, group=child_group)
        RoleMapping.objects.create(
            realm_group=parent_group,
            group=group,
        )
        self.assertEqual(get_realm_user_mapped_groups(realm_user), {group})

    # apply_realm_group_mappings

    def test_apply_realm_group_mappings_no_mappings(self):
        _, realm_user = force_realm_user()
        realm_group = force_realm_group(realm=realm_user.realm)
        realm_user.groups.add(realm_group)
        apply_realm_group_mappings(realm_user)
        self.assertEqual(realm_user.groups.count(), 1)
        self.assertEqual(realm_user.groups.first(), realm_group)

    def test_apply_realm_group_mappings_set_one(self):
        realm, realm_user = force_realm_user()
        realm_user.claims = {"Yolo": "Fomo",
                             "Un": 1}
        realm_user.save()
        old_realm_group = force_realm_group(realm=realm)
        new_realm_group = force_realm_group(realm=realm)
        realm.scim_enabled = True
        scim_realm_group = force_realm_group(realm=realm)
        self.assertTrue(scim_realm_group.scim_managed is True)
        self.assertIsNotNone(scim_realm_group.scim_external_id)
        realm_user.groups.add(old_realm_group)  # this one will be removed
        realm_user.groups.add(scim_realm_group)  # this one should not be affected
        self.assertEqual(realm_user.groups.count(), 2)
        RealmGroupMapping.objects.create(
            claim="Un",
            separator="",
            value="1",
            realm_group=new_realm_group,
        )
        apply_realm_group_mappings(realm_user)
        self.assertEqual(realm_user.groups.count(), 2)
        self.assertEqual(set(realm_user.groups.all()), {new_realm_group, scim_realm_group})

    # get_realm_user_mapped_realm_groups

    def test_realm_user_mapped_realm_groups_no_mappings(self):
        _, realm_user = force_realm_user()
        self.assertIsNone(get_realm_user_mapped_realm_groups(realm_user))

    def test_realm_user_mapped_realm_groups_different_realm_no_mappings(self):
        _, realm_user = force_realm_user()
        realm_group = force_realm_group()
        self.assertNotEqual(realm_user.realm, realm_group.realm)
        RealmGroupMapping.objects.create(
            claim="Yolo",
            separator="",
            value="Fomo",
            realm_group=realm_group,
        )
        self.assertIsNone(get_realm_user_mapped_realm_groups(realm_user))

    def test_realm_user_mapped_realm_groups_no_claims(self):
        realm, realm_user = force_realm_user()
        realm_group = force_realm_group(realm=realm)
        RealmGroupMapping.objects.create(
            claim="Yolo",
            separator="",
            value="Fomo",
            realm_group=realm_group,
        )
        self.assertEqual(len(get_realm_user_mapped_realm_groups(realm_user)), 0)

    def test_realm_user_mapped_realm_groups_no_list_no_sep_one_match(self):
        realm, realm_user = force_realm_user()
        realm_user.claims = {"Yolo": "Fomo",
                             "Un": 1}
        realm_group = force_realm_group(realm=realm)
        RealmGroupMapping.objects.create(
            claim="Un",
            separator="",
            value="1",
            realm_group=realm_group,
        )
        self.assertEqual(get_realm_user_mapped_realm_groups(realm_user), {realm_group})

    def test_realm_user_mapped_realm_groups_ava_list_no_sep_one_match(self):
        realm, realm_user = force_realm_user()
        realm_user.claims = {"ava": {"Yolo": "Fomo", "Un": [1]}}
        realm_group = force_realm_group(realm=realm)
        RealmGroupMapping.objects.create(
            claim="Un",
            separator="",
            value="1",
            realm_group=realm_group,
        )
        self.assertEqual(get_realm_user_mapped_realm_groups(realm_user), {realm_group})

    def test_realm_user_mapped_realm_groups_ava_list_no_sep_no_match(self):
        realm, realm_user = force_realm_user()
        realm_user.claims = {"ava": {"Yolo": "Fomo1;Fomo2;Fomo3", "Un": [1]}}
        realm_group = force_realm_group(realm=realm)
        RealmGroupMapping.objects.create(
            claim="Yolo",
            separator="",
            value="Fomo2",
            realm_group=realm_group,
        )
        self.assertEqual(len(get_realm_user_mapped_realm_groups(realm_user)), 0)

    def test_realm_user_mapped_realm_groups_ava_list_sep_one_match(self):
        realm, realm_user = force_realm_user()
        realm_user.claims = {"ava": {"Yolo": "Fomo1;Fomo2;Fomo3", "Un": [1]}}
        realm_group = force_realm_group(realm=realm)
        RealmGroupMapping.objects.create(
            claim="Yolo",
            separator=";",
            value="Fomo2",
            realm_group=realm_group,
        )
        self.assertEqual(get_realm_user_mapped_realm_groups(realm_user), {realm_group})
