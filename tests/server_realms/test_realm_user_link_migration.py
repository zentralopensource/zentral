from importlib import import_module

from django.apps import apps
from django.test import TestCase
from django.utils import timezone

from accounts.models import User
from realms.models import RealmUser
from .utils import force_realm, force_realm_user, force_user


migration = import_module("realms.migrations.0019_realmuser_user")


class RealmUserLinkMigrationTestCase(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.realm = force_realm(enabled_for_login=True)

    def _force_realm_user(self, realm=None, email=None, username=None, user=None, deleted=False):
        _, realm_user = force_realm_user(realm=realm or self.realm)
        realm_user.email = email or ""
        if username:
            realm_user.username = username
        realm_user.user = user
        if deleted:
            realm_user.deleted_at = timezone.now()
        realm_user.save()
        return realm_user

    def _migrate(self):
        migration.link_realm_users(apps, None)

    def _assert_link(self, realm_user, user):
        realm_user.refresh_from_db()
        self.assertEqual(realm_user.user, user)

    def test_email_match(self):
        user = force_user()
        realm_user = self._force_realm_user(email=user.email)
        self._migrate()
        self._assert_link(realm_user, user)

    def test_username_match(self):
        user = force_user()
        realm_user = self._force_realm_user(username=user.username)
        self._migrate()
        self._assert_link(realm_user, user)

    def test_email_and_username_same_user(self):
        user = force_user()
        realm_user = self._force_realm_user(email=user.email, username=user.username)
        self._migrate()
        self._assert_link(realm_user, user)

    def test_superuser_and_inactive_user(self):
        for user in (force_user(superuser=True), force_user(active=False)):
            realm_user = self._force_realm_user(email=user.email)
            self._migrate()
            self._assert_link(realm_user, user)

    def test_deleted_realm_user(self):
        user = force_user()
        realm_user = self._force_realm_user(email=user.email, deleted=True)
        self._migrate()
        self._assert_link(realm_user, user)

    def test_several_matching_users(self):
        user1 = force_user()
        user2 = force_user()
        realm_user = self._force_realm_user(email=user1.email, username=user2.username)
        self._migrate()
        self._assert_link(realm_user, None)

    def test_service_account(self):
        service_account = force_user(service_account=True)
        realm_user = self._force_realm_user(email=service_account.email)
        self._migrate()
        self._assert_link(realm_user, None)
        # the service account is not one of several matches
        user = force_user()
        realm_user.username = user.username
        realm_user.save()
        self._migrate()
        self._assert_link(realm_user, user)

    def test_realm_not_enabled_for_login(self):
        user = force_user()
        realm_user = self._force_realm_user(realm=force_realm(enabled_for_login=False), email=user.email)
        self._migrate()
        self._assert_link(realm_user, None)

    def test_empty_email(self):
        user = force_user()
        User.objects.filter(pk=user.pk).update(email="")
        realm_user = self._force_realm_user()
        self.assertEqual(realm_user.email, "")
        self._migrate()
        self._assert_link(realm_user, None)

    def test_linked_realm_user_unchanged(self):
        user = force_user()
        other_user = force_user()
        realm_user = self._force_realm_user(email=other_user.email, user=user)
        self._migrate()
        self._assert_link(realm_user, user)

    def test_same_user_several_realm_users(self):
        user = force_user()
        realm_user1 = self._force_realm_user(email=user.email, deleted=True)
        realm_user2 = self._force_realm_user(email=user.email)
        realm_user3 = self._force_realm_user(realm=force_realm(enabled_for_login=True), username=user.username)
        self._migrate()
        self.assertEqual(
            set(RealmUser.objects.filter(user=user).values_list("pk", flat=True)),
            {realm_user1.pk, realm_user2.pk, realm_user3.pk}
        )
