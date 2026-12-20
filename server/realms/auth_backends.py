import logging
from django.db import transaction, IntegrityError
from django.db.models import Q
from accounts.auth_backends import ZentralBaseBackend
from accounts.models import User
from zentral.core.events.base import AuditEvent
from zentral.utils.views import post_audit_event
from .exceptions import RealmLoginRefused
from .models import RealmUser


logger = logging.getLogger("server.accounts.auth_backends")


class RealmBackend(ZentralBaseBackend):
    def user_can_authenticate(self, user):
        # a superuser logs in with a password only: through a realm, the IdP would be root.
        # it also ends the open realm sessions of a user who becomes a superuser.
        return not user.is_superuser and super().user_can_authenticate(user)

    def check_user(self, realm_user, user, matching_users=None):
        if self.user_can_authenticate(user):
            return
        if user.is_service_account:
            reason = "service_account"
        elif user.is_superuser:
            reason = "superuser"
        else:
            reason = "inactive"
        logger.warning("Realm user %s cannot log in as user %s: %s", realm_user.pk, user.pk, reason)
        raise RealmLoginRefused(reason, realm_user, matching_users)

    @staticmethod
    def update_user(user, realm_user):
        # Update user if necessary
        # Do not change the is_remote attribute because matching local users can login with a realm.
        if not user.is_remote:
            return
        user_updated = False
        for attr in ("first_name", "last_name"):
            val = getattr(realm_user, attr)
            if val and getattr(user, attr) != val:
                setattr(user, attr, val)
                user_updated = True
        if user_updated:
            user.save()

    @staticmethod
    def get_matching_users(realm_user):
        users = list(realm_user.get_users().select_for_update().order_by("pk"))
        if users:
            return users
        try:
            with transaction.atomic():
                user = User(email=realm_user.email,
                            username=realm_user.username,
                            is_remote=True,
                            first_name=realm_user.first_name or "",
                            last_name=realm_user.last_name or "")
                user.set_unusable_password()
                user.save()
        except IntegrityError:
            # an account with this email or this username was created in the meantime, or is a service account
            users = list(User.objects.select_for_update()
                                     .filter(Q(email=realm_user.email) | Q(username=realm_user.username))
                                     .order_by("pk"))
            if not users:
                raise
            return users
        return [user]

    def link_user(self, request, realm_user):
        # the first link, only to an account that logs in
        users = self.get_matching_users(realm_user)
        if len(users) > 1:
            logger.warning("Realm user %s matches several users", realm_user.pk)
            raise RealmLoginRefused("several_accounts", realm_user, users)
        user = users[0]
        if realm_user.realm.scim_enabled and realm_user.get_linked_realm_users(users)[user.pk]:
            # the rule of the SCIM first link: the IdP can give the email or the username of a former user to a
            # new user. Without SCIM, a realm user is a username, and a new username can be the same person.
            logger.warning("Realm user %s cannot log in as user %s: other realm user", realm_user.pk, user.pk)
            raise RealmLoginRefused("other_realm_user", realm_user, users)
        self.check_user(realm_user, user, users)
        prev_value = realm_user.serialize_for_event()
        realm_user.user = user
        realm_user.save(update_fields=["user", "updated_at"])
        post_audit_event(request, realm_user, AuditEvent.Action.UPDATED, prev_value=prev_value)
        return user

    def authenticate(self, request, realm_user):
        if not realm_user or not isinstance(realm_user, RealmUser):
            return None
        if not realm_user.realm.enabled_for_login:
            raise ValueError("Realm not enabled for login")
        if not realm_user.username or not realm_user.email:
            raise ValueError("Cannot authenticate user with empty email or username")
        with transaction.atomic():
            # the lock order of the SCIM writes: the realm user, then the account
            realm_user.user_id = (RealmUser.objects.select_for_update()
                                                   .values_list("user_id", flat=True)
                                                   .get(pk=realm_user.pk))
            user = realm_user.get_user_for_update()
            if user:
                self.check_user(realm_user, user)
            else:
                user = self.link_user(request, realm_user)
            self.update_user(user, realm_user)
        return user
