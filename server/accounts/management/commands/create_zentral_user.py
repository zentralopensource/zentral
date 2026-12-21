import json
import sys
import warnings
from datetime import UTC
from dateutil import parser
from dateutil.parser import ParserError, UnknownTimezoneWarning
from django.core.management.base import BaseCommand
from django.core.validators import EmailValidator, ValidationError
from django.db import transaction
from django.utils import timezone
from accounts.models import APIToken, Group, User
from accounts.password_reset import handler as password_reset_handler
from accounts.utils import delete_api_tokens
from zentral.core.events.base import AuditEvent
from zentral.core.queues import queues


class Command(BaseCommand):
    help = 'Create a Zentral user or service account.'

    def add_arguments(self, parser):
        parser.add_argument('username')
        parser.add_argument('email')
        parser.add_argument('--service-account', action='store_true',
                            help="Create a service account")
        parser.add_argument('--superuser', action='store_true',
                            help="User has all permissions without explicitly assigning them")
        parser.add_argument('--role', action='append', dest='roles', metavar='ROLE',
                            help="Add the user to a role. Can be used multiple times")
        parser.add_argument('--skip-if-existing', action='store_true')
        parser.add_argument('--with-api-token', action='store_true',
                            help="Generate an API token for the user")
        parser.add_argument('--api-token-name', type=str,
                            help="Set an API token name")
        parser.add_argument('--api-token-expiry', type=str,
                            help="Set an API token expiration date. A date without a time zone is in UTC")
        parser.add_argument('--json', action='store_true',
                            help="Set output mode to 'json'")
        parser.add_argument('--send-reset', action='store_true',
                            help="Send password reset")

    def exit_with_error(self, message, exit_code=1):
        if self.json:
            self.stdout.write(json.dumps({"error": message}, indent=2))
        else:
            self.stderr.write("{}: {}".format("ERROR" if exit_code else "WARNING", message))
        sys.exit(exit_code)

    def print(self, *args):
        if self.json:
            return
        self.stdout.write(" ".join(str(arg) for arg in args))

    def check_options(self):
        if self.service_account:
            if self.superuser:
                self.exit_with_error("A service account cannot be a super user", 5)
            elif self.send_reset:
                self.exit_with_error("A service account cannot receive a password reset", 6)
            self.with_api_token = True
            if self.api_token_name is None:
                self.api_token_name = 'Initial Service Account API Token'
        if self.superuser:
            # A super user skips PBAC: its API token is an unbounded credential, and a role
            # grants nothing it cannot already do.
            if self.with_api_token:
                self.exit_with_error("A super user cannot have an API token", 8)
            elif self.roles:
                self.exit_with_error("A super user cannot have roles", 9)
        if self.api_token_expiry:
            try:
                with warnings.catch_warnings():
                    # dateutil drops a time zone name it does not know, and returns a naive datetime
                    warnings.simplefilter("error", UnknownTimezoneWarning)
                    expiry = parser.parse(self.api_token_expiry)
            except (ParserError, UnknownTimezoneWarning):
                self.exit_with_error("Parameter api_token_expiry must be a valid date format", 7)
            if timezone.is_aware(expiry):
                # USE_TZ is False: the datetimes are stored naive, in UTC
                expiry = timezone.make_naive(expiry, UTC)
            self.api_token_expiry = expiry

    def check_username(self, username):
        username = username.strip()
        if not username:
            self.exit_with_error("invalid username", 11)
        self.context["username"] = username
        self.username = username

    def check_email(self, email):
        email = email.strip()
        email_validator = EmailValidator()
        try:
            email_validator(email)
        except ValidationError:
            self.exit_with_error("invalid email address", 12)
        self.context["email"] = email
        self.email = email

    def check_roles(self):
        self.groups = []
        for role in self.roles:
            role = role.strip()
            try:
                self.groups.append(Group.objects.get(name=role))
            except Group.DoesNotExist:
                self.exit_with_error(f"unknown role: {role}", 15)

    def check_user_conflict(self):
        user = None
        try:
            user = User.objects.get(username=self.username)
        except User.DoesNotExist:
            pass
        else:
            if user.email != self.email:
                self.exit_with_error(
                    f"user {self.username} exists with a different email: {user.email}",
                    13
                )
        try:
            user = User.objects.get(email=self.email)
        except User.DoesNotExist:
            pass
        else:
            if user.username != self.username:
                self.exit_with_error(
                    f"user with email {self.email} exists with a different username: {user.username}",
                    14
                )
        if user and user.is_remote and self.superuser:
            # a remote user only logs in through a realm, and a superuser logs in with a password only
            self.exit_with_error(f"remote user {self.username} cannot be a super user", 16)
        if user and user.is_service_account and self.superuser:
            self.exit_with_error(f"service account {self.username} cannot be a super user", 5)
        self.user = user

    def add_roles(self):
        if not self.groups:
            return False
        current_pks = set(self.user.groups.values_list("pk", flat=True))
        new_groups = [group for group in self.groups if group.pk not in current_pks]
        if not new_groups:
            return False
        self.user.groups.add(*new_groups)
        self.print("Roles added:", ", ".join(group.name for group in new_groups))
        return True

    def create_or_update_user(self):
        created = updated = False
        if not self.user:
            self.user = User.objects.create_user(
                self.username, self.email,
                is_service_account=self.service_account,
                is_superuser=self.superuser
            )
            created = True

            def on_commit_callback():
                event = AuditEvent.build(
                    instance=self.user,
                    action=AuditEvent.Action.CREATED,
                )
                event.post()

            transaction.on_commit(on_commit_callback)

            self.print("Superuser" if self.superuser else "User", self.username, self.email, "created")
            self.add_roles()
        else:
            if self.skip_if_existing:
                self.exit_with_error(f"User {self.username} already exists. Nothing to do.", exit_code=0)
            superuser_change = self.user.is_superuser != self.superuser
            prev_event_value = self.user.serialize_for_event() if superuser_change or self.groups else None
            if superuser_change:
                updated = True
                self.user.is_superuser = self.superuser
                self.user.save()
                if self.superuser:
                    self.print("Existing user", self.username, self.email, "promoted to superuser")
                    deleted_token_count = 0 if self.user.can_have_api_tokens else delete_api_tokens(self.user)
                    if deleted_token_count:
                        self.print("API tokens deleted:", deleted_token_count)
                else:
                    self.print("Existing superuser", self.username, self.email, "demoted")
            else:
                self.print("Superuser" if self.superuser else "User", self.username, self.email, "already exists")
            if self.add_roles():
                updated = True
            if updated:
                def on_commit_callback():
                    event = AuditEvent.build(
                        instance=self.user,
                        action=AuditEvent.Action.UPDATED,
                        prev_value=prev_event_value
                    )
                    event.post()

                transaction.on_commit(on_commit_callback)
        self.context.update({
            "created": created,
            "updated": updated
        })

    def create_api_token(self):
        self.context["api_token_created"] = False
        if self.with_api_token:
            if APIToken.objects.filter(user=self.user).exists():
                self.print("Existing API token")
            else:
                if self.api_token_expiry and self.api_token_expiry <= timezone.now():
                    self.exit_with_error("Parameter api_token_expiry must be in the future", 10)
                token, api_key = APIToken.objects.create_for_user(self.user,
                                                                  expiry=self.api_token_expiry,
                                                                  name=self.api_token_name)

                def on_commit_callback():
                    event = AuditEvent.build(
                        instance=token,
                        action=AuditEvent.Action.CREATED,
                    )
                    event.post()

                transaction.on_commit(on_commit_callback)

                self.context.update({
                    "api_token": api_key,
                    "api_token_created": True,
                })
                self.print("Created API token:", self.context["api_token"])

    def handle_password_reset(self):
        self.reset_url = None
        if not self.service_account:
            created = self.context["created"]
            if self.send_reset:
                password_reset_handler.send_password_reset(self.user, invitation=created)
                self.print("Password reset sent.")
            else:
                pr_context = password_reset_handler.get_password_reset_context(self.user, invitation=created)
                self.context["password_reset_url"] = pr_context["reset_url"]
                self.print("Password reset:", self.context["password_reset_url"])

    def output_json(self):
        if not self.json:
            return
        self.stdout.write(json.dumps(self.context, indent=2))

    def handle(self, *args, **kwargs):
        try:
            self.json = kwargs.get("json", False)
            self.service_account = kwargs.get("service_account", False)
            self.superuser = kwargs.get("superuser", False)
            self.skip_if_existing = kwargs.get("skip_if_existing", False)
            self.with_api_token = kwargs.get("with_api_token", False)
            self.api_token_name = kwargs.get("api_token_name", '')
            self.api_token_expiry = kwargs.get("api_token_expiry")
            self.send_reset = kwargs.get("send_reset", False)
            self.roles = kwargs.get("roles") or []
            self.context = {
                "service_account": self.service_account,
                "superuser": self.superuser,
                "roles": self.roles,
            }
            self.check_options()
            self.check_username(kwargs["username"])
            self.check_email(kwargs["email"])
            with transaction.atomic():
                self.check_roles()
                self.check_user_conflict()
                self.create_or_update_user()
                self.create_api_token()
            self.handle_password_reset()
            self.output_json()
        finally:
            queues.stop()
