import logging
from django.conf import settings
from django.contrib.auth import authenticate, login
from django.urls import reverse
from accounts.events import FailedLoginEvent, post_group_membership_updates
from zentral.core.events.base import EventMetadata, EventRequest
from .exceptions import RealmLoginRefused
from .middlewares import SESSION_KEY
from .models import RealmGroupMapping, linked_objects_keys_of


logger = logging.getLogger("zentral.realms.utils")


def get_realm_user_mapped_realm_groups(realm_user):
    mapped_realm_groups = None
    claims = realm_user.claims
    if "ava" in claims:
        # special case for SAML
        claims = claims["ava"]
    for realm_group_mapping in (
        RealmGroupMapping.objects.select_related("realm_group")
                                 .filter(realm_group__realm=realm_user.realm)
    ):
        if mapped_realm_groups is None:
            mapped_realm_groups = set()
        claim_values = claims.get(realm_group_mapping.claim)
        if not isinstance(claim_values, list):
            claim_values = [claim_values]
        for claim_value in claim_values:
            if not isinstance(claim_value, str):
                claim_value = str(claim_value)
            if realm_group_mapping.separator:
                values = claim_value.split(realm_group_mapping.separator)
            else:
                values = [claim_value]
            if realm_group_mapping.value in values:
                mapped_realm_groups.add(realm_group_mapping.realm_group)
                break
    return mapped_realm_groups


def apply_realm_group_mappings(realm_user):
    new_realm_groups = get_realm_user_mapped_realm_groups(realm_user)
    if new_realm_groups is None:
        return
    current_realm_groups = set(realm_user.groups.all())
    # we add any missing SCIM group because we do not want to interfere with SCIM
    new_realm_groups.update(g for g in current_realm_groups if g.scim_managed)
    if current_realm_groups != new_realm_groups:
        realm_user.groups.set(new_realm_groups)


def get_realm_user_mapped_groups(realm_user):
    mapped_groups = set()
    for realm_group, _ in realm_user.groups_with_types():
        for role_mapping in realm_group.rolemapping_set.select_related("group").all():
            mapped_groups.add(role_mapping.group)
    return mapped_groups


def apply_role_mappings(request, realm_user):
    user = request.user
    if not user.is_remote:
        return
    mapped_groups = get_realm_user_mapped_groups(realm_user)
    current_groups = set(user.groups.all())
    if current_groups != mapped_groups:
        user.groups.set(mapped_groups)
        post_group_membership_updates(request, mapped_groups - current_groups, current_groups - mapped_groups)


def post_failed_login_event(request, refusal):
    realm_user = refusal.realm_user
    payload = {
        "realm": realm_user.realm.serialize_for_event(keys_only=True),
        "realm_user": realm_user.serialize_for_event(),
        "reason": refusal.reason,
    }
    if refusal.matching_users is not None:
        linked_realm_users = realm_user.get_linked_realm_users(refusal.matching_users)
        payload["matching_accounts"] = [
            {"pk": user.pk,
             "username": user.username,
             "is_active": user.is_active,
             "linked_realm_users": [
                 {"pk": str(linked_realm_user.pk),
                  "username": linked_realm_user.username,
                  "deleted_at": linked_realm_user.deleted_at.isoformat() if linked_realm_user.deleted_at else None}
                 for linked_realm_user in linked_realm_users[user.pk]
             ]}
            for user in refusal.matching_users
        ]
    metadata = EventMetadata(request=EventRequest.build_from_request(request))
    metadata.add_objects(linked_objects_keys_of(realm_user.realm, realm_user))
    FailedLoginEvent(metadata, payload).post()


def login_callback(request, realm_authentication_session, next_url=None):
    """
    Realm authorization session callback used to log realm users in,
    as Zentral users
    """
    # login
    realm_user = realm_authentication_session.user
    try:
        user = authenticate(request=request, realm_user=realm_user)
    except RealmLoginRefused as refusal:
        post_failed_login_event(request, refusal)
        raise
    if not user:
        # Django posted the failed login event
        raise RealmLoginRefused

    # update session
    # need to update the session before the login to be able to get the information from the auth signal
    request.session[SESSION_KEY] = str(realm_authentication_session.pk)
    login(request, user)
    request.session.set_expiry(realm_authentication_session.computed_expiry())

    # update the Zentral user groups (roles)
    apply_role_mappings(request, realm_user)

    return next_url or settings.LOGIN_REDIRECT_URL


def test_callback(request, realm_authentication_session):
    """
    Realm authorization session callback used to test the realm
    """
    return reverse("realms:authentication_session",
                   args=(realm_authentication_session.realm.pk,
                         realm_authentication_session.pk))
