import json
from urllib.parse import urlencode

from django.conf import settings
from django.contrib.auth import REDIRECT_FIELD_NAME
from django.contrib.auth.mixins import AccessMixin
from django.core.exceptions import PermissionDenied
from django.db import transaction
from django.http import Http404, HttpResponseServerError
from django.shortcuts import render, resolve_url
from django.utils.http import url_has_allowed_host_and_scheme
from django.views.defaults import server_error as django_server_error
from django.views.generic import CreateView, DeleteView, ListView, UpdateView

from pbac.utils import check_request
from zentral.core.events.base import AuditEvent


class UserPaginationMixin:
    def get_paginate_by(self, queryset=None):
        return self.request.user.items_per_page


class UserPaginationListView(UserPaginationMixin, ListView):
    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        page = ctx['page_obj']
        if page.has_next():
            qd = self.request.GET.copy()
            qd['page'] = page.next_page_number()
            ctx['next_url'] = "?{}".format(qd.urlencode())
        if page.has_previous():
            qd = self.request.GET.copy()
            qd['page'] = page.previous_page_number()
            ctx['previous_url'] = "?{}".format(qd.urlencode())
        return ctx


def post_audit_event(request, instance, action, prev_value=None, machine_serial_number=None, object_extra=None):
    """Post an audit event once the surrounding transaction has committed.

    For the views that cannot use the mixins below, typically because they drive more than
    one form and so implement post() themselves. Note that on an update the prev_value has
    to be serialized before the forms are validated: a ModelForm writes the posted data
    onto its instance during validation, not in save().
    """
    def on_commit_callback():
        event = AuditEvent.build_from_request_and_instance(
            request, instance,
            action=action,
            prev_value=prev_value,
            machine_serial_number=machine_serial_number,
        )
        if object_extra:
            event.payload["object"].update(object_extra)
        event.post()

    transaction.on_commit(on_commit_callback)


def post_delete_audit_event(request, instance, machine_serial_number=None, on_commit_extra=None):
    """Post the audit event of an instance deleted in the surrounding transaction.

    Call it before the delete: the event reads the instance, and the delete clears its pk.
    """
    event = AuditEvent.build_from_request_and_instance(
        request, instance,
        action=AuditEvent.Action.DELETED,
        prev_value=instance.serialize_for_event(),
        machine_serial_number=machine_serial_number,
    )

    def on_commit_callback():
        event.post()
        if on_commit_extra:
            on_commit_extra()

    transaction.on_commit(on_commit_callback)


class AuditViewMixin:
    """Default for the audit views below and their DRF counterparts in zentral.utils.drf.

    A view whose audited object belongs to a single machine overrides this, so that its
    events also land on that machine's event timeline.
    """
    def get_audit_machine_serial_number(self):
        return None

    def on_commit_callback_extra(self):
        pass


class CreateViewWithAudit(AuditViewMixin, CreateView):
    def form_valid(self, form):
        response = super().form_valid(form)

        def on_commit_callback():
            event = AuditEvent.build_from_request_and_instance(
                self.request, self.object,
                action=AuditEvent.Action.CREATED,
                machine_serial_number=self.get_audit_machine_serial_number(),
            )
            event.post()
            self.on_commit_callback_extra()

        transaction.on_commit(on_commit_callback)
        return response


class UpdateViewWithAudit(AuditViewMixin, UpdateView):
    def form_valid(self, form):
        obj = self.get_object()  # self.object is already updated
        prev_value = obj.serialize_for_event()
        response = super().form_valid(form)

        def on_commit_callback():
            event = AuditEvent.build_from_request_and_instance(
                self.request, self.object,
                action=AuditEvent.Action.UPDATED,
                prev_value=prev_value,
                machine_serial_number=self.get_audit_machine_serial_number(),
            )
            event.post()
            self.on_commit_callback_extra()

        transaction.on_commit(on_commit_callback)
        return response


class DeleteViewWithAudit(AuditViewMixin, DeleteView):
    def form_valid(self, form):
        post_delete_audit_event(self.request, self.object, self.get_audit_machine_serial_number(),
                                self.on_commit_callback_extra)
        return super().form_valid(form)


def server_error(request, *args, **kwargs):
    accept = request.headers.get("Accept", "")
    json_content = None
    json_content_type = "application/json"
    if "application/scim+json" in accept:
        json_content_type = "application/scim+json"
        json_content = {
            'detail': 'Internal server error.',
            'schemas': ['urn:ietf:params:scim:api:messages:2.0:Error'],
            'status': 500
        }
    elif (
        request.path_info.startswith("/api/")
        or "application/json" in accept
    ):
        json_content = {"error": "Server Error (500)"}
    if json_content:
        return HttpResponseServerError(
            json.dumps(json_content),
            content_type=json_content_type
        )
    return django_server_error(request)


def csrf_failure(request, reason=""):
    # Django has already logged the reason. The token reasons all start with "CSRF ": a page opened before the last
    # login, or before a new CSRF cookie. The other reasons are Origin and Referer failures.
    if not reason.startswith("CSRF "):
        return render(request, "403.html", status=403)
    referer = request.headers.get("Referer")
    if referer and url_has_allowed_host_and_scheme(
        url=referer,
        allowed_hosts={request.get_host()},
        require_https=request.is_secure(),
    ):
        next_url = referer
        action = "Reload the page"
    else:
        next_url = resolve_url(settings.LOGIN_REDIRECT_URL)
        action = "Go to the home page"
    if not request.user.is_authenticated:
        next_url = "{}?{}".format(resolve_url(settings.LOGIN_URL), urlencode({REDIRECT_FIELD_NAME: next_url}))
        action = "Log in"
    return render(request, "csrf_failure.html", {"next_url": next_url, "action": action}, status=403)


def has_local_login(request):
    return not request.user.is_remote and not request.realm_authentication_session.is_remote


def is_local_superuser(request):
    return request.user.is_superuser and has_local_login(request)


class LocalUserRequiredMixin(AccessMixin):
    """Verify that the current user is not a remote user and has authenticated locally."""

    def dispatch(self, request, *args, **kwargs):
        if not request.user.is_authenticated:
            return self.handle_no_permission()
        if not has_local_login(request):
            raise PermissionDenied("Log in without using a realm to access this view.")
        return super().dispatch(request, *args, **kwargs)


class LocalSuperuserRequiredMixin(AccessMixin):
    """Require an authenticated superuser logged in with a local (non-realm)
    session. Used for capabilities that effectively grant root — like editing
    PBAC policies — which must be gated outside the policy system that they
    are meant to bound. Anonymous requests are redirected to login; everything
    else gets 403.
    """

    def dispatch(self, request, *args, **kwargs):
        if not request.user.is_authenticated:
            return self.handle_no_permission()
        if not is_local_superuser(request):
            raise PermissionDenied
        return super().dispatch(request, *args, **kwargs)


class UserFormKwargsMixin:
    # for a form that narrows its choices to what the user can use
    def get_form_kwargs(self):
        kwargs = super().get_form_kwargs()
        kwargs["user"] = self.request.user
        kwargs["request"] = self.request
        return kwargs


class PBACViewMixin(AccessMixin):
    pbac_request_class = None
    # True when the URL names the resource with a guessable id: a refusal gives the answer of an unknown id
    refusal_as_not_found = False

    def dispatch(self, request, *args, **kwargs):
        if not request.user.is_authenticated:
            return self.handle_no_permission()
        try:
            pbac_request = self.pbac_request_class(
                request.user,
                **self.get_pbac_request_kwargs(kwargs),
            )
            if pbac_request.unknown_context:
                # a preview is not a decision
                raise ValueError(f"{pbac_request} cannot gate a view")
            check_request(request, pbac_request)
        except (Http404, PermissionDenied):
            if self.refusal_as_not_found:
                # no message: the 404 page shows it, and the one of get_object_or_404 names the model
                raise Http404
            raise
        return super().dispatch(request, *args, **kwargs)
