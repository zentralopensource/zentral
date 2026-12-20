import logging
from django.contrib import messages
from django.contrib.auth.mixins import LoginRequiredMixin, PermissionRequiredMixin
from django.core.exceptions import PermissionDenied
from django.db import transaction
from django.http import Http404, HttpResponseRedirect
from django.shortcuts import get_object_or_404, redirect
from django.urls import reverse, reverse_lazy
from django.views.generic import CreateView, DetailView, FormView, ListView, TemplateView, UpdateView, View
from zentral.conf import api_base_url
from zentral.core.events.base import AuditEvent
from zentral.utils.views import (CreateViewWithAudit, DeleteViewWithAudit, LocalSuperuserRequiredMixin,
                                 LocalUserRequiredMixin, UpdateViewWithAudit, UserPaginationListView,
                                 is_local_superuser, post_audit_event, post_delete_audit_event)
from .backends.registry import backend_classes
from .forms import (AddRealmUserToGroupForm, RealmGroupMappingForm, RealmGroupSearchForm, RealmUserSearchForm,
                    RoleMappingForm)
from .models import (Realm, RealmAuthenticationSession,
                     RealmGroup, RealmGroupMapping, RoleMapping,
                     RealmUser, RealmUserGroupMembership,
                     realm_group_members_updated)
from .scim import SCIMException, SCIMUser
from .utils import get_realm_user_mapped_groups, get_realm_user_mapped_realm_groups


logger = logging.getLogger("zentral.realms.views")


class IndexView(LoginRequiredMixin, TemplateView):
    template_name = "realms/index.html"

    def get_context_data(self, **kwargs):
        if not self.request.user.has_module_perms("realms"):
            raise PermissionDenied("Not allowed")
        ctx = super().get_context_data(**kwargs)
        return ctx


class RealmListView(PermissionRequiredMixin, ListView):
    permission_required = "realms.view_realm"
    model = Realm

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        ctx["realms_count"] = ctx["object_list"].count()
        create_links = []
        if self.request.user.is_superuser and not self.request.realm_authentication_session.is_remote:
            create_links.extend(
                {"url": reverse("realms:create", args=(slug,)),
                 "anchor_text": backend_class.name}
                for slug, backend_class in backend_classes.items()
            )
        ctx["create_links"] = create_links
        return ctx


# The events carry no secret, only the keys of the secrets that the write changed.
def changed_secrets_object_extra(realm, prev_config):
    changed_secrets = realm.changed_secret_config_keys(prev_config)
    return {"changed_secrets": changed_secrets} if changed_secrets else None


class CreateRealmView(LocalSuperuserRequiredMixin, CreateView):
    template_name = "realms/realm_form.html"

    def get_form_class(self):
        try:
            backend_class = backend_classes[self.kwargs["backend"]]
        except KeyError:
            raise Http404
        return backend_class.get_form_class()

    def form_valid(self, form):
        self.object = form.save(commit=False)
        self.object.backend = self.kwargs["backend"]
        self.object.save()
        post_audit_event(self.request, self.object, AuditEvent.Action.CREATED,
                         object_extra=changed_secrets_object_extra(self.object, {}))
        return redirect(self.object)


class RealmView(PermissionRequiredMixin, DetailView):
    permission_required = "realms.view_realm"
    model = Realm

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        realm_group_mappings = (
            RealmGroupMapping.objects.select_related("realm_group")
                                     .filter(realm_group__realm=self.object)
                                     .order_by("claim", "value", "realm_group__display_name")
        )
        ctx["realm"] = self.object
        backend_instance = self.object.backend_instance
        ctx["backend_attributes"] = (
            backend_instance.extra_attributes_for_display(show_secrets=is_local_superuser(self.request))
            if backend_instance else []
        )
        if self.object.scim_enabled:
            scim_root_path = reverse(
                "realms_public:scim_resource_types", args=(self.object.pk,)
            ).replace("/ResourceTypes", "/")
            ctx["scim_root_url"] = f"{api_base_url()}{scim_root_path}"
        # realm group mappings
        ctx["realm_group_mappings"] = realm_group_mappings
        ctx["realm_group_mapping_count"] = realm_group_mappings.count()
        if is_local_superuser(self.request):
            ctx["create_realm_group_mapping_url"] = reverse("realms:create_realm_group_mapping")
        # role mappings
        role_mappings = (
            RoleMapping.objects.select_related("realm_group__realm", "group")
                               .filter(realm_group__realm=self.object)
                               .order_by("realm_group__display_name")
        )
        ctx["role_mappings"] = role_mappings
        ctx["role_mapping_count"] = role_mappings.count()
        if is_local_superuser(self.request):
            ctx["create_role_mapping_url"] = reverse("realms:create_role_mapping")
        # realm groups
        ctx["group_count"] = self.object.realmgroup_set.count()
        if ctx["group_count"] and self.request.user.has_perm("realms.view_realmgroup"):
            ctx["groups_url"] = reverse("realms:groups") + f"?realm={self.object.pk}"
        # realm users
        ctx["user_count"] = self.object.realmuser_set.count()
        if ctx["user_count"] and self.request.user.has_perm("realms.view_realmuser"):
            ctx["users_url"] = reverse("realms:users") + f"?realm={self.object.pk}"
        return ctx


class UpdateRealmView(LocalSuperuserRequiredMixin, UpdateView):
    model = Realm
    fields = ("name",)

    def get_form_class(self):
        backend_instance = self.object.backend_instance
        if backend_instance is None:
            raise Http404
        return backend_instance.get_form_class()

    def form_valid(self, form):
        prev_realm = self.get_object()  # self.object is already updated
        response = super().form_valid(form)
        post_audit_event(self.request, self.object, AuditEvent.Action.UPDATED,
                         prev_value=prev_realm.serialize_for_event(),
                         object_extra=changed_secrets_object_extra(self.object, prev_realm.config))
        return response


# realm groups


class RealmGroupListView(PermissionRequiredMixin, UserPaginationListView):
    permission_required = "realms.view_realmgroup"
    template_name = "realms/realmgroup_list.html"

    def get(self, request, *args, **kwargs):
        self.form = RealmGroupSearchForm(self.request.GET)
        self.form.is_valid()
        return super().get(request, *args, **kwargs)

    def get_queryset(self):
        return self.form.get_queryset()

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        ctx["form"] = self.form
        page = ctx["page_obj"]
        bc = []
        if page.number > 1:
            qd = self.request.GET.copy()
            qd.pop('page', None)
            ctx['reset_link'] = "?{}".format(qd.urlencode())
            reset_link = "?{}".format(qd.urlencode())
        else:
            reset_link = None
        if self.form.has_changed():
            bc.append((reverse("realms:groups"), "Groups"))
            bc.append((reset_link, "Search"))
        else:
            bc.append((reset_link, "Groups"))
        bc.append((None, f"page {page.number} of {page.paginator.num_pages}"))
        ctx["breadcrumbs"] = bc
        return ctx


class RealmGroupView(PermissionRequiredMixin, DetailView):
    permission_required = "realms.view_realmgroup"
    model = RealmGroup

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        ctx["realm"] = self.object.realm
        ctx["children"] = list(self.object.realmgroup_set.all().order_by("display_name"))
        ctx["user_count"] = RealmUserGroupMembership.objects.filter(group=self.object).count()
        if ctx["user_count"] and self.request.user.has_perm("realms.view_realmuser"):
            ctx["users_url"] = reverse("realms:users") + f"?realm={self.object.realm.pk}&realm_group={self.object.pk}"
        ctx["realm_group_mappings"] = self.object.realmgroupmapping_set.all().order_by("claim", "value")
        ctx["realm_group_mapping_count"] = ctx["realm_group_mappings"].count()
        if is_local_superuser(self.request):
            ctx["create_realm_group_mapping_url"] = reverse("realms:create_realm_group_mapping")
        ctx["role_mappings"] = self.object.rolemapping_set.all().order_by("group__name")
        ctx["role_mapping_count"] = ctx["role_mappings"].count()
        if is_local_superuser(self.request):
            ctx["create_role_mapping_url"] = reverse("realms:create_role_mapping")
        return ctx


# Until the delegated administration, a superuser writes the realm groups, their members and the mappings.
# They give roles, and holding a role is not holding its access: a forbid on a role escapes a comparison.


class CreateRealmGroupView(LocalSuperuserRequiredMixin, CreateViewWithAudit):
    model = RealmGroup
    fields = ("realm", "display_name",)


class UpdateRealmGroupView(LocalSuperuserRequiredMixin, UpdateViewWithAudit):
    model = RealmGroup
    fields = ("display_name",)

    def get_queryset(self):
        return RealmGroup.objects.for_update()


class DeleteRealmGroupView(LocalSuperuserRequiredMixin, DeleteViewWithAudit):
    success_url = reverse_lazy("realms:groups")

    def get_queryset(self):
        return RealmGroup.objects.for_deletion()

    def form_valid(self, form):
        realm = self.object.realm
        response = super().form_valid(form)
        realm_group_members_updated.send_robust(self.__class__, realm=realm, request=self.request)
        return response


# realm users


class RealmUserListView(PermissionRequiredMixin, UserPaginationListView):
    permission_required = "realms.view_realmuser"
    template_name = "realms/realmuser_list.html"

    def get(self, request, *args, **kwargs):
        self.form = RealmUserSearchForm(self.request.GET)
        self.form.is_valid()
        return super().get(request, *args, **kwargs)

    def get_queryset(self):
        return self.form.get_queryset()

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        ctx["form"] = self.form
        page = ctx["page_obj"]
        bc = []
        if page.number > 1:
            qd = self.request.GET.copy()
            qd.pop('page', None)
            ctx['reset_link'] = "?{}".format(qd.urlencode())
            reset_link = "?{}".format(qd.urlencode())
        else:
            reset_link = None
        if self.form.has_changed():
            bc.append((reverse("realms:users"), "Users"))
            bc.append((reset_link, "Search"))
        else:
            bc.append((reset_link, "Users"))
        bc.append((None, f"page {page.number} of {page.paginator.num_pages}"))
        ctx["breadcrumbs"] = bc
        return ctx


class RealmUserView(PermissionRequiredMixin, DetailView):
    permission_required = "realms.view_realmuser"
    model = RealmUser

    def get_queryset(self):
        return RealmUser.objects.select_related("realm", "user")

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        if self.object.user is None and self.object.realm.enabled_for_login:
            # why the realm user has no link
            matching_users = list(self.object.get_users().order_by("username"))
            linked_realm_users = self.object.get_linked_realm_users(matching_users)
            ctx["matching_users"] = [(user, linked_realm_users[user.pk]) for user in matching_users]
            ctx["can_link"] = is_local_superuser(self.request) and not self.object.deleted_at
        return ctx


class LinkRealmUserView(LocalSuperuserRequiredMixin, View):
    def post(self, request, *args, **kwargs):
        try:
            with transaction.atomic():
                realm_user = get_object_or_404(
                    RealmUser.objects.not_deleted().select_related("realm").select_for_update(of=("self",)),
                    pk=kwargs["pk"], user__isnull=True,
                )
                # only an account that matches the realm user
                user = get_object_or_404(realm_user.get_users().select_for_update(), pk=kwargs["user_pk"])
                prev_value = realm_user.serialize_for_event()
                realm_user.user = user
                realm_user.save(update_fields=["user", "updated_at"])
                post_audit_event(request, realm_user, AuditEvent.Action.UPDATED, prev_value=prev_value)
                if realm_user.realm.scim_enabled and realm_user.scim_updated_at:
                    # the IdP sends no write until the user changes: apply the SCIM state of the realm user now
                    SCIMUser(realm=realm_user.realm, resource=realm_user, request=request).update_user(user)
        except SCIMException as e:
            messages.error(request, f"Realm user not linked: {e.detail}")
        else:
            messages.info(request, f"Realm user linked to {user}")
        return redirect("realms:user", kwargs["pk"])


class AddRealmUserToGroupView(LocalSuperuserRequiredMixin, FormView):
    template_name = "realms/realmuser_add_to_group.html"
    form_class = AddRealmUserToGroupForm

    def get_object(self):
        self.realm_user = get_object_or_404(RealmUser.objects.not_deleted(), pk=self.kwargs["pk"])

    def get_context_data(self, **kwargs):
        self.get_object()
        ctx = super().get_context_data(**kwargs)
        ctx["realm_user"] = self.realm_user
        return ctx

    def get_form_kwargs(self):
        self.get_object()
        kwargs = super().get_form_kwargs()
        kwargs["realm_user"] = self.realm_user
        return kwargs

    def form_valid(self, form):
        membership = form.save()
        if membership:
            post_audit_event(self.request, membership, AuditEvent.Action.CREATED)
            realm_group_members_updated.send_robust(self.__class__, realm=self.realm_user.realm, request=self.request)
        return redirect(self.realm_user)


class RemoveRealmUserFromGroupView(LocalSuperuserRequiredMixin, TemplateView):
    template_name = "realms/realmuser_remove_from_group.html"

    def get_objects(self):
        self.realm_user = get_object_or_404(RealmUser, pk=self.kwargs["pk"])
        self.realm_group = get_object_or_404(
            RealmGroup,
            pk=self.kwargs["group_pk"],
            realm=self.realm_user.realm,
            scim_managed=False,
        )

    def get_context_data(self, **kwargs):
        self.get_objects()
        ctx = super().get_context_data(**kwargs)
        ctx["realm_user"] = self.realm_user
        ctx["realm_group"] = self.realm_group
        return ctx

    def post(self, request, *args, **kwargs):
        self.get_objects()
        deleted = False
        for membership in RealmUserGroupMembership.objects.filter(user=self.realm_user, group=self.realm_group):
            post_delete_audit_event(request, membership)
            membership.delete()
            deleted = True
        if deleted:
            realm_group_members_updated.send_robust(self.__class__, realm=self.realm_user.realm, request=self.request)
        return redirect(self.realm_user)


# realm group mappings


class RealmGroupMappingListView(PermissionRequiredMixin, ListView):
    permission_required = "realms.view_realmgroupmapping"
    model = RealmGroupMapping

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data()
        ctx["realm_group_mappings"] = ctx["object_list"]
        ctx["realm_group_mapping_count"] = ctx["object_list"].count()
        if is_local_superuser(self.request):
            ctx["create_realm_group_mapping_url"] = reverse("realms:create_realm_group_mapping")
        return ctx


class CreateRealmGroupMappingView(LocalSuperuserRequiredMixin, CreateViewWithAudit):
    model = RealmGroupMapping
    form_class = RealmGroupMappingForm
    success_url = reverse_lazy("realms:realm_group_mappings")


class UpdateRealmGroupMappingView(LocalSuperuserRequiredMixin, UpdateViewWithAudit):
    model = RealmGroupMapping
    form_class = RealmGroupMappingForm
    success_url = reverse_lazy("realms:realm_group_mappings")


class DeleteRealmGroupMappingView(LocalSuperuserRequiredMixin, DeleteViewWithAudit):
    model = RealmGroupMapping
    success_url = reverse_lazy("realms:realm_group_mappings")


# role mappings


class RoleMappingListView(PermissionRequiredMixin, ListView):
    permission_required = "realms.view_rolemapping"
    model = RoleMapping

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        ctx["role_mappings"] = ctx["object_list"]
        ctx["role_mapping_count"] = ctx["object_list"].count()
        if is_local_superuser(self.request):
            ctx["create_role_mapping_url"] = reverse("realms:create_role_mapping")
        return ctx


class CreateRoleMappingView(LocalSuperuserRequiredMixin, CreateViewWithAudit):
    model = RoleMapping
    form_class = RoleMappingForm


class UpdateRoleMappingView(LocalSuperuserRequiredMixin, UpdateViewWithAudit):
    model = RoleMapping
    form_class = RoleMappingForm


class DeleteRoleMappingView(LocalSuperuserRequiredMixin, DeleteViewWithAudit):
    model = RoleMapping
    success_url = reverse_lazy("realms:role_mappings")


# SSO Test views


class TestRealmView(LocalUserRequiredMixin, PermissionRequiredMixin, View):
    permission_required = "realms.view_realm"

    def post(self, request, *args, **kwargs):
        realm = get_object_or_404(Realm, pk=kwargs["pk"])
        callback = "realms.utils.test_callback"
        callback_kwargs = {}
        redirect_url = None
        try:
            redirect_url = realm.backend_instance.initialize_session(request, callback, **callback_kwargs)
        except Exception:
            logger.exception("Could not get realm %s redirect URL", realm.pk)
        if redirect_url:
            return HttpResponseRedirect(redirect_url)
        else:
            messages.error(request, "Configuration error")
            return HttpResponseRedirect(realm.get_absolute_url())


class RealmAuthenticationSessionView(LocalUserRequiredMixin, PermissionRequiredMixin, DetailView):
    permission_required = "realms.view_realm"
    model = RealmAuthenticationSession
    pk_url_kwarg = "ras_pk"

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        ras = ctx["object"]

        # session expiry
        computed_expiry = ctx["computed_expiry"] = ras.computed_expiry()
        ctx["login_session_expire_at_browser_close"] = computed_expiry == 0
        if ras.expires_at:
            idp_expiry_delta = ras.expires_at - ras.updated_at
            ctx["idp_expiry_age"] = 86400 * idp_expiry_delta.days + idp_expiry_delta.seconds

        # realm user
        realm_user = ctx["realm_user"] = ras.user
        if not realm_user.email:
            ctx["error"] = "Missing email. Cannot be used for Zentral login."

        # realm groups
        ctx["mapped_realm_groups"] = sorted(
            get_realm_user_mapped_realm_groups(realm_user) or [],
            key=lambda g: g.display_name
        )
        ctx["mapped_realm_group_count"] = len(ctx["mapped_realm_groups"])

        # groups
        ctx["mapped_groups"] = sorted(
            get_realm_user_mapped_groups(realm_user),
            key=lambda g: g.name
        )
        ctx["mapped_group_count"] = len(ctx["mapped_groups"])

        return ctx
