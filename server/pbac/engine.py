from enum import Enum
from functools import cached_property, partial
import logging
from typing import Callable, Optional, Union

from django.apps.config import AppConfig
from django.contrib.auth import get_permission_codename
from django.db.models.base import ModelBase

from .cedar import (authorize_request, authorize_request_preview, authorize_requests,
                    render_schema_json, undecided_policies)
from .entities import Action, ActionGroup, Namespace, Principal, Request, Resource
from .schema import build_schema_ir
from .types import (
    AppliesTo,
    EntityType,
    iter_entity_types,
    LEGACY_PERM_APPLIES_TO,
    ROLE,
    SERVICE_ACCOUNT,
    SYSTEM,
    USER,
)


logger = logging.getLogger("zentral.pbac.engine")


class ActionGroupBasename(Enum):
    ADMIN = "Admin"
    USER = "User"
    VIEWER = "Viewer"

    def __str__(self):
        return self.value

    @classmethod
    def from_group_id(cls, group_id):
        """Inverse of ``get_action_group``'s id construction. Each basename is
        registered twice — namespace-scoped as ``<value>Actions`` and globally
        as ``Global<value>Actions`` — and both forms resolve back here. Returns
        ``None`` if ``group_id`` isn't a known action-group id.
        """
        for basename in cls:
            if group_id in (f"{basename.value}Actions", f"Global{basename.value}Actions"):
                return basename
        return None


# Until the delegated administration, a superuser makes the writes of the identity objects. Their legacy actions
# are deprecated: they stay in the schema, so that the stored policies that name them still save, they give
# nothing, and a later version removes them. The delegated administration brings typed actions of its own.
# Not "a superuser does it": the IdP writes the realm users, and each owner deletes their own API tokens.
DEPRECATED_HELP_TEXT = ("Deprecated, gives nothing: no policy decides this operation. "
                        "A later version removes this action.")


class ActionRegistrationConflict(ValueError):
    pass


class DefaultPermissionGroupsError(ValueError):
    pass


DEFAULT_PERMISSION_GROUPS = {
    "add": (ActionGroupBasename.ADMIN,),
    "change": (ActionGroupBasename.ADMIN,),
    "delete": (ActionGroupBasename.ADMIN,),
    # User is a superset of Viewer.
    "view": (ActionGroupBasename.ADMIN, ActionGroupBasename.USER, ActionGroupBasename.VIEWER),
}


def get_default_permission_groups(model: ModelBase) -> dict:
    """Return the action groups of each default operation of a model. None registers no action.

    A model sets pbac_default_permission_groups to restrict some operations, e.g. near-root
    capabilities like the Policy writes, which must be gated outside the policy system that they
    would otherwise bound. The setting restricts access, so a mistake in its content stops the
    startup instead of leaving the defaults in place. A misspelled setting name is not detected:
    test the groups of the actions of the model.
    """
    opts = model._meta
    overrides = getattr(model, "pbac_default_permission_groups", {})
    groups = {}
    for operation in opts.default_permissions:
        if operation not in DEFAULT_PERMISSION_GROUPS:
            raise DefaultPermissionGroupsError(f"{opts.label}: unknown default permission {operation!r}")
        groups[operation] = DEFAULT_PERMISSION_GROUPS[operation]
    for operation, group_basenames in overrides.items():
        if operation not in groups:
            raise DefaultPermissionGroupsError(f"{opts.label}: no {operation!r} default permission")
        if group_basenames is not None and (
            not group_basenames
            or not all(isinstance(basename, ActionGroupBasename) for basename in group_basenames)
        ):
            raise DefaultPermissionGroupsError(
                f"{opts.label}: {operation!r} needs None or ActionGroupBasename members"
            )
        groups[operation] = group_basenames
    return groups


class EntityTypeConflict(ValueError):
    pass


class RegistrationStateError(RuntimeError):
    pass


class Engine:
    def __init__(self) -> None:
        self.namespaces = {}
        self.action_groups = {}
        self.actions = {}
        self.entity_types = {}
        self.module_legacy_perm_actions = {}
        self.legacy_perm_actions = {}
        self.registration_closed = False
        self._deferred_registrations = []
        # Two System entities, and each has one use. A legacy permission is decided on "any": it is the
        # stand-in for a resource that the decision does not know. A typed action is decided on "root": it
        # means that the object has no container, and no entity is its child.
        self.system_any_resource = Resource("System", "any")
        self.system_root_resource = Resource("System", "root")
        # Register built-in entity types so the schema generator sees
        # User/ServiceAccount/Role/System without anyone having to call
        # register_entity_type explicitly.
        for et in (ROLE, USER, SERVICE_ACCOUNT, SYSTEM):
            self.register_entity_type(et)

    # Registration

    def _check_registration_is_open(self, description: str) -> None:
        if self.registration_closed:
            raise RegistrationStateError(
                f"Cannot register {description}: the PBAC registration is closed. "
                "Register it in the pbac module of its app."
            )

    def close_registration(self) -> None:
        """Replay the deferred registrations, in the order of their calls, and refuse the later ones.

        The schema is built once. A registration after that would be missing from it, and the
        policies that name the new action or the new type could not be saved.
        """
        # a resolver can defer another registration: the loop also reads what is added to the list
        for register in self._deferred_registrations:
            register()
        self._deferred_registrations.clear()
        self.registration_closed = True

    # Entity types

    def _register_attr_entity_types(self, attrs: dict) -> None:
        """Register every EntityType the attributes refer to, at any depth.

        Cedar refuses the whole schema when it finds a type the schema does not declare, so one
        missing type here stops every policy save.
        """
        for attr in attrs.values():
            for et in iter_entity_types(attr.type):
                self.register_entity_type(et)

    def register_entity_type(self, et: EntityType) -> EntityType:
        """Register (or idempotently re-register) an EntityType.

        Parents and the types the attributes refer to are registered too, on the first call
        only: an attribute added to an EntityType later is not picked up. Re-registering the same
        instance does nothing. Another instance with the same (namespace, name) raises
        EntityTypeConflict — an entity type must be unique.
        """
        key = (et.name, et.namespace.id if et.namespace else None)
        existing = self.entity_types.get(key)
        if existing is None:
            self._check_registration_is_open(f"entity type {et.qualified_name!r}")
            # added before the parents and the attributes, so that a loop between types stops
            self.entity_types[key] = et
            for parent in et.parents:
                self.register_entity_type(parent)
            self._register_attr_entity_types(et.attrs)
            return et
        if existing is et:
            return existing
        raise EntityTypeConflict(
            f"Entity type {et.qualified_name!r} already registered with a different definition "
            f"(existing={existing!r}, new={et!r})"
        )

    def get_namespace(self, id: str) -> Namespace:
        if id not in self.namespaces:
            self.namespaces[id] = Namespace(id)
        return self.namespaces[id]

    def get_action_group(self, basename: ActionGroupBasename, namespace: Optional[Namespace] = None) -> ActionGroup:
        # The id differs depending on whether the group is namespace-scoped
        # or global, so the two coexist in a Cedar schema:
        #
        #   Inventory::Action::"AdminActions"   <- namespace-scoped
        #   Action::"GlobalAdminActions"        <- global, all namespaces
        #
        # Cedar enforces global uniqueness of action ids across all
        # namespaces; without the "Global" prefix the global group would
        # "illegally shadow" each namespace-scoped one with the same id.
        if namespace is None:
            id = f"Global{basename}Actions"
        else:
            id = f"{basename}Actions"
        key = (id, namespace.id if namespace else None)
        if key not in self.action_groups:
            self.action_groups[key] = ActionGroup(id, namespace)
        return self.action_groups[key]

    def _build_action_groups(
        self,
        namespace: Namespace,
        group_basenames: Optional[list[ActionGroupBasename]],
    ) -> list[ActionGroup]:
        groups = []
        for group_basename in group_basenames or ():
            # namespace-scoped action group
            groups.append(self.get_action_group(group_basename, namespace))
            # global action group
            groups.append(self.get_action_group(group_basename))
        return groups

    def register_action(
        self,
        id: str,
        namespace: Namespace,
        group_basenames: list[ActionGroupBasename],
        applies_to: Union[AppliesTo, Callable[["Engine"], AppliesTo]],
        legacy_perm: Optional[str] = None,
        help_text: str = "",
    ) -> Action:
        """Register (or idempotently re-register) an Action.

        ``applies_to`` is required: every action must declare the principals,
        resources, and context shape it accepts, so the schema generator can
        emit a complete schema. Use LEGACY_PERM_APPLIES_TO for actions that
        are only reachable via the legacy-perm path. It can be a callable that
        takes the engine and returns the AppliesTo. It is called at once: see
        register_action_deferred for the types that another app registers.

        ``legacy_perm`` is the optional Django-perm string (e.g.
        ``"monolith.sync_repository"``) that maps to this action via
        ``ZentralBackend.has_perm``. It's intended to be retired once every
        view uses PBACViewMixin directly. It is a decision on System::"any",
        so the action must take System and no other resource.

        ``help_text`` describes what the action authorizes, for the schema
        browser. Documentation only — it never reaches the authorization
        backend.

        Raises ValueError if ``legacy_perm`` is set and ``applies_to`` takes
        another resource than System.

        Raises ActionRegistrationConflict if (id, namespace) is already
        registered with different action groups, a different applies_to, a
        different help_text, or if ``legacy_perm`` is already mapped to a
        different action.

        Raises RegistrationStateError after close_registration().

        Any EntityType referenced in ``applies_to`` is auto-registered.
        """
        self._check_registration_is_open(f"action {id!r} in namespace {namespace.id!r}")
        if callable(applies_to):
            applies_to = applies_to(self)
        # A policy scoped to rows never matches System::"any", so a legacy perm on an action on rows would
        # change what its has_perm() calls mean, even if the action also takes System: a forbid on the rows
        # would not apply to has_perm(). Its callers need typed requests instead.
        if legacy_perm and applies_to.resources != (SYSTEM,):
            raise ValueError(f"Action {id!r} takes another resource than System: it cannot have a legacy perm")
        key = (id, namespace.id)
        new_groups = self._build_action_groups(namespace, group_basenames)
        action = self.actions.get(key)
        if action is None:
            action = Action(id, namespace, new_groups, applies_to=applies_to, help_text=help_text)
            self.actions[key] = action
        else:
            if action.parents != new_groups:
                raise ActionRegistrationConflict(
                    f"Action {action} already registered with parents {action.parents!r}; "
                    f"refusing to re-register with {new_groups!r}"
                )
            if action.applies_to != applies_to:
                raise ActionRegistrationConflict(
                    f"Action {action} already registered with applies_to {action.applies_to!r}; "
                    f"refusing to re-register with {applies_to!r}"
                )
            if action.help_text != help_text:
                raise ActionRegistrationConflict(
                    f"Action {action} already registered with help_text {action.help_text!r}; "
                    f"refusing to re-register with {help_text!r}"
                )
        if legacy_perm:
            previous = self.legacy_perm_actions.get(legacy_perm)
            if previous is not None and previous is not action:
                raise ActionRegistrationConflict(
                    f"Legacy perm {legacy_perm!r} is already mapped to {previous}; "
                    f"refusing to remap to {action}"
                )
            self.legacy_perm_actions[legacy_perm] = action
        for et in (*applies_to.principals, *applies_to.resources):
            self.register_entity_type(et)
        # the context too: a type named only there is missing from the schema just the same
        self._register_attr_entity_types(applies_to.context or {})
        return action

    def register_action_deferred(
        self,
        id: str,
        namespace: Namespace,
        group_basenames: list[ActionGroupBasename],
        applies_to: Union[AppliesTo, Callable[["Engine"], AppliesTo]],
        legacy_perm: Optional[str] = None,
        help_text: str = "",
    ) -> None:
        """Call register_action with the same arguments when the registration closes.

        For an action on resource types that other apps register: these apps can load after the app
        of the action, so its ``applies_to`` is a callable that finds the types in the engine.

        Returns nothing, because the action does not exist yet: use get_action() once the
        registration is closed. The errors of register_action are raised by close_registration().
        """
        self._check_registration_is_open(f"action {id!r} in namespace {namespace.id!r}")
        self._deferred_registrations.append(
            partial(self.register_action, id, namespace, group_basenames, applies_to, legacy_perm, help_text)
        )

    def get_action(self, id: str, namespace: Namespace) -> Action:
        """Look up a previously registered Action. Never mutates state."""
        try:
            return self.actions[(id, namespace.id)]
        except KeyError:
            raise LookupError(
                f"Action {id!r} is not registered in namespace {namespace.id!r}"
            )

    # legacy perms

    def _get_app_config_namespace(self, app_config: AppConfig) -> Namespace:
        namespace_id = getattr(app_config, "pbac_namespace_id", app_config.name.split(".")[-1].title())
        return self.get_namespace(namespace_id)

    def _register_module_legacy_perm_action(self, app_config: AppConfig) -> None:
        namespace = self._get_app_config_namespace(app_config)
        action_id = "NOOP"
        # NOOP is the action the engine consults for has_module_perms — the
        # "does this user have any permission in this app?" check Django uses
        # for navigation rendering. Anyone with admin / user / viewer access
        # to the app's models needs that check to grant; otherwise an admin
        # policy that grants every concrete action in the module would still
        # leave the user unable to see the module in the sidebar.
        self.module_legacy_perm_actions[app_config.label] = self.register_action(
            action_id, namespace,
            [ActionGroupBasename.ADMIN, ActionGroupBasename.USER, ActionGroupBasename.VIEWER],
            LEGACY_PERM_APPLIES_TO,
            help_text=("See the module in the navigation. Grant it together with the actions on the "
                       "objects of the module."),
        )

    def _register_model_default_legacy_perm_actions(
        self, app_config: AppConfig, model: ModelBase, deprecated_writes: bool = False
    ) -> None:
        namespace = self._get_app_config_namespace(app_config)
        object_name = model._meta.object_name
        opts = model._meta
        for operation, group_basenames in get_default_permission_groups(model).items():
            if group_basenames is None:
                continue
            if operation == "add":
                action_action = "create"
            elif operation == "change":
                action_action = "update"
            else:
                action_action = operation
            action_id = f"{action_action}{object_name}"
            codename = get_permission_codename(operation, opts)
            self.register_action(
                action_id, namespace, list(group_basenames),
                LEGACY_PERM_APPLIES_TO,
                legacy_perm=f"{app_config.label}.{codename}",
                help_text=DEPRECATED_HELP_TEXT if deprecated_writes and operation != "view" else "",
            )

    def register_app_legacy_perms(self, app_config: AppConfig, deprecated_write_models=()) -> None:
        permission_models = getattr(app_config, "permission_models", [])
        perm_registered = False
        for model in app_config.get_models():
            model_name = model._meta.model_name
            if (
                # Zentral model
                model_name not in permission_models
                # Auth Group
                and (app_config.label != "auth" or model._meta.model_name != "group")
            ):
                continue
            self._register_model_default_legacy_perm_actions(app_config, model, model_name in deprecated_write_models)
            perm_registered = True
        if perm_registered:
            self._register_module_legacy_perm_action(app_config)

    def has_legacy_perm(self, user_obj, perm):
        # Uses a cache in the user object.
        # Group/Role membership changes within the lifetime of the user object may lead to inconsistent decisions.
        legacy_perm_cache_name = "_pbac_legacy_perms"
        sentinel = object()
        legacy_perm_cache = getattr(user_obj, legacy_perm_cache_name, sentinel)
        if legacy_perm_cache == sentinel:
            legacy_perm_cache = {}
            setattr(user_obj, legacy_perm_cache_name, legacy_perm_cache)
        try:
            return legacy_perm_cache[perm]
        except KeyError:
            action = self.legacy_perm_actions.get(perm)
            if action is None:
                legacy_perm_cache[perm] = False
                return False
            request = Request(
                Principal.from_user(user_obj),
                action,
                self.system_any_resource,
            )
            self.authorize_request(request)
            legacy_perm_cache[perm] = request.is_authorized
            return request.is_authorized

    def has_module_legacy_perms(self, user_obj, app_label):
        # Uses a cache in the user object.
        # Group/Role membership changes within the lifetime of the user object may lead to inconsistent decisions.
        module_legacy_perm_cache_name = "_pbac_module_legacy_perms"
        sentinel = object()
        module_legacy_perm_cache = getattr(user_obj, module_legacy_perm_cache_name, sentinel)
        if module_legacy_perm_cache == sentinel:
            module_legacy_perm_cache = {}
            setattr(user_obj, module_legacy_perm_cache_name, module_legacy_perm_cache)
        try:
            return module_legacy_perm_cache[app_label]
        except KeyError:
            action = self.module_legacy_perm_actions.get(app_label)
            if action is None:
                module_legacy_perm_cache[app_label] = False
                return False
            request = Request(
                Principal.from_user(user_obj),
                action,
                self.system_any_resource,
            )
            self.authorize_request(request)
            module_legacy_perm_cache[app_label] = request.is_authorized
            return request.is_authorized

    # Cedar schema (lazily built, cached). Built once on first access — the
    # production caller is Policy.clean, which schema-validates each policy
    # at write time. We deliberately do not pass the schema to
    # cedarpy.is_authorized at decision time (see authorize_request in
    # pbac.cedar for the rationale).
    @cached_property
    def cedar_schema_json(self):
        if not self.registration_closed:
            raise RegistrationStateError("Cannot build the Cedar schema: the PBAC registration is not closed.")
        return render_schema_json(build_schema_ir(self))

    def authorize_request(self, request: Request):
        if request.is_pending:
            if request.unknown_context:
                authorize_request_preview(request)
            else:
                authorize_request(request)

    def authorize_requests(self, requests: list[Request]):
        # cedarpy cannot answer a batch of previews, so they go one at a time
        batch = []
        for request in requests:
            if not request.is_pending:
                continue
            if request.unknown_context:
                authorize_request_preview(request)
            else:
                batch.append(request)
        authorize_requests(batch)

    def undecided_policies(self, request: Request):
        if not request.is_pending:
            return request.is_authorized
        return undecided_policies(request)


engine = Engine()
