from django.apps import apps
from pbac.engine import ActionGroupBasename, Engine, engine
from pbac.entities import Namespace
from pbac.types import SERVICE_ACCOUNT, USER, AppliesTo, AttrSpec, PrimitiveType, ResourceType, SetOf

from zentral.core.incidents.pbac import INCIDENT_RESOURCE_TYPE
from zentral.core.probes.pbac import PROBE_SOURCE_RESOURCE_TYPE

from . import event_types


# namespace


# the namespace of the events that belong to no module
NAMESPACE_ID = "Root"


def get_namespace() -> Namespace:
    return engine.get_namespace(NAMESPACE_ID)


# resource types


def get_shared_event_container_types() -> tuple[ResourceType, ...]:
    """The containers that an event of any app can have: its machine and its meta business units."""
    return tuple(
        container_type
        for app_config in apps.get_app_configs()
        for container_type in _get_declared_types(app_config, "SHARED_EVENT_CONTAINER_RESOURCE_TYPES")
    )


def get_event_container_types(app_config) -> tuple[ResourceType, ...]:
    """The containers that only the events of this app can have: the objects of the app that own them.

    A policy on a container gives its events too. So an object that an event only relates to must not be a container,
    for example a file, a certificate, or the incident that the event opened.
    """
    return _get_declared_types(app_config, "EVENT_CONTAINER_RESOURCE_TYPES")


def _get_declared_types(app_config, name):
    return tuple(getattr(getattr(app_config, "pbac_module", None), name, ()))


def build_event_resource_type(namespace: Namespace, container_types: tuple[ResourceType, ...]) -> ResourceType:
    # Each namespace has its own type, because the parents belong to the type: with one type, a policy on the MDM
    # events in an Osquery query would be valid, and never match. The attributes are the same in all of them, so that
    # a policy on the events of every module can test them.
    return ResourceType(
        "Event", namespace,
        attrs={
            "type": AttrSpec(str, help_text="The type of the event, for example santa_event."),
            "tags": AttrSpec(SetOf(PrimitiveType.STRING), help_text="The tags of the event."),
            "probes": AttrSpec(
                SetOf(PROBE_SOURCE_RESOURCE_TYPE),
                help_text="The probes that the event matched. An event about a probe, for example the audit event of "
                          "its update, is a member of the probe instead.",
            ),
            "incidents": AttrSpec(
                SetOf(INCIDENT_RESOURCE_TYPE),
                help_text="The incidents that the event opened or updated. An event about an incident, for example "
                          "a change of its status, is a member of the incident instead.",
            ),
        },
        parents=container_types,
    )


# actions


def get_event_app_configs() -> list:
    """The apps that define an event type, or that have a model with audit events."""
    app_configs = {}
    for event_cls in event_types.values():
        app_config = apps.get_containing_app_config(event_cls.__module__)
        if app_config:
            app_configs[app_config.label] = app_config
    for app_config in apps.get_app_configs():
        if any(hasattr(model, "serialize_for_event") for model in app_config.get_models()):
            app_configs[app_config.label] = app_config
    # its events belong to no module, see the Root action
    app_configs.pop("events", None)
    return [app_config for _, app_config in sorted(app_configs.items())]


def get_restricted_models(app_config) -> list[str]:
    """The models of the app with audit events for the Admin groups only, as the audit events name them.

    A model sets restricted_audit_events when its audit events show what a view action keeps for the Admin groups.
    """
    return sorted(model._meta.label_lower for model in app_config.get_models()
                  if getattr(model, "restricted_audit_events", False))


def register_event_actions(engine: Engine) -> None:
    """Register the event resource types and their view actions: one of each for each module and for Root, and one more
    action for each module with restricted audit events. An event has one action.

    To call when all the apps are ready: the modules, the event types and the containers are known only then.
    """
    shared_container_types = get_shared_event_container_types()

    def get_applies_to(namespace, container_types=()):
        return AppliesTo(
            principals=(USER, SERVICE_ACCOUNT),
            resources=(build_event_resource_type(namespace, shared_container_types + container_types),),
            context={},
        )

    for app_config in get_event_app_configs():
        namespace = engine.get_app_config_namespace(app_config)
        applies_to = get_applies_to(namespace, get_event_container_types(app_config))
        help_text = "Read the events of the module."
        restricted_models = ", ".join(get_restricted_models(app_config))
        if restricted_models:
            help_text = f"{help_text} The audit events of these models need viewRestrictedEvent: {restricted_models}."
            engine.register_action(
                "viewRestrictedEvent",
                namespace,
                [ActionGroupBasename.ADMIN],
                applies_to=applies_to,
                help_text=f"Read the audit events of these models: {restricted_models}.",
            )
        engine.register_action(
            "viewEvent",
            namespace,
            [ActionGroupBasename.ADMIN, ActionGroupBasename.USER],
            applies_to=applies_to,
            help_text=help_text,
        )
    root_namespace = engine.get_namespace(NAMESPACE_ID)
    engine.register_action(
        "viewEvent",
        root_namespace,
        [ActionGroupBasename.ADMIN],
        applies_to=get_applies_to(root_namespace),
        help_text="Read the events that belong to no module: the events of a type that no installed app defines, "
                  "and the audit events without a module.",
    )
