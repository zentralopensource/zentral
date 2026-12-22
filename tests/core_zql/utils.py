from zentral.core.zql.checker import check
from zentral.core.zql.parser import parse
from zentral.core.zql.registry import Capability, Type
from zentral.core.zql.sources import DYNAMIC, Array, Object, RowType, Scalar, Source, Sources


EVENT_TYPES = frozenset((
    "inventory_heartbeat",
    "mdm_request",
    "munki_request",
    "osquery_request",
    "santa_event",
    "santa_postflight",
    "santa_preflight",
    "zentral_audit",
    "zentral_login",
))

ID_AND_NAME = Array(Object({"id": Scalar(Type.NUMBER), "name": Scalar(Type.STRING)}))

# the machine as each source of the inventory reports it: the key is the name of the source
MACHINE_SOURCE = Object({
    "name": Scalar(Type.STRING),
    "os_version": Scalar(Type.STRING),
    "principal_user": Object({
        "id": Scalar(Type.NUMBER),
        "principal_name": Scalar(Type.STRING),
        "unique_id": Scalar(Type.STRING),
    }),
})

SESSION = Object({
    "is_remote": Scalar(Type.BOOL),
    "token_authenticated": Scalar(Type.BOOL),
    "mfa_authenticated": Scalar(Type.BOOL),
    "expire_at_browser_close": Scalar(Type.BOOL),
    "expiry_age": Scalar(Type.NUMBER),
    "realm": Object({"pk": Scalar(Type.STRING), "name": Scalar(Type.STRING)}),
    "realm_user_pk": Scalar(Type.STRING),
    "realm_authentication_session_pk": Scalar(Type.STRING),
    # a store has it as a datetime in its old events, and as a string in the others
    "token": Object({"pk": Scalar(Type.STRING), "name": Scalar(Type.STRING), "expiry": DYNAMIC}),
})

# A source with the shape of the events: metadata that is always the same, with the keys and the types that an
# event store has, and a payload that each type fills.
EVENTS = Source(
    name="events",
    row_type=RowType(
        fields={
            "created_at": Scalar(Type.DATETIME),
            "id": Scalar(Type.STRING),
            "index": Scalar(Type.NUMBER),
            "type": Scalar(Type.STRING, values=EVENT_TYPES),
            "namespace": Scalar(Type.STRING),
            "tags": Array(Scalar(Type.STRING)),
            "routing_key": DYNAMIC,
            "serial_number": Scalar(Type.STRING, entity_type="Inventory::Machine"),
            "observer": DYNAMIC,
            "request": Object({
                "ip": Scalar(Type.STRING),
                "user_agent": Scalar(Type.STRING),
                "method": Scalar(Type.STRING),
                "path": Scalar(Type.STRING),
                "view": Scalar(Type.STRING),
                "user": Object({
                    "id": Scalar(Type.NUMBER),
                    "username": Scalar(Type.STRING),
                    "email": Scalar(Type.STRING),
                    "is_remote": Scalar(Type.BOOL),
                    "is_service_account": Scalar(Type.BOOL),
                    "is_superuser": Scalar(Type.BOOL),
                    "session": SESSION,
                }),
                "geo": DYNAMIC,
            }),
            "machine": Object(
                {
                    "platform": Scalar(Type.STRING),
                    "type": Scalar(Type.STRING),
                    "tags": ID_AND_NAME,
                    "meta_business_units": ID_AND_NAME,
                },
                extra=MACHINE_SOURCE,
            ),
            "probes": Array(Object({"pk": Scalar(Type.NUMBER), "name": Scalar(Type.STRING)})),
            "incident_updates": Array(Object({
                "incident_type": Scalar(Type.STRING),
                "severity": Scalar(Type.NUMBER),
                "key": DYNAMIC,
            })),
            "payload": DYNAMIC,
        },
        capabilities=frozenset(Capability),
    ),
    entity_types=frozenset((
        "Inventory::Machine",
        "Inventory::MetaBusinessUnit",
        "Mdm::Asset",
        "Monolith::PkgInfoName",
        "Probes::ProbeSource",
        "Santa::Configuration",
    )),
)

# a source whose rows have no linked object, no probe match and no time
MACHINES = Source(
    name="machines",
    row_type=RowType(
        fields={
            "serial_number": Scalar(Type.STRING),
            "apps": Array(Object({"name": Scalar(Type.STRING), "version": Scalar(Type.STRING)})),
            "extra_facts": DYNAMIC,
        },
    ),
)


def build_sources(*sources):
    registry = Sources()
    for source in sources:
        registry.register(source.name, lambda source=source: source)
    return registry


SOURCES = build_sources(EVENTS, MACHINES)


def check_text(text):
    return check(parse(text), SOURCES)
