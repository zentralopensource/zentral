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

# a source with the shape of the events: metadata that is always the same, and a payload that each type fills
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
            "serial_number": Scalar(Type.STRING, entity_type="Inventory::Machine"),
            "request": Object(
                {
                    "ip": Scalar(Type.STRING),
                    "user_agent": Scalar(Type.STRING),
                    "user": Object({"username": Scalar(Type.STRING), "is_superuser": Scalar(Type.BOOL)}),
                    "geo": DYNAMIC,
                },
            ),
            "machine": Object(
                {
                    "platform": Scalar(Type.STRING),
                    "type": Scalar(Type.STRING),
                    "tags": ID_AND_NAME,
                    "meta_business_units": ID_AND_NAME,
                },
                extra=DYNAMIC,
            ),
            "probes": Array(DYNAMIC),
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
