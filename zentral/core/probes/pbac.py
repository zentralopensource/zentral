from pbac.engine import engine
from pbac.entities import Namespace
from pbac.types import ResourceType


# namespace


NAMESPACE_ID = "Probes"


def get_namespace() -> Namespace:
    return engine.get_namespace(NAMESPACE_ID)


# resource types


PROBE_SOURCE_RESOURCE_TYPE = ResourceType("ProbeSource", get_namespace())

# the resource types that the events of this app can be a member of, see zentral.core.events.pbac
EVENT_CONTAINER_RESOURCE_TYPES = (PROBE_SOURCE_RESOURCE_TYPE,)
