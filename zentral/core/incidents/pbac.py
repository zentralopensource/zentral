from pbac.engine import engine
from pbac.entities import Namespace
from pbac.types import ResourceType


# namespace


NAMESPACE_ID = "Incidents"


def get_namespace() -> Namespace:
    return engine.get_namespace(NAMESPACE_ID)


# resource types


INCIDENT_RESOURCE_TYPE = ResourceType("Incident", get_namespace())

# the resource types that the events of this app can be a member of, see zentral.core.events.pbac
EVENT_CONTAINER_RESOURCE_TYPES = (INCIDENT_RESOURCE_TYPE,)
