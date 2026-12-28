from pbac.engine import engine
from pbac.entities import Namespace
from pbac.types import ResourceType

from zentral.contrib.inventory.pbac import MBU_RESOURCE_TYPE


# namespace


NAMESPACE_ID = "WorkspaceONE"


def get_namespace() -> Namespace:
    return engine.get_namespace(NAMESPACE_ID)


# resource types


INSTANCE_RESOURCE_TYPE = ResourceType("Instance", get_namespace(), parents=(MBU_RESOURCE_TYPE,))

# the resource types that the events of this app can be a member of, see zentral.core.events.pbac
EVENT_CONTAINER_RESOURCE_TYPES = (INSTANCE_RESOURCE_TYPE,)
