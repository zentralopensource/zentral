from pbac.engine import engine
from pbac.entities import Namespace
from pbac.types import ResourceType
from zentral.contrib.inventory.pbac import register_view_enrollment_secret

from .models import Enrollment


# namespace


NAMESPACE_ID = "Osquery"


def get_namespace() -> Namespace:
    return engine.get_namespace(NAMESPACE_ID)


# resource types


QUERY_RESOURCE_TYPE = ResourceType("Query", get_namespace())

# the resource types that the events of this app can be a member of, see zentral.core.events.pbac
EVENT_CONTAINER_RESOURCE_TYPES = (QUERY_RESOURCE_TYPE,)


# actions


ViewEnrollmentSecretRequest = register_view_enrollment_secret(
    get_namespace(), Enrollment, "viewEnrollmentSecret", "Enrollment",
)
view_enrollment_secret_action = ViewEnrollmentSecretRequest.pbac_action
