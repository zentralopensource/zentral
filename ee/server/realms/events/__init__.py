from accounts.events import BaseZentralEvent
from zentral.core.events import register_event_type


class SCIMRequestEvent(BaseZentralEvent):
    event_type = "zentral_scim_request"
    tags = ["zentral", "scim"]


register_event_type(SCIMRequestEvent)
