from zentral.utils.apps import ZentralAppConfig


class ZentralEventsAppConfig(ZentralAppConfig):
    name = "zentral.core.events"
    default = True
    verbose_name = "Zentral events app"
