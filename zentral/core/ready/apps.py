from django.apps import AppConfig

from pbac.engine import engine


class ZentralReadyAppConfig(AppConfig):
    """The last app of INSTALLED_APPS.

    Django has no hook for the moment when all the apps are ready: the ready() of the last app is that moment.
    Not a ZentralAppConfig, because there is no submodule to import and no permission to register.
    """
    name = "zentral.core.ready"
    default = True
    verbose_name = "Zentral ready app"

    def ready(self):
        engine.close_registration()
