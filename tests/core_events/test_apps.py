from django.apps import apps
from django.conf import settings
from django.test import SimpleTestCase
from zentral.conf import ZentralSettings
from zentral.utils.apps import ZentralAppConfig


class EventsAppTestCase(SimpleTestCase):
    def test_app_config(self):
        app_config = apps.get_app_config("events")
        self.assertIsInstance(app_config, ZentralAppConfig)
        self.assertEqual(app_config.name, "zentral.core.events")

    def test_default_events_templates_stay_last(self):
        # The template loader adds them after the templates of the apps, so that an app can replace them.
        self.assertIsNone(apps.get_app_config("events").events_templates_dir)

    def test_installed_app(self):
        self.assertEqual(settings.INSTALLED_APPS.count("zentral.core.events"), 1)

    def test_default_app(self):
        self.assertIn("zentral.core.events", ZentralSettings({})["apps"])

    def test_configured_app(self):
        apps_settings = ZentralSettings({"apps": {"zentral.core.events": {"yolo": "fomo"}}})["apps"]
        self.assertEqual(list(apps_settings).count("zentral.core.events"), 1)
        self.assertEqual(apps_settings["zentral.core.events"]["yolo"], "fomo")
