from django.apps import apps
from django.conf import settings
from django.test import SimpleTestCase
from zentral.conf import ZentralSettings
from zentral.utils.apps import ZentralAppConfig


class ZQLAppTestCase(SimpleTestCase):
    def test_app_config(self):
        app_config = apps.get_app_config("zql")
        self.assertIsInstance(app_config, ZentralAppConfig)
        self.assertEqual(app_config.name, "zentral.core.zql")

    def test_installed_app(self):
        self.assertIn("zentral.core.zql", settings.INSTALLED_APPS)

    def test_default_app(self):
        self.assertIn("zentral.core.zql", ZentralSettings({})["apps"])
