from django.apps import apps
from django.conf import settings
from django.test import SimpleTestCase

from pbac.engine import engine
from zentral.conf import ZentralSettings


class ReadyAppTestCase(SimpleTestCase):
    def test_last_app(self):
        self.assertEqual(settings.INSTALLED_APPS[-1], "zentral.core.ready")
        self.assertEqual(list(apps.app_configs)[-1], "ready")

    def test_not_in_the_configuration(self):
        self.assertNotIn("zentral.core.ready", ZentralSettings({})["apps"])

    def test_registration_closed(self):
        self.assertTrue(engine.registration_closed)
