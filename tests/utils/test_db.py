from unittest.mock import patch
from django.core.handlers.base import BaseHandler
from django.db.utils import ConnectionHandler
from django.test import SimpleTestCase
from server.settings import build_databases
from zentral.utils.db import get_read_only_database
import warnings


class DBUtilsTestCase(SimpleTestCase):
    def test_get_read_only_database_default(self):
        self.assertEqual(get_read_only_database(), "default")

    def test_get_read_only_database_ro(self):
        with warnings.catch_warnings():
            warnings.filterwarnings('ignore', category=UserWarning)
            with self.settings(DATABASES={"ro": "YOLO"}):
                self.assertEqual(get_read_only_database(), "ro")


class BuildDatabasesTestCase(SimpleTestCase):
    def test_default_only(self):
        databases = build_databases({"POSTGRES_HOST": "rw", "POSTGRES_PASSWORD": "pw"})
        self.assertEqual(list(databases), ["default"])
        default = databases["default"]
        self.assertTrue(default["ATOMIC_REQUESTS"])
        self.assertEqual(default["HOST"], "rw")
        self.assertEqual(default["NAME"], "zentral")
        self.assertEqual(default["USER"], "zentral")
        self.assertEqual(default["PASSWORD"], "pw")

    def test_read_only_database(self):
        databases = build_databases({"POSTGRES_HOST": "rw", "POSTGRES_RO_HOST": "ro",
                                     "POSTGRES_PORT": 5433, "POSTGRES_NAME": "db",
                                     "POSTGRES_USER": "u", "POSTGRES_PASSWORD": "pw"})
        default = databases["default"]
        ro = databases["ro"]
        self.assertTrue(default["ATOMIC_REQUESTS"])
        self.assertFalse(ro["ATOMIC_REQUESTS"])
        self.assertEqual(default["HOST"], "rw")
        self.assertEqual(ro["HOST"], "ro")
        for key in ("ENGINE", "CONN_MAX_AGE", "CONN_HEALTH_CHECKS", "OPTIONS", "PORT", "NAME", "USER", "PASSWORD"):
            self.assertEqual(ro[key], default[key])

    def test_requests_are_not_atomic_on_the_read_only_database(self):
        connections = ConnectionHandler(build_databases({"POSTGRES_HOST": "rw", "POSTGRES_RO_HOST": "ro"}))
        aliases = []

        def atomic(using):
            aliases.append(using)
            return lambda view: view

        with patch("django.core.handlers.base.connections", connections), \
             patch("django.core.handlers.base.transaction.atomic", side_effect=atomic):
            BaseHandler().make_view_atomic(lambda request: None)
        self.assertEqual(aliases, ["default"])
