import os
import sys
from importlib import import_module, invalidate_caches
from tempfile import TemporaryDirectory

from django.test import SimpleTestCase
from django.utils.crypto import get_random_string

from zentral.utils.apps import ZentralAppConfig


class ZentralAppConfigTestCase(SimpleTestCase):
    def _app_config(self, **submodules):
        tmp_dir = TemporaryDirectory()
        self.addCleanup(tmp_dir.cleanup)
        name = f"yolo_{get_random_string(12).lower()}"
        app_dir = os.path.join(tmp_dir.name, name)
        os.mkdir(app_dir)
        for submodule_name, source in {"__init__": "", **submodules}.items():
            with open(os.path.join(app_dir, f"{submodule_name}.py"), "w") as f:
                f.write(source)
        sys.path.insert(0, tmp_dir.name)
        self.addCleanup(sys.path.remove, tmp_dir.name)
        self.addCleanup(self._forget_modules, name)
        invalidate_caches()
        return ZentralAppConfig(name, import_module(name))

    def _forget_modules(self, name):
        for module_name in list(sys.modules):
            if module_name.split(".")[0] == name:
                del sys.modules[module_name]

    def test_submodule(self):
        app_config = self._app_config(pbac="NAMESPACE_ID = 'Yolo'")
        app_config.import_pbac_module()
        self.assertEqual(app_config.pbac_module.NAMESPACE_ID, "Yolo")

    def test_no_submodule(self):
        app_config = self._app_config()
        app_config.import_pbac_module()
        self.assertIsNone(app_config.pbac_module)

    def test_submodule_with_an_unknown_import(self):
        app_config = self._app_config(pbac="import yolo_fomo")
        with self.assertRaises(ModuleNotFoundError) as cm:
            app_config.import_pbac_module()
        self.assertEqual(cm.exception.name, "yolo_fomo")

    def test_submodule_with_an_unknown_import_from_the_app(self):
        app_config = self._app_config(events="from .fomo import Yolo")
        with self.assertRaises(ModuleNotFoundError) as cm:
            app_config.import_events()
        self.assertEqual(cm.exception.name, f"{app_config.name}.fomo")
