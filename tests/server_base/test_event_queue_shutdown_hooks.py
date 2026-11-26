import os
import runpy
import sys
from contextlib import chdir
from unittest.mock import patch
from django.conf import settings
from django.test import SimpleTestCase
from gunicorn.app.wsgiapp import WSGIApplication
from gunicorn.config import Chdir


class EventQueueShutdownHooksTestCase(SimpleTestCase):
    def load_gunicorn_config(self, start_dir, args):
        # gunicorn takes the directory it starts in as the default of --chdir, when gunicorn.config is imported,
        # and changes to it before it looks for ./gunicorn.conf.py.
        try:
            with chdir(start_dir), \
                 patch.object(Chdir, "default", start_dir), \
                 patch.object(sys, "argv", ["gunicorn", *args]), \
                 patch.object(sys, "path", list(sys.path)), \
                 patch.dict(os.environ) as environ:
                environ.pop("GUNICORN_CMD_ARGS", None)
                return WSGIApplication("%(prog)s [OPTIONS] [APP_MODULE]").cfg
        finally:
            sys.modules.pop("__config__", None)

    @patch("zentral.core.queues.queues.stop")
    def test_gunicorn_worker_exit_stops_queues(self, stop):
        self.load_gunicorn_config(settings.BASE_DIR, ["server.wsgi"]).worker_exit(None, None)
        stop.assert_called_once_with()

    def test_gunicorn_control_socket_disabled(self):
        self.assertIs(self.load_gunicorn_config(settings.BASE_DIR, ["server.wsgi"]).control_socket_disable, True)

    @patch("zentral.core.queues.queues.stop")
    def test_gunicorn_entrypoint_config(self, stop):
        entrypoint = runpy.run_path(os.path.join(os.path.dirname(settings.BASE_DIR), "docker-entrypoint.py"),
                                    run_name="docker_entrypoint")
        cfg = self.load_gunicorn_config(entrypoint["KNOWN_COMMANDS_CHDIR"]["gunicorn"],
                                        entrypoint["KNOWN_COMMANDS"]["gunicorn"][1:])
        self.assertIs(cfg.control_socket_disable, True)
        cfg.worker_exit(None, None)
        stop.assert_called_once_with()

    @patch("zentral.core.queues.queues.stop")
    def test_celery_worker_shutdown_stops_queues(self, stop):
        from server.celery import stop_event_queues
        stop_event_queues()
        stop.assert_called_once_with()
