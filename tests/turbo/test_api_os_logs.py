from datetime import timedelta
from unittest.mock import patch
from django.urls import reverse
from django.utils import timezone
from django.utils.crypto import get_random_string
from zentral.contrib.turbo.command_backends import CommandBackend
from zentral.contrib.turbo.models import OSLog
from .utils import TurboAPITestCase, force_command, force_one_time_job


class TurboOSLogAPITestCase(TurboAPITestCase):
    maxDiff = None

    def _force_os_log(self, predicate='process == "turbod"', start=None, end=None, last=None, level="default",
                      max_size=52428800):
        return force_command(backend=CommandBackend.OS_LOG,
                             backend_kwargs={"predicate": predicate, "start": start, "end": end, "last": last,
                                             "level": level, "max_size": max_size})

    def _put_body(self, os_log, **kwargs):
        body = {"name": os_log.name, "description": "", "predicate": 'process == "turbod"', "start": None,
                "end": None, "last": None, "level": "default", "max_size": 52428800}
        body.update(kwargs)
        return body

    def _expected(self, os_log):
        kwargs = os_log.get_backend_kwargs()
        return {
            "id": str(os_log.pk),
            "name": os_log.name,
            "description": os_log.description,
            "predicate": kwargs["predicate"],
            "start": kwargs["start"],
            "end": kwargs["end"],
            "last": kwargs["last"],
            "level": kwargs["level"],
            "max_size": kwargs["max_size"],
            "version": os_log.job.version,
            "job_id": str(os_log.job_id),
            "created_at": os_log.created_at.isoformat(),
            "updated_at": os_log.updated_at.isoformat(),
        }

    # create

    def test_create_os_log_unauthorized(self):
        response = self.post(reverse("turbo_api:os_logs"), {"name": get_random_string(12)})
        self.assertEqual(response.status_code, 403)

    @patch("zentral.core.queues.backends.kombu.EventQueues.post_event")
    def test_create_os_log(self, post_event):
        self.set_permissions("turbo.add_oslog")
        name = get_random_string(12)
        start = timezone.now().replace(microsecond=0) - timedelta(days=1)
        end = start + timedelta(hours=1)
        with self.captureOnCommitCallbacks(execute=True):
            response = self.post(reverse("turbo_api:os_logs"),
                                 {"name": name,
                                  "predicate": 'subsystem == "com.apple.TimeMachine"',
                                  "start": f"{(start + timedelta(hours=2)).isoformat()}+02:00",
                                  "end": f"{end.isoformat()}Z",
                                  "last": "2h",
                                  "level": "info",
                                  "max_size": 104857600})
        self.assertEqual(response.status_code, 201)
        os_log = OSLog.objects.get(name=name)
        self.assertEqual(response.json(), self._expected(os_log))
        self.assertEqual(os_log.job.kind, "os_log")
        self.assertEqual(os_log.get_backend_kwargs(),
                         {"predicate": 'subsystem == "com.apple.TimeMachine"',
                          "start": start.isoformat(),
                          "end": end.isoformat(),
                          "last": "2h",
                          "level": "info",
                          "max_size": 104857600})
        self.assertEqual(os_log.wire_payload(),
                         {"predicate": 'subsystem == "com.apple.TimeMachine"',
                          "start": f"{start.isoformat()}+00:00",
                          "end": f"{end.isoformat()}+00:00",
                          "last": "2h",
                          "level": "info",
                          "max_size": 104857600})
        audit_events = self._audit_events(post_event)
        self.assertEqual(len(audit_events), 1)
        event = audit_events[0]
        self.assertEqual(
            event.payload["object"],
            {"model": "turbo.oslog",
             "pk": str(os_log.pk),
             "new_value": {"pk": str(os_log.pk),
                           "name": name,
                           "predicate": 'subsystem == "com.apple.TimeMachine"',
                           "start": start.isoformat(),
                           "end": end.isoformat(),
                           "last": "2h",
                           "level": "info",
                           "max_size": 104857600,
                           "version": 1,
                           "created_at": os_log.created_at.isoformat(),
                           "updated_at": os_log.updated_at.isoformat()}},
        )
        self.assertEqual(event.metadata.serialize()["objects"], {"turbo_os_log": [str(os_log.pk)]})

    def test_create_os_log_without_options(self):
        self.set_permissions("turbo.add_oslog")
        response = self.post(reverse("turbo_api:os_logs"), {"name": get_random_string(12)})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json(), {"non_field_errors": ["Set a predicate, a start, or a last"]})

    def test_create_os_log_defaults(self):
        self.set_permissions("turbo.add_oslog")
        name = get_random_string(12)
        response = self.post(reverse("turbo_api:os_logs"), {"name": name, "predicate": 'process == "turbod"'})
        self.assertEqual(response.status_code, 201)
        os_log = OSLog.objects.get(name=name)
        self.assertEqual(response.json(), self._expected(os_log))
        self.assertEqual(os_log.get_backend_kwargs(),
                         {"predicate": 'process == "turbod"', "start": None, "end": None, "last": None,
                          "level": "default", "max_size": 1073741824})
        self.assertEqual(os_log.wire_payload(),
                         {"predicate": 'process == "turbod"', "level": "default", "max_size": 1073741824})

    def test_create_os_log_start_only(self):
        self.set_permissions("turbo.add_oslog")
        name = get_random_string(12)
        start = timezone.now().replace(microsecond=0) - timedelta(days=1)
        response = self.post(reverse("turbo_api:os_logs"),
                             {"name": name, "start": f"{(start + timedelta(hours=2)).isoformat()}+02:00"})
        self.assertEqual(response.status_code, 201)
        os_log = OSLog.objects.get(name=name)
        self.assertEqual(os_log.wire_payload(),
                         {"start": f"{start.isoformat()}+00:00", "level": "default", "max_size": 1073741824})

    def test_create_os_log_last_only(self):
        self.set_permissions("turbo.add_oslog")
        name = get_random_string(12)
        response = self.post(reverse("turbo_api:os_logs"), {"name": name, "last": "boot"})
        self.assertEqual(response.status_code, 201)
        os_log = OSLog.objects.get(name=name)
        self.assertEqual(response.json(), self._expected(os_log))
        self.assertEqual(os_log.wire_payload(), {"last": "boot", "level": "default", "max_size": 1073741824})

    def test_create_os_log_invalid_last(self):
        self.set_permissions("turbo.add_oslog")
        response = self.post(reverse("turbo_api:os_logs"), {"name": get_random_string(12), "last": "yesterday"})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json(), {"last": ["Must be a number with an optional s, m, h or d unit, or boot"]})

    def test_create_os_log_end_only(self):
        self.set_permissions("turbo.add_oslog")
        response = self.post(reverse("turbo_api:os_logs"),
                             {"name": get_random_string(12), "end": "2026-07-31T14:00:00"})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json(), {"non_field_errors": ["Set a predicate, a start, or a last"]})

    def test_create_os_log_end_less_than_ten_seconds_after_start(self):
        self.set_permissions("turbo.add_oslog")
        start = timezone.now().replace(microsecond=0) - timedelta(days=1)
        response = self.post(reverse("turbo_api:os_logs"),
                             {"name": get_random_string(12), "start": start.isoformat(),
                              "end": (start + timedelta(seconds=9)).isoformat()})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json(), {"end": ["Must be at least 10 seconds after start"]})

    def test_create_os_log_start_too_old(self):
        self.set_permissions("turbo.add_oslog")
        start = timezone.now() - timedelta(days=3654)
        response = self.post(reverse("turbo_api:os_logs"), {"name": get_random_string(12), "start": start.isoformat()})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json(), {"start": ["Must be less than 10 years ago"]})

    def test_create_os_log_end_too_far_in_the_future(self):
        self.set_permissions("turbo.add_oslog")
        response = self.post(reverse("turbo_api:os_logs"),
                             {"name": get_random_string(12), "last": "2h",
                              "end": (timezone.now() + timedelta(days=2)).isoformat()})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json(), {"end": ["Must be less than 1 day in the future"]})

    def test_create_os_log_start_out_of_range(self):
        self.set_permissions("turbo.add_oslog")
        response = self.post(reverse("turbo_api:os_logs"),
                             {"name": get_random_string(12), "start": "9999-12-31T23:30:00-01:00"})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json(), {"start": ["Datetime value out of range."]})

    def test_create_os_log_max_size_too_small(self):
        self.set_permissions("turbo.add_oslog")
        response = self.post(reverse("turbo_api:os_logs"),
                             {"name": get_random_string(12), "last": "2h", "max_size": 1048575})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json(), {"max_size": ["Ensure this value is greater than or equal to 1048576."]})

    def test_create_os_log_max_size_too_big(self):
        self.set_permissions("turbo.add_oslog")
        response = self.post(reverse("turbo_api:os_logs"),
                             {"name": get_random_string(12), "last": "2h", "max_size": 2147483649})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json(), {"max_size": ["Ensure this value is less than or equal to 2147483648."]})

    def test_create_os_log_invalid_start(self):
        self.set_permissions("turbo.add_oslog")
        response = self.post(reverse("turbo_api:os_logs"), {"name": get_random_string(12), "start": "yesterday"})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(list(response.json()), ["start"])

    def test_create_os_log_invalid_level(self):
        self.set_permissions("turbo.add_oslog")
        response = self.post(reverse("turbo_api:os_logs"),
                             {"name": get_random_string(12), "predicate": 'process == "turbod"', "level": "error"})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json(), {"level": ['"error" is not a valid choice.']})

    def test_create_os_log_name_conflict(self):
        os_log = self._force_os_log()
        self.set_permissions("turbo.add_oslog")
        response = self.post(reverse("turbo_api:os_logs"), {"name": os_log.name})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json(), {"name": ["OS log with this name already exists."]})

    # list

    def test_list_os_logs(self):
        os_log = self._force_os_log()
        force_command(backend=CommandBackend.SYSDIAGNOSE)
        self.set_permissions("turbo.view_oslog")
        response = self.get(reverse("turbo_api:os_logs"))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["results"], [self._expected(os_log)])

    # get

    def test_get_os_log_unauthorized(self):
        os_log = self._force_os_log()
        self.set_permissions("turbo.view_sysdiagnose")
        response = self.get(reverse("turbo_api:os_log", args=(os_log.pk,)))
        self.assertEqual(response.status_code, 403)

    def test_get_os_log(self):
        os_log = self._force_os_log()
        self.set_permissions("turbo.view_oslog")
        response = self.get(reverse("turbo_api:os_log", args=(os_log.pk,)))
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertEqual(data, self._expected(os_log))
        self.assertEqual(data["predicate"], 'process == "turbod"')
        self.assertIsNone(data["start"])
        self.assertIsNone(data["end"])
        self.assertIsNone(data["last"])
        self.assertEqual(data["level"], "default")
        self.assertEqual(data["max_size"], 52428800)

    # update

    @patch("zentral.core.queues.backends.kombu.EventQueues.post_event")
    def test_update_os_log_options_bump_the_version(self, post_event):
        os_log = self._force_os_log()
        self.set_permissions("turbo.change_oslog")
        with self.captureOnCommitCallbacks(execute=True):
            response = self.put(reverse("turbo_api:os_log", args=(os_log.pk,)),
                                self._put_body(os_log, predicate='process == "softwareupdated"'))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["version"], 2)
        os_log.refresh_from_db()
        self.assertEqual(os_log.get_backend_kwargs(),
                         {"predicate": 'process == "softwareupdated"', "start": None, "end": None, "last": None,
                          "level": "default", "max_size": 52428800})
        event = self._audit_events(post_event)[0]
        self.assertEqual(event.payload["object"]["prev_value"]["predicate"], 'process == "turbod"')
        self.assertEqual(event.payload["object"]["new_value"]["predicate"], 'process == "softwareupdated"')
        self.assertEqual(event.payload["object"]["new_value"]["version"], 2)

    def test_update_os_log_requires_every_field(self):
        os_log = self._force_os_log()
        self.set_permissions("turbo.change_oslog")
        response = self.put(reverse("turbo_api:os_log", args=(os_log.pk,)), {"name": os_log.name})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json(),
                         {field: ["This field is required."]
                          for field in ("description", "predicate", "start", "end", "last", "level", "max_size")})

    def test_update_os_log_without_predicate_and_start(self):
        os_log = self._force_os_log()
        self.set_permissions("turbo.change_oslog")
        response = self.put(reverse("turbo_api:os_log", args=(os_log.pk,)), self._put_body(os_log, predicate=None))
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json(), {"non_field_errors": ["Set a predicate, a start, or a last"]})

    def test_update_os_log_name_only_keeps_the_version(self):
        os_log = self._force_os_log()
        self.set_permissions("turbo.change_oslog")
        response = self.put(reverse("turbo_api:os_log", args=(os_log.pk,)),
                            self._put_body(os_log, name=get_random_string(12), description="Support"))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["version"], 1)

    # delete

    def test_delete_os_log(self):
        os_log = self._force_os_log()
        self.set_permissions("turbo.delete_oslog")
        response = self.delete(reverse("turbo_api:os_log", args=(os_log.pk,)))
        self.assertEqual(response.status_code, 204)
        self.assertFalse(OSLog.objects.filter(pk=os_log.pk).exists())

    def test_delete_scheduled_os_log(self):
        os_log = self._force_os_log()
        force_one_time_job(job=os_log.job)
        self.set_permissions("turbo.delete_oslog")
        response = self.delete(reverse("turbo_api:os_log", args=(os_log.pk,)))
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json(), ["This OS log cannot be deleted"])
