import gzip
import json
import uuid
import zlib
from datetime import datetime, timedelta
from unittest.mock import patch

from django.test import TestCase, override_settings
from django.urls import NoReverseMatch, reverse
from django.utils import timezone
from django.utils.crypto import get_random_string
from server.urls import build_urlpatterns_for_zentral_apps

from zentral.conf import settings
from zentral.contrib.inventory.models import EnrollmentSecret, MachineSnapshot, MachineTag, MetaBusinessUnit, Tag
from zentral.contrib.inventory.utils import commit_machine_snapshot_and_trigger_events
from zentral.contrib.munki.events import (
    MunkiEnrollmentEvent,
    MunkiInstallEvent,
    MunkiInstallFailedEvent,
    MunkiRequestEvent,
    MunkiScriptCheckStatusUpdated,
)
from zentral.contrib.munki.incidents import IncidentUpdate, MunkiInstallFailedIncident
from zentral.contrib.munki.models import EnrolledMachine, ManagedInstall, MunkiState, ScriptCheck
from zentral.core.compliance_checks.models import MachineStatus
from zentral.core.incidents.models import Incident, MachineIncident, Severity, Status
from zentral.utils.time import naive_utcnow

from .utils import force_configuration, force_enrollment, force_script_check, make_enrolled_machine


class MunkiAPIViewsTestCase(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.meta_business_unit = MetaBusinessUnit.objects.create(name=get_random_string(64))
        cls.business_unit = cls.meta_business_unit.create_enrollment_business_unit()
        cls.configuration = force_configuration(
            auto_failed_install_incidents=True,
            auto_reinstall_incidents=True
        )
        cls.enrollment_secret = EnrollmentSecret.objects.create(meta_business_unit=cls.meta_business_unit)
        cls.enrollment_secret.tags.set([Tag.objects.create(name=get_random_string(12)) for _ in range(2)])
        cls.enrollment = force_enrollment(configuration=cls.configuration, enrollment_secret=cls.enrollment_secret)

    # utility methods

    def _post_as_json(self, url, data, **extra):
        return self.client.post(url,
                                json.dumps(data),
                                content_type="application/json",
                                **extra)

    def _get_as_json(self, url, **extra):
        return self.client.get(url, content_type="application/json", **extra)

    # enrollment

    def test_enrollment_missing_auth_header_err(self):
        response = self._get_as_json(reverse("munki_public:enrollment"))
        self.assertEqual(response.status_code, 403)

    def test_enrollment_wrong_auth_token_err(self):
        response = self._get_as_json(reverse("munki_public:enrollment"),
                                     HTTP_AUTHORIZATION=get_random_string(23))
        self.assertEqual(response.status_code, 403)

    def test_enrollment_empty_secret_err(self):
        response = self._get_as_json(reverse("munki_public:enrollment"),
                                     HTTP_AUTHORIZATION="ZtlEnrollmentSecret  ")
        self.assertEqual(response.status_code, 403)

    def test_enrollment_does_not_exist_err(self):
        response = self._get_as_json(reverse("munki_public:enrollment"),
                                     HTTP_AUTHORIZATION="ZtlEnrollmentSecret {}".format(get_random_string(34)))
        self.assertEqual(response.status_code, 403)

    def test_enrollment_revoked_secret_err(self):
        enrollment = force_enrollment(configuration=self.configuration)
        enrollment.secret.revoked_at = timezone.now()
        enrollment.secret.save()
        response = self._get_as_json(reverse("munki_public:enrollment"),
                                     HTTP_AUTHORIZATION="ZtlEnrollmentSecret {}".format(enrollment.secret.secret))
        self.assertEqual(response.status_code, 403)

    def test_enrollment_expired_secret_err(self):
        enrollment = force_enrollment(configuration=self.configuration)
        enrollment.secret.expired_at = timezone.now() - timedelta(seconds=1)
        enrollment.secret.save()
        response = self._get_as_json(reverse("munki_public:enrollment"),
                                     HTTP_AUTHORIZATION="ZtlEnrollmentSecret {}".format(enrollment.secret.secret))
        self.assertEqual(response.status_code, 403)

    def test_enrollment_used_up_secret_err(self):
        enrollment = force_enrollment(configuration=self.configuration)
        enrollment.secret.quota = 1
        enrollment.secret.request_count = 1
        enrollment.secret.save()
        response = self._get_as_json(reverse("munki_public:enrollment"),
                                     HTTP_AUTHORIZATION="ZtlEnrollmentSecret {}".format(enrollment.secret.secret))
        self.assertEqual(response.status_code, 403)

    def test_enrollment_post_not_allowed(self):
        response = self.client.post(
            reverse("munki_public:enrollment"),
            HTTP_AUTHORIZATION="ZtlEnrollmentSecret {}".format(self.enrollment.secret.secret),
        )
        self.assertEqual(response.status_code, 405)

    def test_enrollment_ok(self):
        response = self._get_as_json(reverse("munki_public:enrollment"),
                                     HTTP_AUTHORIZATION="ZtlEnrollmentSecret {}"
                                     .format(self.enrollment.secret.secret))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response['Content-Type'], "application/json")
        json_response = response.json()
        self.assertCountEqual(["pk", "version"], json_response.keys())
        self.assertEqual(json_response["pk"], self.enrollment.id)
        self.assertEqual(json_response["version"], self.enrollment.version)

    @patch("zentral.contrib.inventory.public_views.post_enrollment_info_request_event")
    def test_enrollment_ok_posts_event(self, post_event):
        response = self._get_as_json(reverse("munki_public:enrollment"),
                                     HTTP_AUTHORIZATION="ZtlEnrollmentSecret {}"
                                     .format(self.enrollment.secret.secret))
        self.assertEqual(response.status_code, 200)
        post_event.assert_called_once()
        model, _, _, payload = post_event.call_args.args
        self.assertEqual(model, "munki_enrollment")
        self.assertEqual(payload, {"status": "ok", "enrollment": {"pk": self.enrollment.pk}})
        self.assertIsNone(post_event.call_args.kwargs.get("machine_serial_number"))

    @patch("zentral.contrib.inventory.public_views.post_enrollment_info_request_event")
    def test_enrollment_ok_with_serial_number_posts_event(self, post_event):
        serial_number = get_random_string(12)
        response = self._get_as_json(reverse("munki_public:enrollment"),
                                     HTTP_AUTHORIZATION="ZtlEnrollmentSecret {}"
                                     .format(self.enrollment.secret.secret),
                                     HTTP_X_ZENTRAL_SERIAL_NUMBER=serial_number)
        self.assertEqual(response.status_code, 200)
        post_event.assert_called_once()
        self.assertEqual(post_event.call_args.kwargs.get("machine_serial_number"), serial_number)

    @patch("zentral.contrib.inventory.public_views.post_enrollment_info_request_event")
    def test_enrollment_missing_auth_header_posts_event(self, post_event):
        response = self._get_as_json(reverse("munki_public:enrollment"))
        self.assertEqual(response.status_code, 403)
        post_event.assert_called_once()
        model, _, _, payload = post_event.call_args.args
        self.assertEqual(model, "munki_enrollment")
        self.assertEqual(payload["status"], "denied")
        self.assertEqual(payload["reason"], "Missing or invalid Authorization header")
        self.assertNotIn("enrollment", payload)

    @patch("zentral.contrib.inventory.public_views.post_enrollment_info_request_event")
    def test_enrollment_revoked_secret_posts_event_with_pk(self, post_event):
        enrollment = force_enrollment(configuration=self.configuration)
        enrollment.secret.revoked_at = timezone.now()
        enrollment.secret.save()
        response = self._get_as_json(reverse("munki_public:enrollment"),
                                     HTTP_AUTHORIZATION="ZtlEnrollmentSecret {}".format(enrollment.secret.secret))
        self.assertEqual(response.status_code, 403)
        post_event.assert_called_once()
        model, _, _, payload = post_event.call_args.args
        self.assertEqual(model, "munki_enrollment")
        self.assertEqual(payload["status"], "denied")
        self.assertEqual(payload["reason"], "revoked")
        self.assertEqual(payload["enrollment"], {"pk": enrollment.pk})

    # enroll

    def test_enroll_bad_request_empty(self):
        response = self._post_as_json(reverse("munki_public:enroll"), {})
        self.assertEqual(response.status_code, 400)

    def test_enroll_bad_request_bad_secret(self):
        serial_number = get_random_string(32)
        response = self._post_as_json(reverse("munki_public:enroll"),
                                      {"secret": "yolo",
                                       "uuid": str(uuid.uuid4()),
                                       "serial_number": serial_number})
        self.assertEqual(response.status_code, 400)

    def test_enroll_bad_request_not_an_object(self):
        response = self._post_as_json(reverse("munki_public:enroll"), ["yolo"])
        self.assertEqual(response.status_code, 400)

    @patch("zentral.contrib.munki.public_views.verify_enrollment_secret")
    def test_enroll_bad_request_invalid_values(self, verify_enrollment_secret):
        for key in ("secret", "uuid", "serial_number"):
            for invalid_value in ({"yolo": "fomo"}, ["yolo"], 123):
                data = {"secret": self.enrollment.secret.secret,
                        "uuid": str(uuid.uuid4()),
                        "serial_number": get_random_string(32)}
                data[key] = invalid_value
                response = self._post_as_json(reverse("munki_public:enroll"), data)
                self.assertEqual(response.status_code, 400)
        verify_enrollment_secret.assert_not_called()

    def test_enroll_ok(self):
        serial_number = get_random_string(32)
        response = self._post_as_json(reverse("munki_public:enroll"),
                                      {"secret": self.enrollment.secret.secret,
                                       "uuid": str(uuid.uuid4()),
                                       "serial_number": serial_number})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response['Content-Type'], "application/json")
        json_response = response.json()
        self.assertCountEqual(["token"], json_response.keys())
        token = json_response["token"]
        enrolled_machine = EnrolledMachine.objects.get(enrollment=self.enrollment, serial_number=serial_number)
        self.assertEqual(token, enrolled_machine.token)
        self.assertEqual(
            set(mt.tag for mt in MachineTag.objects.select_related("tag").filter(serial_number=serial_number)),
            set(self.enrollment.secret.tags.all())
        )

    @patch("zentral.contrib.munki.public_views.post_munki_enrollment_event")
    def test_enroll_first_time_posts_enrollment_event(self, post_event):
        serial_number = get_random_string(32)
        response = self._post_as_json(reverse("munki_public:enroll"),
                                      {"secret": self.enrollment.secret.secret,
                                       "uuid": str(uuid.uuid4()),
                                       "serial_number": serial_number})
        self.assertEqual(response.status_code, 200)
        post_event.assert_called_once()
        msn, _, _, configuration, payload = post_event.call_args.args
        self.assertEqual(configuration, self.configuration)
        self.assertEqual(msn, serial_number)
        self.assertEqual(payload, {"action": "enrollment"})

    @patch("zentral.contrib.munki.public_views.post_munki_enrollment_event")
    def test_enroll_existing_machine_posts_reenrollment_event(self, post_event):
        enrolled_machine = make_enrolled_machine(enrollment=self.enrollment)
        response = self._post_as_json(reverse("munki_public:enroll"),
                                      {"secret": self.enrollment.secret.secret,
                                       "uuid": str(uuid.uuid4()),
                                       "serial_number": enrolled_machine.serial_number})
        self.assertEqual(response.status_code, 200)
        post_event.assert_called_once()
        msn, _, _, configuration, payload = post_event.call_args.args
        self.assertEqual(configuration, self.configuration)
        self.assertEqual(msn, enrolled_machine.serial_number)
        self.assertEqual(payload, {"action": "re-enrollment"})

    @patch("zentral.core.queues.backends.kombu.EventQueues.post_event")
    def test_enrollment_event_links_configuration(self, post_event):
        response = self._post_as_json(reverse("munki_public:enroll"),
                                      {"secret": self.enrollment.secret.secret,
                                       "uuid": str(uuid.uuid4()),
                                       "serial_number": get_random_string(32)})
        self.assertEqual(response.status_code, 200)
        event, = [c.args[0] for c in post_event.call_args_list if isinstance(c.args[0], MunkiEnrollmentEvent)]
        self.assertEqual(event.payload,
                         {"action": "enrollment",
                          "configuration": {"pk": self.configuration.pk, "name": self.configuration.name}})
        self.assertEqual(event.metadata.serialize()["objects"],
                         {"munki_configuration": [str(self.configuration.pk)]})

    # job details

    def test_job_details_missing_auth_header_err(self):
        response = self._post_as_json(reverse("munki_public:job_details"), {})
        self.assertEqual(response.status_code, 403)

    def test_job_details_wrong_auth_token_err(self):
        response = self._post_as_json(reverse("munki_public:job_details"), {},
                                      HTTP_AUTHORIZATION=get_random_string(23))
        self.assertEqual(response.status_code, 403)

    def test_job_details_enrolled_machine_does_not_exist_err(self):
        response = self._post_as_json(reverse("munki_public:job_details"), {},
                                      HTTP_AUTHORIZATION="MunkiEnrolledMachine {}".format(get_random_string(34)))
        self.assertEqual(response.status_code, 403)

    def test_job_details_missing_serial_number_err(self):
        enrolled_machine = make_enrolled_machine(enrollment=self.enrollment)
        response = self._post_as_json(reverse("munki_public:job_details"), {},
                                      HTTP_AUTHORIZATION="MunkiEnrolledMachine {}".format(enrolled_machine.token))
        self.assertEqual(response.status_code, 403)

    def test_job_details_machine_conflict_err(self):
        enrolled_machine = make_enrolled_machine(enrollment=self.enrollment)
        data_sn = get_random_string(9)
        response = self._post_as_json(reverse("munki_public:job_details"),
                                      {"machine_serial_number": data_sn},
                                      HTTP_AUTHORIZATION="MunkiEnrolledMachine {}".format(enrolled_machine.token))
        self.assertEqual(response.status_code, 403)

    @patch("zentral.contrib.munki.public_views.post_machine_conflict_event")
    def test_job_details_machine_conflict_posts_event(self, post_event):
        enrolled_machine = make_enrolled_machine(enrollment=self.enrollment)
        data_sn = get_random_string(9)
        response = self._post_as_json(reverse("munki_public:job_details"),
                                      {"machine_serial_number": data_sn},
                                      HTTP_AUTHORIZATION="MunkiEnrolledMachine {}".format(enrolled_machine.token))
        self.assertEqual(response.status_code, 403)
        post_event.assert_called_once()
        _, source, reported_sn, enrolled_sn, _ = post_event.call_args.args
        self.assertEqual(source, "zentral.contrib.munki")
        self.assertEqual(reported_sn, data_sn)
        self.assertEqual(enrolled_sn, enrolled_machine.serial_number)

    def test_job_details_not_json(self):
        enrolled_machine = make_enrolled_machine(enrollment=self.enrollment)
        response = self.client.post(
            reverse("munki_public:job_details"), "not json", content_type="application/json",
            HTTP_AUTHORIZATION=f"MunkiEnrolledMachine {enrolled_machine.token}"
        )
        self.assertEqual(response.status_code, 400)

    def test_job_details_unicode_error(self):
        enrolled_machine = make_enrolled_machine(enrollment=self.enrollment)
        response = self.client.post(
            reverse("munki_public:job_details"),
            "été".encode("utf-16"),
            content_type="application/json",
            HTTP_AUTHORIZATION=f"MunkiEnrolledMachine {enrolled_machine.token}"
        )
        self.assertEqual(response.status_code, 400)

    def test_job_details_empty_request(self):
        enrolled_machine = make_enrolled_machine(enrollment=self.enrollment)
        response = self.client.post(
            reverse("munki_public:job_details"),
            b"",
            content_type="application/json",
            HTTP_AUTHORIZATION=f"MunkiEnrolledMachine {enrolled_machine.token}"
        )
        self.assertEqual(response.status_code, 403)

    def test_job_details_bad_encoding(self):
        enrolled_machine = make_enrolled_machine(enrollment=self.enrollment)
        response = self._post_as_json(reverse("munki_public:job_details"),
                                      {"machine_serial_number": enrolled_machine.serial_number},
                                      HTTP_AUTHORIZATION=f"MunkiEnrolledMachine {enrolled_machine.token}",
                                      HTTP_CONTENT_ENCODING="YOLO")
        self.assertEqual(response.status_code, 415)

    def test_job_details(self):
        enrolled_machine = make_enrolled_machine(enrollment=self.enrollment)
        response = self._post_as_json(reverse("munki_public:job_details"),
                                      {"machine_serial_number": enrolled_machine.serial_number},
                                      HTTP_AUTHORIZATION="MunkiEnrolledMachine {}".format(enrolled_machine.token))
        self.assertEqual(response.status_code, 200)
        expected_response = {
            "apps_full_info_shard": self.configuration.inventory_apps_full_info_shard,
            "incidents": [],
            "tags": [],
        }
        self.assertEqual(expected_response, response.json())

    @patch("zentral.contrib.munki.public_views.post_munki_request_event")
    def test_job_details_posts_request_event(self, post_event):
        enrolled_machine = make_enrolled_machine(enrollment=self.enrollment)
        response = self._post_as_json(reverse("munki_public:job_details"),
                                      {"machine_serial_number": enrolled_machine.serial_number},
                                      HTTP_AUTHORIZATION="MunkiEnrolledMachine {}".format(enrolled_machine.token))
        self.assertEqual(response.status_code, 200)
        post_event.assert_called_once()
        msn, _, _, configuration = post_event.call_args.args
        self.assertEqual(configuration, self.configuration)
        self.assertEqual(msn, enrolled_machine.serial_number)
        self.assertEqual(post_event.call_args.kwargs,
                         {"request_type": "job_details",
                          "enrollment": {"pk": self.enrollment.pk}})

    @patch("zentral.core.queues.backends.kombu.EventQueues.post_event")
    def test_request_event_links_configuration(self, post_event):
        enrolled_machine = make_enrolled_machine(enrollment=self.enrollment)
        response = self._post_as_json(reverse("munki_public:job_details"),
                                      {"machine_serial_number": enrolled_machine.serial_number},
                                      HTTP_AUTHORIZATION="MunkiEnrolledMachine {}".format(enrolled_machine.token))
        self.assertEqual(response.status_code, 200)
        event, = [c.args[0] for c in post_event.call_args_list if isinstance(c.args[0], MunkiRequestEvent)]
        self.assertEqual(event.payload,
                         {"request_type": "job_details",
                          "enrollment": {"pk": self.enrollment.pk},
                          "configuration": {"pk": self.configuration.pk, "name": self.configuration.name}})
        self.assertEqual(event.metadata.serialize()["objects"],
                         {"munki_configuration": [str(self.configuration.pk)]})

    def test_job_details_deflate(self):
        enrolled_machine = make_enrolled_machine(enrollment=self.enrollment)
        response = self.client.post(
            reverse("munki_public:job_details"),
            zlib.compress(json.dumps({"machine_serial_number": enrolled_machine.serial_number}).encode("utf-8")),
            content_type="application/json",
            HTTP_AUTHORIZATION=f"MunkiEnrolledMachine {enrolled_machine.token}",
            HTTP_CONTENT_ENCODING="deflate"
        )
        self.assertEqual(response.status_code, 200)
        expected_response = {
            "apps_full_info_shard": self.configuration.inventory_apps_full_info_shard,
            "incidents": [],
            "tags": [],
        }
        self.assertEqual(expected_response, response.json())

    def test_job_details_gzip(self):
        enrolled_machine = make_enrolled_machine(enrollment=self.enrollment)
        response = self.client.post(
            reverse("munki_public:job_details"),
            gzip.compress(json.dumps({"machine_serial_number": enrolled_machine.serial_number}).encode("utf-8")),
            content_type="application/json",
            HTTP_AUTHORIZATION=f"MunkiEnrolledMachine {enrolled_machine.token}",
            HTTP_CONTENT_ENCODING="gzip"
        )
        self.assertEqual(response.status_code, 200)
        expected_response = {
            "apps_full_info_shard": self.configuration.inventory_apps_full_info_shard,
            "incidents": [],
            "tags": [],
        }
        self.assertEqual(expected_response, response.json())

    def _post_job_details_body(self, body, content_encoding, user_agent="munki"):
        enrolled_machine = make_enrolled_machine(enrollment=self.enrollment)
        return self.client.post(
            reverse("munki_public:job_details"),
            body,
            content_type="application/json",
            headers={"Authorization": f"MunkiEnrolledMachine {enrolled_machine.token}",
                     "Content-Encoding": content_encoding,
                     "User-Agent": user_agent},
        )

    def test_job_details_compressed_content_encodings(self):
        for content_encoding, user_agent, compress in (("zlib", "santa/2026.10", zlib.compress),
                                                       ("gzip", "Zentral/mnkpf 0.1", zlib.compress)):
            with self.subTest(content_encoding=content_encoding, user_agent=user_agent):
                enrolled_machine = make_enrolled_machine(enrollment=self.enrollment)
                body = compress(json.dumps({"machine_serial_number": enrolled_machine.serial_number}).encode("utf-8"))
                response = self.client.post(
                    reverse("munki_public:job_details"),
                    body,
                    content_type="application/json",
                    headers={"Authorization": f"MunkiEnrolledMachine {enrolled_machine.token}",
                             "Content-Encoding": content_encoding,
                             "User-Agent": user_agent},
                )
                self.assertEqual(response.status_code, 200)

    def test_job_details_zlib_not_accepted(self):
        with self.assertLogs("zentral.utils.api_views", level="WARNING") as cm:
            response = self._post_job_details_body(zlib.compress(b"{}"), "zlib")
        self.assertEqual([r.levelname for r in cm.records], ["WARNING"])
        self.assertEqual(response.status_code, 415)

    def test_job_details_invalid_compressed_body(self):
        for content_encoding in ("deflate", "gzip"):
            with self.subTest(content_encoding=content_encoding):
                response = self._post_job_details_body(b"{}", content_encoding)
                self.assertEqual(response.status_code, 400)
                self.assertEqual(response.content, b"Invalid compressed request body")

    def test_job_details_empty_compressed_body(self):
        response = self._post_job_details_body(b"", "deflate")
        self.assertEqual(response.status_code, 400)

    def test_job_details_compressed_empty_document(self):
        response = self._post_job_details_body(zlib.compress(b""), "deflate")
        self.assertEqual(response.status_code, 400)

    @override_settings(DATA_UPLOAD_MAX_MEMORY_SIZE=1024)
    def test_job_details_decompressed_body_too_large(self):
        body = gzip.compress(json.dumps({"yolo": "a" * 2048}).encode("utf-8"))
        self.assertLess(len(body), 1024)
        response = self._post_job_details_body(body, "gzip")
        self.assertEqual(response.status_code, 413)
        self.assertEqual(response.content, b"Request body too large")

    def test_job_details_with_collected_condition_keys(self):
        enrolled_machine = make_enrolled_machine(enrollment=self.enrollment)
        self.configuration.collected_condition_keys = ["un"]
        self.configuration.save()
        response = self._post_as_json(reverse("munki_public:job_details"),
                                      {"machine_serial_number": enrolled_machine.serial_number},
                                      HTTP_AUTHORIZATION="MunkiEnrolledMachine {}".format(enrolled_machine.token))
        self.assertEqual(response.status_code, 200)
        expected_response = {
            "apps_full_info_shard": self.configuration.inventory_apps_full_info_shard,
            "collected_condition_keys": ["un"],
            "incidents": [],
            "tags": [],
        }
        self.assertEqual(expected_response, response.json())

    def test_job_details_with_principal_user_detection(self):
        enrolled_machine = make_enrolled_machine(enrollment=self.enrollment)
        self.configuration.principal_user_detection_sources = ["Google Chrome"]
        self.configuration.principal_user_detection_domains = ["zentral.com"]
        self.configuration.save()
        response = self._post_as_json(reverse("munki_public:job_details"),
                                      {"machine_serial_number": enrolled_machine.serial_number},
                                      HTTP_AUTHORIZATION="MunkiEnrolledMachine {}".format(enrolled_machine.token))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.json()["principal_user_detection"],
            {"sources": ["Google Chrome"],
             "domains": ["zentral.com"]}
        )

    def test_job_details_with_open_incident(self):
        enrolled_machine = make_enrolled_machine(enrollment=self.enrollment)
        # one open, one closed incident
        for status in (Status.OPEN, Status.CLOSED):
            i = Incident.objects.create(
                incident_type=get_random_string(12),
                key={"un": get_random_string(12)},
                status=status.value,
                status_time=naive_utcnow(),
                severity=Severity.MAJOR.value
            )
            MachineIncident.objects.create(
                incident=i,
                serial_number=enrolled_machine.serial_number,
                status=status.value,
                status_time=naive_utcnow()
            )
        response = self._post_as_json(reverse("munki_public:job_details"),
                                      {"machine_serial_number": enrolled_machine.serial_number},
                                      HTTP_AUTHORIZATION="MunkiEnrolledMachine {}".format(enrolled_machine.token))
        self.assertEqual(response.status_code, 200)
        expected_response = {
            "apps_full_info_shard": self.configuration.inventory_apps_full_info_shard,
            "incidents": ['base incident ∅'],
            "tags": [],
        }
        self.assertEqual(expected_response, response.json())

    def test_job_details_conflict(self):
        enrolled_machine = make_enrolled_machine(enrollment=self.enrollment)
        response = self._post_as_json(reverse("munki_public:job_details"),
                                      {"machine_serial_number": get_random_string(3)},
                                      HTTP_AUTHORIZATION="MunkiEnrolledMachine {}".format(enrolled_machine.token))
        self.assertEqual(response.status_code, 403)

    @patch("zentral.contrib.munki.public_views.logger.error")
    def test_job_details_bad_os_version(self, logger_error):
        enrolled_machine = make_enrolled_machine(enrollment=self.enrollment)
        force_script_check()
        response = self._post_as_json(reverse("munki_public:job_details"),
                                      {"machine_serial_number": enrolled_machine.serial_number,
                                       "os_version": "yolo",
                                       "arch": "amd64"},
                                      HTTP_AUTHORIZATION="MunkiEnrolledMachine {}".format(enrolled_machine.token))
        logger_error.assert_called_once_with("Machine %s: could not build comparable OS version",
                                             enrolled_machine.serial_number)
        self.assertNotIn("script_checks", response.json())

    @patch("zentral.contrib.munki.public_views.logger.error")
    def test_job_details_unknown_arch_version(self, logger_error):
        enrolled_machine = make_enrolled_machine(enrollment=self.enrollment)
        force_script_check()
        response = self._post_as_json(reverse("munki_public:job_details"),
                                      {"machine_serial_number": enrolled_machine.serial_number,
                                       "os_version": "14.1",
                                       "arch": "yolo"},
                                      HTTP_AUTHORIZATION="MunkiEnrolledMachine {}".format(enrolled_machine.token))
        logger_error.assert_called_once_with("Machine %s: unknown arch",
                                             enrolled_machine.serial_number)
        self.assertNotIn("script_checks", response.json())

    def test_job_details_first_time_script_check(self):
        enrolled_machine = make_enrolled_machine(enrollment=self.enrollment)
        tags = [Tag.objects.create(name=get_random_string(12)) for _ in range(2)]
        for tag in tags:
            MachineTag.objects.create(serial_number=enrolled_machine.serial_number, tag=tag)
        sc = force_script_check(
            type=ScriptCheck.Type.ZSH_BOOL,
            source="echo true",
            expected_result="t",
            min_os_version="14",
            max_os_version="15",
            arch_arm64=True,
            arch_amd64=False,
            tags=tags[:1]
        )
        force_script_check(max_os_version="14.0.1", arch_arm64=True)  # max OS version
        response = self._post_as_json(reverse("munki_public:job_details"),
                                      {"machine_serial_number": enrolled_machine.serial_number,
                                       "os_version": "14.1",
                                       "arch": "arm64"},
                                      HTTP_AUTHORIZATION="MunkiEnrolledMachine {}".format(enrolled_machine.token))
        self.assertEqual(
            response.json()["script_checks"],
            [{'pk': sc.pk,
              'name': sc.compliance_check.name,
              'version': 1,
              'type': 'ZSH_BOOL',
              'source': 'echo true',
              'expected_bool_result': True,
              'expected_result': True}]
        )

    def test_job_details_first_time_script_check_amd64(self):
        enrolled_machine = make_enrolled_machine(enrollment=self.enrollment)
        sc = force_script_check(
            type=ScriptCheck.Type.ZSH_BOOL,
            source="echo true",
            expected_result="t",
            arch_arm64=False,
            arch_amd64=True,
        )
        force_script_check(min_os_version="15", arch_amd64=True)  # min OS version
        response = self._post_as_json(reverse("munki_public:job_details"),
                                      {"machine_serial_number": enrolled_machine.serial_number,
                                       "os_version": "14.1",
                                       "arch": "amd64"},
                                      HTTP_AUTHORIZATION="MunkiEnrolledMachine {}".format(enrolled_machine.token))
        self.assertEqual(
            response.json()["script_checks"],
            [{'pk': sc.pk,
              'name': sc.compliance_check.name,
              'version': 1,
              'type': 'ZSH_BOOL',
              'source': 'echo true',
              'expected_bool_result': True,
              'expected_result': True}]
        )

    def test_job_details_second_time_too_early_no_script_check(self):
        enrolled_machine = make_enrolled_machine(enrollment=self.enrollment)
        tag = Tag.objects.create(name=get_random_string(12))
        MachineTag.objects.create(serial_number=enrolled_machine.serial_number, tag=tag)
        force_script_check(
            type=ScriptCheck.Type.ZSH_BOOL,
            source="echo true",
            expected_result="t",
        )
        MunkiState.objects.create(machine_serial_number=enrolled_machine.serial_number,
                                  last_script_checks_run=naive_utcnow())
        response = self._post_as_json(reverse("munki_public:job_details"),
                                      {"machine_serial_number": enrolled_machine.serial_number,
                                       "os_version": "14.1",
                                       "arch": "arm64"},
                                      HTTP_AUTHORIZATION="MunkiEnrolledMachine {}".format(enrolled_machine.token))
        self.assertNotIn("script_checks", response.json())

    def test_job_details_second_time_too_early_force_full_sync_script_check(self):
        enrolled_machine = make_enrolled_machine(enrollment=self.enrollment)
        tag = Tag.objects.create(name=get_random_string(12))
        MachineTag.objects.create(serial_number=enrolled_machine.serial_number, tag=tag)
        sc = force_script_check(
            type=ScriptCheck.Type.ZSH_BOOL,
            source="echo true",
            expected_result="t",
        )
        MunkiState.objects.create(machine_serial_number=enrolled_machine.serial_number,
                                  last_script_checks_run=naive_utcnow(),
                                  force_full_sync_at=naive_utcnow())  # forced
        response = self._post_as_json(reverse("munki_public:job_details"),
                                      {"machine_serial_number": enrolled_machine.serial_number,
                                       "os_version": "14.1",
                                       "arch": "arm64"},
                                      HTTP_AUTHORIZATION="MunkiEnrolledMachine {}".format(enrolled_machine.token))
        self.assertEqual(
            response.json()["script_checks"],
            [{'pk': sc.pk,
              'name': sc.compliance_check.name,
              'version': 1,
              'type': 'ZSH_BOOL',
              'source': 'echo true',
              'expected_bool_result': True,
              'expected_result': True}]
        )

    @patch("zentral.core.queues.backends.kombu.EventQueues.post_event")
    def test_job_details_second_time_script_check(self, post_event):
        enrolled_machine = make_enrolled_machine(enrollment=self.enrollment)
        tag = Tag.objects.create(name=get_random_string(12))
        MachineTag.objects.create(serial_number=enrolled_machine.serial_number, tag=tag)
        # first script check in scope
        sc = force_script_check(
            type=ScriptCheck.Type.ZSH_INT,
            source="echo 10",
            expected_result="10",
        )
        # second script check out of scope, but with an existing machine status
        excluded_tag = Tag.objects.create(name=get_random_string(12))
        MachineTag.objects.create(serial_number=enrolled_machine.serial_number, tag=excluded_tag)
        oos_sc = force_script_check(excluded_tags=[excluded_tag])
        MachineStatus.objects.create(
            compliance_check=oos_sc.compliance_check,
            compliance_check_version=oos_sc.compliance_check.version,
            serial_number=enrolled_machine.serial_number,
            status=0,
            status_time=datetime(2000, 1, 1)
        )
        self.assertEqual(MachineStatus.objects.filter(serial_number=enrolled_machine.serial_number).count(), 1)
        configuration = enrolled_machine.enrollment.configuration
        last_script_checks_run = (
            naive_utcnow()
            - timedelta(seconds=configuration.script_checks_run_interval_seconds)
            - timedelta(seconds=1)
        )
        MunkiState.objects.create(machine_serial_number=enrolled_machine.serial_number,
                                  last_script_checks_run=last_script_checks_run)
        with self.captureOnCommitCallbacks(execute=True) as callbacks:
            response = self._post_as_json(reverse("munki_public:job_details"),
                                          {"machine_serial_number": enrolled_machine.serial_number,
                                           "os_version": "14.1",
                                           "arch": "arm64"},
                                          HTTP_AUTHORIZATION="MunkiEnrolledMachine {}".format(enrolled_machine.token))
        self.assertEqual(len(callbacks), 1)
        self.assertEqual(
            response.json()["script_checks"],
            [{'pk': sc.pk,
              'name': sc.compliance_check.name,
              'version': 1,
              'type': 'ZSH_INT',
              'source': 'echo 10',
              'expected_int_result': 10,
              'expected_result': 10}]
        )
        self.assertEqual(MachineStatus.objects.filter(serial_number=enrolled_machine.serial_number).count(), 0)
        event1, event2 = [cal.args[0] for cal in post_event.call_args_list]
        self.assertIsInstance(event1, MunkiRequestEvent)
        self.assertIsInstance(event2, MunkiScriptCheckStatusUpdated)
        self.assertEqual(
            event2.payload,
            {"pk": oos_sc.compliance_check.pk,
             "model": "MunkiScriptCheck",
             "name": oos_sc.compliance_check.name,
             "description": "",
             "version": 1,
             "munki_script_check": {"pk": oos_sc.pk},
             "configuration": {"pk": configuration.pk, "name": configuration.name},
             "status": "OUT_OF_SCOPE",
             "previous_status": "OK"}
        )

    def test_job_details_managed_installs_first_time(self):
        enrolled_machine = make_enrolled_machine(enrollment=self.enrollment)
        munki_state = MunkiState.objects.create(machine_serial_number=enrolled_machine.serial_number)
        self.assertIsNone(munki_state.last_managed_installs_sync)
        response = self._post_as_json(reverse("munki_public:job_details"),
                                      {"machine_serial_number": enrolled_machine.serial_number,
                                       "os_version": "14.1",
                                       "arch": "arm64"},
                                      HTTP_AUTHORIZATION="MunkiEnrolledMachine {}".format(enrolled_machine.token))
        self.assertTrue(response.json()["managed_installs"])

    def test_job_details_managed_installs_too_early(self):
        enrolled_machine = make_enrolled_machine(enrollment=self.enrollment)
        MunkiState.objects.create(machine_serial_number=enrolled_machine.serial_number,
                                  last_managed_installs_sync=naive_utcnow())
        response = self._post_as_json(reverse("munki_public:job_details"),
                                      {"machine_serial_number": enrolled_machine.serial_number,
                                       "os_version": "14.1",
                                       "arch": "arm64"},
                                      HTTP_AUTHORIZATION="MunkiEnrolledMachine {}".format(enrolled_machine.token))
        self.assertFalse(response.json()["managed_installs"])

    def test_job_details_managed_installs_too_forced_sync(self):
        enrolled_machine = make_enrolled_machine(enrollment=self.enrollment)
        MunkiState.objects.create(machine_serial_number=enrolled_machine.serial_number,
                                  last_managed_installs_sync=naive_utcnow(),
                                  force_full_sync_at=naive_utcnow())
        response = self._post_as_json(reverse("munki_public:job_details"),
                                      {"machine_serial_number": enrolled_machine.serial_number,
                                       "os_version": "14.1",
                                       "arch": "arm64"},
                                      HTTP_AUTHORIZATION="MunkiEnrolledMachine {}".format(enrolled_machine.token))
        self.assertTrue(response.json()["managed_installs"])

    def test_job_details_managed_installs_too_old(self):
        enrolled_machine = make_enrolled_machine(enrollment=self.enrollment)
        MunkiState.objects.create(
            machine_serial_number=enrolled_machine.serial_number,
            last_managed_installs_sync=(
                naive_utcnow()
                - timedelta(days=enrolled_machine.enrollment.configuration.managed_installs_sync_interval_days,
                            seconds=1)
            )
        )
        response = self._post_as_json(reverse("munki_public:job_details"),
                                      {"machine_serial_number": enrolled_machine.serial_number,
                                       "os_version": "14.1",
                                       "arch": "arm64"},
                                      HTTP_AUTHORIZATION="MunkiEnrolledMachine {}".format(enrolled_machine.token))
        self.assertTrue(response.json()["managed_installs"])

    # job details munki state

    def test_job_details_first_time_creates_munki_state(self):
        enrolled_machine = make_enrolled_machine(enrollment=self.enrollment)
        self.assertFalse(
            MunkiState.objects.filter(machine_serial_number=enrolled_machine.serial_number).exists())
        start = naive_utcnow()
        response = self._post_as_json(reverse("munki_public:job_details"),
                                      {"machine_serial_number": enrolled_machine.serial_number,
                                       "os_version": "14.1",
                                       "arch": "arm64"},
                                      HTTP_AUTHORIZATION="MunkiEnrolledMachine {}".format(enrolled_machine.token),
                                      HTTP_USER_AGENT="Zentral/munkipreflight 0.14")
        self.assertEqual(response.status_code, 200)
        munki_state = MunkiState.objects.get(machine_serial_number=enrolled_machine.serial_number)
        self.assertTrue(start <= munki_state.last_preflight_at <= naive_utcnow())
        self.assertIsNone(munki_state.last_postflight_at)
        self.assertEqual(munki_state.user_agent, "Zentral/munkipreflight 0.14")
        self.assertEqual(munki_state.ip, "127.0.0.1")
        self.assertIsNotNone(munki_state.created_at)
        self.assertIsNotNone(munki_state.updated_at)

    def test_job_details_first_time_response_computed_before_the_write(self):
        # the row this preflight creates must not feed the response: a first-contact machine still gets
        # no managed_installs / last_seen_sha1sum keys, exactly as before the row was created here
        enrolled_machine = make_enrolled_machine(enrollment=self.enrollment)
        response = self._post_as_json(reverse("munki_public:job_details"),
                                      {"machine_serial_number": enrolled_machine.serial_number,
                                       "os_version": "14.1",
                                       "arch": "arm64"},
                                      HTTP_AUTHORIZATION="MunkiEnrolledMachine {}".format(enrolled_machine.token))
        self.assertEqual(response.status_code, 200)
        self.assertNotIn("managed_installs", response.json())
        self.assertNotIn("last_seen_sha1sum", response.json())
        self.assertTrue(
            MunkiState.objects.filter(machine_serial_number=enrolled_machine.serial_number).exists())

    def test_job_details_updates_last_preflight_at_without_touching_postflight_fields(self):
        enrolled_machine = make_enrolled_machine(enrollment=self.enrollment)
        postflight_at = naive_utcnow() - timedelta(days=3)
        MunkiState.objects.create(machine_serial_number=enrolled_machine.serial_number,
                                  last_preflight_at=postflight_at,
                                  last_postflight_at=postflight_at,
                                  last_managed_installs_sync=postflight_at,
                                  sha1sum=40 * "a")
        start = naive_utcnow()
        response = self._post_as_json(reverse("munki_public:job_details"),
                                      {"machine_serial_number": enrolled_machine.serial_number,
                                       "os_version": "14.1",
                                       "arch": "arm64"},
                                      HTTP_AUTHORIZATION="MunkiEnrolledMachine {}".format(enrolled_machine.token))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["last_seen_sha1sum"], 40 * "a")
        munki_state = MunkiState.objects.get(machine_serial_number=enrolled_machine.serial_number)
        self.assertTrue(start <= munki_state.last_preflight_at <= naive_utcnow())
        self.assertEqual(munki_state.last_postflight_at, postflight_at)
        self.assertEqual(munki_state.last_managed_installs_sync, postflight_at)
        self.assertEqual(munki_state.sha1sum, 40 * "a")
        self.assertEqual(MunkiState.objects.filter(
            machine_serial_number=enrolled_machine.serial_number).count(), 1)

    # post job

    @patch("zentral.contrib.munki.public_views.post_machine_snapshot_raw_event")
    @patch("zentral.core.queues.backends.kombu.EventQueues.post_event")
    def test_post_job(self, post_event, post_machine_snapshot_raw_event):
        def store_mstree(ms_tree):
            commit_machine_snapshot_and_trigger_events(ms_tree)
        post_machine_snapshot_raw_event.side_effect = store_mstree
        tag_name = get_random_string(12)
        enrolled_machine = make_enrolled_machine(enrollment=self.enrollment, tag_name=tag_name)
        computer_name = get_random_string(45)
        report_sha1sum = 40 * "0"

        # no managed installs for the machine
        mi_qs = ManagedInstall.objects.filter(machine_serial_number=enrolled_machine.serial_number)
        self.assertEqual(mi_qs.count(), 0)

        # post job with failed install
        response = self._post_as_json(reverse("munki_public:post_job"),
                                      {"machine_snapshot": {"serial_number": enrolled_machine.serial_number,
                                                            "system_info": {"computer_name": computer_name},
                                                            "extra_facts": {"yolo": "\u0000fomo",
                                                                            "un": None}},
                                       "last_seen_report_found": True,
                                       "reports": [{"start_time": "2018-01-01 00:00:00 +0000",
                                                    "end_time": "2018-01-01 00:01:00 +0000",
                                                    "basename": "report2018",
                                                    "run_type": "auto",
                                                    "sha1sum": report_sha1sum,
                                                    "events": [("2021-11-15T14:47:37Z",
                                                                {"name": "YoloApp",
                                                                 "display_name": "Yolo App",
                                                                 "version": "1.2.3",
                                                                 "status": 1,
                                                                 "type": "install"})]}]},
                                      HTTP_AUTHORIZATION="MunkiEnrolledMachine {}".format(enrolled_machine.token))
        self.assertEqual(response.status_code, 200)

        # check reference = serial number
        ms = MachineSnapshot.objects.current().get(serial_number=enrolled_machine.serial_number)
        ms2 = MachineSnapshot.objects.current().get(reference=enrolled_machine.serial_number)
        self.assertEqual(ms, ms2)

        # check computer name
        self.assertEqual(ms.system_info.computer_name, computer_name)

        # check extra facts
        # a null value is part of the JSON, it is stored and it is hashed
        self.assertEqual(ms.extra_facts, {"yolo": "fomo", "un": None})

        # check all events linked to machine
        for call_args in post_event.call_args_list:
            event = call_args.args[0]
            self.assertEqual(event.metadata.machine_serial_number, enrolled_machine.serial_number)

        # check last event is munki event with incident update for the failed install
        last_event = post_event.call_args.args[0]
        self.assertIsInstance(last_event, MunkiInstallFailedEvent)
        self.assertEqual(len(last_event.metadata.incident_updates), 1)
        incident_update = last_event.metadata.incident_updates[0]
        self.assertEqual(
            incident_update,
            IncidentUpdate(
                "munki_install_failed",
                {"munki_pkginfo_name": "YoloApp",
                 "munki_pkginfo_version": "1.2.3"},
                MunkiInstallFailedIncident.severity
            )
        )

        # check managed installs
        self.assertEqual(mi_qs.count(), 1)
        mi = mi_qs.first()
        self.assertEqual(mi.name, "YoloApp")
        self.assertIsNone(mi.installed_version)
        self.assertIsNone(mi.installed_at)
        self.assertFalse(mi.reinstall)
        self.assertEqual(mi.failed_version, "1.2.3")
        self.assertEqual(mi.failed_at, datetime(2021, 11, 15, 14, 47, 37))

        # check new job
        response = self._post_as_json(reverse("munki_public:job_details"),
                                      {"machine_serial_number": enrolled_machine.serial_number},
                                      HTTP_AUTHORIZATION="MunkiEnrolledMachine {}".format(enrolled_machine.token))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.json(),
            {"apps_full_info_shard": self.configuration.inventory_apps_full_info_shard,
             "managed_installs": True,
             "incidents": [],
             "tags": [tag_name],
             "last_seen_sha1sum": report_sha1sum}
        )

    @patch("zentral.contrib.munki.public_views.post_machine_snapshot_raw_event")
    def test_post_job_duplicated_profile(self, post_machine_snapshot_raw_event):
        def store_mstree(ms_tree):
            commit_machine_snapshot_and_trigger_events(ms_tree)
        post_machine_snapshot_raw_event.side_effect = store_mstree
        enrolled_machine = make_enrolled_machine(enrollment=self.enrollment)
        profile = {
            "uuid": "a62a458d-6cdb-4b3c-a440-2ac3129022db",
            "identifier": "un.deux.trois",
            "display_name": "Un Deux Trois",
            "description": "Un Deux Trois description",
            "organization": "Zentral",
            "removal_disallowed": True,
            "verified": True,
            "payloads": [
                {"uuid": "660d9eaf-3326-44bc-ae70-3a938bdf67bd",
                 "identifier": "un.deux.trois.quatre",
                 "display_name": "Un Deux Trois Quatre",
                 "description": "Un Deux Trois Quatre description",
                 "type": "com.apple.ManagedClient.preferences"}
            ]
        }
        response = self._post_as_json(
            reverse("munki_public:post_job"),
            {"machine_snapshot": {"serial_number": enrolled_machine.serial_number,
                                  "system_info": {"computer_name": "yolo"},
                                  "profiles": [profile, profile]},
             "reports": []},
            HTTP_AUTHORIZATION="MunkiEnrolledMachine {}".format(enrolled_machine.token)
        )
        self.assertEqual(response.status_code, 200)
        ms = MachineSnapshot.objects.current().get(serial_number=enrolled_machine.serial_number)
        self.assertEqual(ms.profiles.count(), 1)
        db_profile = ms.profiles.first()
        self.assertEqual(db_profile.uuid, profile["uuid"])

    @patch("zentral.contrib.munki.public_views.post_machine_snapshot_raw_event")
    def test_post_job_missing_patch_number(self, post_machine_snapshot_raw_event):
        def store_mstree(ms_tree):
            commit_machine_snapshot_and_trigger_events(ms_tree)
        post_machine_snapshot_raw_event.side_effect = store_mstree
        enrolled_machine = make_enrolled_machine(enrollment=self.enrollment)
        response = self._post_as_json(reverse("munki_public:post_job"),
                                      {"machine_snapshot": {"serial_number": enrolled_machine.serial_number,
                                                            "system_info": {"computer_name": get_random_string(12)},
                                                            "os_version": {"name": "macOS", "major": 12, "minor": 5}},
                                       "last_seen_report_found": True,
                                       "reports": []},
                                      HTTP_AUTHORIZATION="MunkiEnrolledMachine {}".format(enrolled_machine.token))
        self.assertEqual(response.status_code, 200)

        # patch 0
        ms = MachineSnapshot.objects.current().get(serial_number=enrolled_machine.serial_number)
        self.assertEqual(ms.os_version.patch, 0)

    @patch("zentral.contrib.munki.public_views.post_machine_snapshot_raw_event")
    def test_post_job_with_patch_number(self, post_machine_snapshot_raw_event):
        def store_mstree(ms_tree):
            commit_machine_snapshot_and_trigger_events(ms_tree)
        post_machine_snapshot_raw_event.side_effect = store_mstree
        enrolled_machine = make_enrolled_machine(enrollment=self.enrollment)
        response = self._post_as_json(reverse("munki_public:post_job"),
                                      {"machine_snapshot": {"serial_number": enrolled_machine.serial_number,
                                                            "system_info": {"computer_name": get_random_string(12)},
                                                            "os_version": {"name": "macOS",
                                                                           "major": 12, "minor": 3, "patch": 1}},
                                       "last_seen_report_found": True,
                                       "reports": []},
                                      HTTP_AUTHORIZATION="MunkiEnrolledMachine {}".format(enrolled_machine.token))
        self.assertEqual(response.status_code, 200)

        # patch 1
        ms = MachineSnapshot.objects.current().get(serial_number=enrolled_machine.serial_number)
        self.assertEqual(ms.os_version.patch, 1)

    @patch("zentral.contrib.munki.public_views.post_machine_snapshot_raw_event")
    @patch("zentral.core.queues.backends.kombu.EventQueues.post_event")
    def test_post_job_with_wipe(self, post_event, post_machine_snapshot_raw_event):
        def store_mstree(ms_tree):
            commit_machine_snapshot_and_trigger_events(ms_tree)
        post_machine_snapshot_raw_event.side_effect = store_mstree
        tag_name = get_random_string(12)
        enrolled_machine = make_enrolled_machine(enrollment=self.enrollment, tag_name=tag_name)
        computer_name = get_random_string(45)

        # no managed installs for the machine
        mi_qs = ManagedInstall.objects.filter(machine_serial_number=enrolled_machine.serial_number)
        self.assertEqual(mi_qs.count(), 0)

        # post job with OK install
        response = self._post_as_json(reverse("munki_public:post_job"),
                                      {"machine_snapshot": {"serial_number": enrolled_machine.serial_number,
                                                            "system_info": {"computer_name": computer_name},
                                                            "extra_facts": {"yolo": "\u0000fomo",
                                                                            "un": None}},
                                       "last_seen_report_found": True,
                                       "reports": [{"start_time": "2018-01-01 00:00:00 +0000",
                                                    "end_time": "2018-01-01 00:01:00 +0000",
                                                    "basename": "report2018",
                                                    "run_type": "auto",
                                                    "sha1sum": 40 * "0",
                                                    "events": [("2021-11-15T14:47:37Z",
                                                                {"name": "YoloApp",
                                                                 "display_name": "Yolo App",
                                                                 "version": "1.2.3",
                                                                 "status": 0,
                                                                 "type": "install"})]}]},
                                      HTTP_AUTHORIZATION="MunkiEnrolledMachine {}".format(enrolled_machine.token))
        self.assertEqual(response.status_code, 200)

        # check reference = serial number
        ms = MachineSnapshot.objects.current().get(serial_number=enrolled_machine.serial_number)
        ms2 = MachineSnapshot.objects.current().get(reference=enrolled_machine.serial_number)
        self.assertEqual(ms, ms2)

        # check computer name
        self.assertEqual(ms.system_info.computer_name, computer_name)

        # check extra facts
        # a null value is part of the JSON, it is stored and it is hashed
        self.assertEqual(ms.extra_facts, {"yolo": "fomo", "un": None})

        # check all events linked to machine
        for call_args in post_event.call_args_list:
            event = call_args.args[0]
            self.assertEqual(event.metadata.machine_serial_number, enrolled_machine.serial_number)

        # check last event is munki event without incident updates
        last_event = post_event.call_args.args[0]
        self.assertIsInstance(last_event, MunkiInstallEvent)
        self.assertEqual(len(last_event.metadata.incident_updates), 0)

        # check managed installs
        self.assertEqual(mi_qs.count(), 1)
        mi = mi_qs.first()
        self.assertEqual(mi.name, "YoloApp")
        self.assertEqual(mi.installed_version, "1.2.3")
        self.assertEqual(mi.installed_at, datetime(2021, 11, 15, 14, 47, 37))
        self.assertFalse(mi.reinstall)
        self.assertIsNone(mi.failed_at)
        self.assertIsNone(mi.failed_version)

        # post job with OK install, 1 hour later, but last seen report not found
        response = self._post_as_json(reverse("munki_public:post_job"),
                                      {"machine_snapshot": {"serial_number": enrolled_machine.serial_number,
                                                            "system_info": {"computer_name": computer_name},
                                                            "extra_facts": {"yolo": "\u0000fomo",
                                                                            "un": None}},
                                       "last_seen_report_found": False,
                                       "reports": [{"start_time": "2018-01-01 00:00:00 +0000",
                                                    "end_time": "2018-01-01 00:01:00 +0000",
                                                    "basename": "report2018",
                                                    "run_type": "auto",
                                                    "sha1sum": 40 * "0",
                                                    "events": [("2021-11-15T15:47:37Z",
                                                                {"name": "YoloApp",
                                                                 "display_name": "Yolo App",
                                                                 "version": "1.2.3",
                                                                 "status": 0,
                                                                 "type": "install"})]}]},
                                      HTTP_AUTHORIZATION="MunkiEnrolledMachine {}".format(enrolled_machine.token))
        self.assertEqual(response.status_code, 200)

        # check managed installs
        self.assertEqual(mi_qs.count(), 1)
        mi = mi_qs.first()
        self.assertEqual(mi.name, "YoloApp")
        self.assertEqual(mi.installed_version, "1.2.3")
        self.assertEqual(mi.installed_at, datetime(2021, 11, 15, 15, 47, 37))  # new install 1 hour later
        self.assertFalse(mi.reinstall)  # no reinstall, even if same PkgInfo, because last seen report found false
        self.assertIsNone(mi.failed_at)
        self.assertIsNone(mi.failed_version)

    @patch("zentral.core.queues.backends.kombu.EventQueues.post_event")
    def test_post_job_install_events_link_configuration(self, post_event):
        enrolled_machine = make_enrolled_machine(enrollment=self.enrollment)
        # the machine sends the reports: it must not choose the configuration of its events
        client_configuration = {"pk": self.configuration.pk + 1, "name": "yolo"}
        response = self._post_as_json(reverse("munki_public:post_job"),
                                      {"machine_snapshot": {"serial_number": enrolled_machine.serial_number,
                                                            "system_info": {"computer_name": "yolo"}},
                                       "last_seen_report_found": True,
                                       "reports": [{"start_time": "2018-01-01 00:00:00 +0000",
                                                    "end_time": "2018-01-01 00:01:00 +0000",
                                                    "basename": "report2018",
                                                    "run_type": "auto",
                                                    "sha1sum": 40 * "0",
                                                    "configuration": client_configuration,
                                                    "events": [("2021-11-15T14:47:37Z",
                                                                {"name": "YoloApp",
                                                                 "display_name": "Yolo App",
                                                                 "version": "1.2.3",
                                                                 "status": 0,
                                                                 "configuration": client_configuration,
                                                                 "type": "install"})]}]},
                                      HTTP_AUTHORIZATION="MunkiEnrolledMachine {}".format(enrolled_machine.token))
        self.assertEqual(response.status_code, 200)
        event, = [c.args[0] for c in post_event.call_args_list if isinstance(c.args[0], MunkiInstallEvent)]
        self.assertEqual(event.payload["configuration"],
                         {"pk": self.configuration.pk, "name": self.configuration.name})
        self.assertEqual(event.metadata.serialize()["objects"],
                         {"munki_configuration": [str(self.configuration.pk)],
                          "munki_pkginfo": ["YoloApp|1.2.3"],
                          "munki_pkginfo_name": ["YoloApp"]})

    @patch("zentral.core.queues.backends.kombu.EventQueues.post_event")
    def test_post_job_script_check_results(self, post_event):
        enrolled_machine = make_enrolled_machine(enrollment=self.enrollment)
        sc = force_script_check()
        start_dt = naive_utcnow()
        machine_status_qs = MachineStatus.objects.filter(serial_number=enrolled_machine.serial_number)
        # no MachineStatus yet
        self.assertEqual(machine_status_qs.count(), 0)

        # post job with 1 script check result
        with self.captureOnCommitCallbacks(execute=True) as callbacks:
            response = self._post_as_json(reverse("munki_public:post_job"),
                                          {"machine_snapshot": {"serial_number": enrolled_machine.serial_number,
                                                                "system_info": {
                                                                    "computer_name": get_random_string(12)}},
                                           "reports": [],
                                           "script_check_results": [{
                                               "pk": sc.pk,
                                               "version": sc.compliance_check.version,
                                               "status": 0,
                                               "time": 0.1
                                            }]},
                                          HTTP_AUTHORIZATION="MunkiEnrolledMachine {}".format(enrolled_machine.token))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(callbacks), 1)

        # check all events
        status_updated_event = None
        for call_args in post_event.call_args_list:
            event = call_args.args[0]
            if isinstance(event, MunkiScriptCheckStatusUpdated):
                status_updated_event = event
            # all events linked to the machine
            self.assertEqual(event.metadata.machine_serial_number, enrolled_machine.serial_number)

        # check MunkiScriptCheckStatusUpdated event
        self.assertEqual(
            status_updated_event.payload,
            {"pk": sc.compliance_check.pk,
             "model": "MunkiScriptCheck",
             "name": sc.compliance_check.name,
             "description": "",
             "version": 1,
             "munki_script_check": {"pk": sc.pk},
             "configuration": {"pk": self.configuration.pk, "name": self.configuration.name},
             "status": "OK"}
        )
        status_updated_event_metadata = status_updated_event.metadata.serialize()
        self.assertEqual(
            status_updated_event_metadata["objects"],
            {"compliance_check": [str(sc.compliance_check.pk)],
             "munki_script_check": [str(sc.pk)],
             "munki_configuration": [str(self.configuration.pk)]}
        )

        # check MunkiState
        munki_state = MunkiState.objects.get(machine_serial_number=enrolled_machine.serial_number)
        self.assertTrue(munki_state.last_script_checks_run > start_dt)

        # check MachineStatus
        self.assertEqual(machine_status_qs.count(), 1)
        machine_status = machine_status_qs.first()
        self.assertEqual(machine_status.status, 0)
        self.assertEqual(machine_status.compliance_check, sc.compliance_check)

    # legacy public endpoints

    def test_legacy_public_urls_are_disabled_on_tests(self):
        routes = ['enroll', 'job_details', 'post_job']
        for route in routes:
            with self.assertRaises(NoReverseMatch):
                reverse(f"munki_public_legacy:{route}")
            self.assertIsNotNone(reverse(f"munki_public:{route}"))

    def test_mount_legacy_public_endpoints_flag_is_working(self):
        url_prefix = "/public"
        routes = ['enroll', 'job_details', 'post_job']
        munki_conf = settings._collection["apps"]._collection["zentral.contrib.munki"]
        munki_conf._collection["mount_legacy_public_endpoints"] = True
        urlpatterns_w_legacy = tuple(build_urlpatterns_for_zentral_apps())
        munki_conf._collection["mount_legacy_public_endpoints"] = False
        urlpatterns_wo_legacy = tuple(build_urlpatterns_for_zentral_apps())
        for route in routes:
            self.assertEqual(
                reverse(f"munki_public:{route}", urlconf=urlpatterns_w_legacy),
                url_prefix + reverse(f"munki_public_legacy:{route}", urlconf=urlpatterns_w_legacy)
            )
            with self.assertRaises(NoReverseMatch):
                reverse(f"munki_public_legacy:{route}", urlconf=urlpatterns_wo_legacy)

    def test_post_job_force_full_sync(self):
        enrolled_machine = make_enrolled_machine(enrollment=self.enrollment)
        munki_state = MunkiState.objects.create(machine_serial_number=enrolled_machine.serial_number,
                                                force_full_sync_at=naive_utcnow())
        response = self._post_as_json(reverse("munki_public:post_job"),
                                      {"machine_snapshot": {"serial_number": enrolled_machine.serial_number,
                                                            "system_info": {"computer_name": get_random_string(12)}},
                                       "last_seen_report_found": True,
                                       "reports": [],
                                       "managed_installs": {},
                                       "script_check_results": []},
                                      HTTP_AUTHORIZATION="MunkiEnrolledMachine {}".format(enrolled_machine.token))
        self.assertEqual(response.status_code, 200)
        munki_state.refresh_from_db()
        self.assertIsNone(munki_state.force_full_sync_at)

    @patch("zentral.contrib.munki.public_views.post_machine_snapshot_raw_event")
    @patch("zentral.core.queues.backends.kombu.EventQueues.post_event")
    def test_post_job_mixed_timezone_reports(self, post_event, post_machine_snapshot_raw_event):
        enrolled_machine = make_enrolled_machine(enrollment=self.enrollment)
        response = self._post_as_json(
            reverse("munki_public:post_job"),
            {"machine_snapshot": {"serial_number": enrolled_machine.serial_number,
                                  "system_info": {"computer_name": get_random_string(12)}},
             "last_seen_report_found": True,
             "reports": [
                 {"start_time": "2026-01-01 00:00:00 +0000",
                  "end_time": "2026-01-01 00:01:00 +0000",
                  "basename": "report2026a",
                  "run_type": "auto",
                  "sha1sum": 40 * "0",
                  "events": []},
                 {"start_time": "2026-01-02 00:00:00",
                  "end_time": "2026-01-02 00:01:00",
                  "basename": "report2026b",
                  "run_type": "auto",
                  "sha1sum": 40 * "1",
                  "events": []},
             ]},
            HTTP_AUTHORIZATION=f"MunkiEnrolledMachine {enrolled_machine.token}"
        )
        self.assertEqual(response.status_code, 200)
        munki_state = MunkiState.objects.get(machine_serial_number=enrolled_machine.serial_number)
        self.assertEqual(munki_state.start_time, datetime(2026, 1, 2, 0, 0, 0))
        self.assertEqual(munki_state.end_time, datetime(2026, 1, 2, 0, 1, 0))
        # the postflight is the only writer of last_postflight_at; start/end_time come from the report,
        # this one is the server's own receipt time
        self.assertIsNotNone(munki_state.last_postflight_at)
        self.assertIsNone(munki_state.last_preflight_at)
