import base64
import datetime
import plistlib
import uuid
from unittest.mock import Mock, patch

from django.test import TestCase, override_settings
from django.urls import reverse
from django.utils import timezone
from django.utils.crypto import get_random_string

from zentral.contrib.inventory.models import MetaBusinessUnit
from zentral.contrib.mdm.crypto import verify_signed_payload
from zentral.contrib.mdm.events import DEPEnrollmentRequestEvent
from zentral.contrib.mdm.models import DEPEnrollmentSession
from zentral.contrib.mdm.public_views.dep import DEP_ENROLLMENT_SESSION_KEY, dep_web_enroll_callback

from .utils import (
    force_dep_enrollment,
    force_dep_enrollment_custom_view,
    force_dep_enrollment_session,
    force_realm_user,
    force_software_update,
)


@patch("zentral.core.queues.backends.kombu.EventQueues.post_event")
@patch("zentral.contrib.mdm.public_views.dep.verify_iphone_ca_signed_payload")
class MDMDEPEnrollmentPublicViewsTestCase(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.mbu = MetaBusinessUnit.objects.create(name=get_random_string(12))
        cls.mbu.create_enrollment_business_unit()

    def assertAbort(self, post_event, reason, **kwargs):
        last_event = post_event.call_args.args[0]
        self.assertIsInstance(last_event, DEPEnrollmentRequestEvent)
        self.assertEqual(last_event.payload["status"], "failure")
        self.assertEqual(last_event.payload["reason"], reason)
        for k, v in kwargs.items():
            if k == "serial_number":
                self.assertEqual(last_event.metadata.machine_serial_number, v)
            else:
                self.assertEqual(last_event.payload.get(k), v)

    def assertSuccess(self, post_event, **kwargs):
        last_event = post_event.call_args.args[0]
        self.assertIsInstance(last_event, DEPEnrollmentRequestEvent)
        self.assertEqual(last_event.payload["status"], "success")
        for k, v in kwargs.items():
            self.assertEqual(last_event.payload.get(k), v)

    # dep_enroll

    def test_dep_enroll_invalid_secret(self, vicsp, post_event):
        vicsp.side_effect = lambda d: d
        enrollment = force_dep_enrollment(self.mbu)
        response = self.client.post(reverse("mdm_public:dep_enroll", args=(enrollment.enrollment_secret.secret[:-1],)),
                                    data=plistlib.dumps({"PRODUCT": "Macmini9,1",
                                                         "SERIAL": get_random_string(10),
                                                         "UDID": str(uuid.uuid4()).upper()}),
                                    content_type="application/octet-stream")
        self.assertEqual(response.status_code, 400)
        self.assertAbort(post_event, "secret verification failed: 'unknown secret'")

    @override_settings(DATA_UPLOAD_MAX_MEMORY_SIZE=1024)
    def test_dep_enroll_body_too_large(self, vicsp, post_event):
        enrollment = force_dep_enrollment(self.mbu)
        response = self.client.post(reverse("mdm_public:dep_enroll", args=(enrollment.enrollment_secret.secret,)),
                                    data=b"a" * 1025,
                                    content_type="application/octet-stream")
        self.assertEqual(response.status_code, 400)
        vicsp.assert_not_called()
        post_event.assert_not_called()

    def test_dep_enroll_invalid_payload_signature(self, vicsp, post_event):
        vicsp.side_effect = ValueError
        enrollment = force_dep_enrollment(self.mbu)
        response = self.client.post(reverse("mdm_public:dep_enroll", args=(enrollment.enrollment_secret.secret,)),
                                    data=plistlib.dumps({"PRODUCT": "Macmini9,1",
                                                         "SERIAL": get_random_string(10),
                                                         "UDID": str(uuid.uuid4()).upper()}),
                                    content_type="application/octet-stream")
        self.assertEqual(response.status_code, 400)
        self.assertAbort(post_event, "could not verify payload signer certificate")

    def test_dep_enroll_realm(self, vicsp, post_event):
        vicsp.side_effect = lambda d: d
        session, _, _ = force_dep_enrollment_session(self.mbu, realm_user=True)
        enrollment = session.dep_enrollment
        response = self.client.post(reverse("mdm_public:dep_enroll", args=(enrollment.enrollment_secret.secret,)),
                                    data=plistlib.dumps({"PRODUCT": "Macmini9,1",
                                                         "SERIAL": get_random_string(10),
                                                         "UDID": str(uuid.uuid4()).upper()}),
                                    content_type="application/octet-stream")
        self.assertEqual(response.status_code, 400)
        self.assertAbort(post_event, "this DEP enrollment requires an authenticated realm user")

    def test_dep_enroll_blocked(self, vicsp, post_event):
        vicsp.side_effect = lambda d: d
        session, _, _ = force_dep_enrollment_session(self.mbu, completed=True)
        session.enrolled_device.block()
        enrollment = session.dep_enrollment
        response = self.client.post(reverse("mdm_public:dep_enroll", args=(enrollment.enrollment_secret.secret,)),
                                    data=plistlib.dumps({"PRODUCT": "Macmini9,1",
                                                         "SERIAL": session.enrolled_device.serial_number,
                                                         "UDID": session.enrolled_device.udid}),
                                    content_type="application/octet-stream")
        self.assertEqual(response.status_code, 400)
        self.assertAbort(post_event, "Device blocked")

    def test_dep_enroll_ios_update_required(self, vicsp, post_event):
        vicsp.side_effect = lambda d: d
        session, _, _ = force_dep_enrollment_session(self.mbu, completed=True)
        enrollment = session.dep_enrollment
        enrollment.ios_min_version = "17.1 (b)"
        enrollment.save()
        response = self.client.post(reverse("mdm_public:dep_enroll", args=(enrollment.enrollment_secret.secret,)),
                                    data=plistlib.dumps({"PRODUCT": "iPhone14,5",
                                                         "SERIAL": session.enrolled_device.serial_number,
                                                         "UDID": session.enrolled_device.udid,
                                                         "MDM_CAN_REQUEST_SOFTWARE_UPDATE": True,
                                                         "OS_VERSION": "17.0 (a)"}),
                                    content_type="application/octet-stream")
        self.assertEqual(response.status_code, 403)
        self.assertEqual(
            response.json(),
            {'code': 'com.apple.softwareupdate.required', 'details': {'OSVersion': '17.1 (b)'}}
        )
        last_event = post_event.call_args.args[0]
        self.assertIsInstance(last_event, DEPEnrollmentRequestEvent)
        self.assertEqual(last_event.payload["status"], "warning")
        self.assertEqual(last_event.payload["reason"], "OS update to version 17.1 (b) required")

    def test_dep_enroll_min_macos_update_required(self, vicsp, post_event):
        vicsp.side_effect = lambda d: d
        session, _, _ = force_dep_enrollment_session(self.mbu, completed=True)
        enrollment = session.dep_enrollment
        enrollment.macos_min_version = "14.1"
        enrollment.save()
        response = self.client.post(reverse("mdm_public:dep_enroll", args=(enrollment.enrollment_secret.secret,)),
                                    data=plistlib.dumps({"PRODUCT": "Macmini9,1",
                                                         "SERIAL": session.enrolled_device.serial_number,
                                                         "UDID": session.enrolled_device.udid,
                                                         "MDM_CAN_REQUEST_SOFTWARE_UPDATE": True,
                                                         "OS_VERSION": "14.0 (a)"}),
                                    content_type="application/octet-stream")
        self.assertEqual(response.status_code, 403)
        self.assertEqual(
            response.json(),
            {'code': 'com.apple.softwareupdate.required', 'details': {'OSVersion': '14.1'}}
        )
        last_event = post_event.call_args.args[0]
        self.assertIsInstance(last_event, DEPEnrollmentRequestEvent)
        self.assertEqual(last_event.payload["status"], "warning")
        self.assertEqual(last_event.payload["reason"], "OS update to version 14.1 required")

    def test_dep_enroll_max_macos_update_required(self, vicsp, post_event):
        vicsp.side_effect = lambda d: d
        session, _, _ = force_dep_enrollment_session(self.mbu, completed=True)
        force_software_update(
            device_id="J413AP",
            version="14.3.0",
            build="23D56",
            posting_date=datetime.date(2024, 1, 22),
            expiration_date=datetime.date(3000, 1, 2)
        )
        enrollment = session.dep_enrollment
        enrollment.macos_min_version = "14.1"
        enrollment.macos_max_version = "15"
        enrollment.save()
        response = self.client.post(reverse("mdm_public:dep_enroll", args=(enrollment.enrollment_secret.secret,)),
                                    data=plistlib.dumps({"PRODUCT": "Macmini9,1",
                                                         "SERIAL": session.enrolled_device.serial_number,
                                                         "UDID": session.enrolled_device.udid,
                                                         "MDM_CAN_REQUEST_SOFTWARE_UPDATE": True,
                                                         "OS_VERSION": "14.0",
                                                         "VERSION": "23A344",
                                                         "SOFTWARE_UPDATE_DEVICE_ID": "J413AP"}),
                                    content_type="application/octet-stream")
        self.assertEqual(response.status_code, 403)
        self.assertEqual(
            response.json(),
            {'code': 'com.apple.softwareupdate.required', 'details': {'OSVersion': '14.3',
                                                                      'BuildVersion': '23D56'}}
        )
        last_event = post_event.call_args.args[0]
        self.assertIsInstance(last_event, DEPEnrollmentRequestEvent)
        self.assertEqual(last_event.payload["status"], "warning")
        self.assertEqual(last_event.payload["reason"], "OS update to version 14.3 required")

    def test_dep_enroll_max_macos_update_required_below_max(self, vicsp, post_event):
        vicsp.side_effect = lambda d: d
        session, _, _ = force_dep_enrollment_session(self.mbu, completed=True)
        force_software_update(
            device_id="J413AP",
            version="14.7.0",
            build="23H124",
            posting_date=datetime.date(2024, 9, 16),
            expiration_date=datetime.date(3000, 1, 2)
        )
        force_software_update(
            device_id="J413AP",
            version="15.0.0",
            build="24A335",
            posting_date=datetime.date(2024, 9, 16),
            expiration_date=datetime.date(3000, 1, 2)
        )
        enrollment = session.dep_enrollment
        enrollment.macos_max_version = "15"
        enrollment.save()
        response = self.client.post(reverse("mdm_public:dep_enroll", args=(enrollment.enrollment_secret.secret,)),
                                    data=plistlib.dumps({"PRODUCT": "Macmini9,1",
                                                         "SERIAL": session.enrolled_device.serial_number,
                                                         "UDID": session.enrolled_device.udid,
                                                         "MDM_CAN_REQUEST_SOFTWARE_UPDATE": True,
                                                         "OS_VERSION": "14.6.1",
                                                         "VERSION": "23G93",
                                                         "SOFTWARE_UPDATE_DEVICE_ID": "J413AP"}),
                                    content_type="application/octet-stream")
        self.assertEqual(response.status_code, 403)
        self.assertEqual(
            response.json(),
            {'code': 'com.apple.softwareupdate.required', 'details': {'OSVersion': '14.7',
                                                                      'BuildVersion': '23H124'}}
        )
        last_event = post_event.call_args.args[0]
        self.assertIsInstance(last_event, DEPEnrollmentRequestEvent)
        self.assertEqual(last_event.payload["status"], "warning")
        self.assertEqual(last_event.payload["reason"], "OS update to version 14.7 required")

    def test_dep_enroll_max_macos_no_update_required(self, vicsp, post_event):
        vicsp.side_effect = lambda d: d
        session, _, _ = force_dep_enrollment_session(self.mbu, completed=True)
        force_software_update(
            device_id="J413AP",
            version="14.4.0",
            build="23E214",
            posting_date=datetime.date(2024, 3, 7),
            expiration_date=datetime.date(3000, 1, 2)
        )
        enrollment = session.dep_enrollment
        enrollment.macos_min_version = "14.3.1"
        enrollment.macos_max_version = "15"
        enrollment.save()
        response = self.client.post(reverse("mdm_public:dep_enroll", args=(enrollment.enrollment_secret.secret,)),
                                    data=plistlib.dumps({"PRODUCT": "Macmini9,1",
                                                         "SERIAL": session.enrolled_device.serial_number,
                                                         "UDID": session.enrolled_device.udid,
                                                         "MDM_CAN_REQUEST_SOFTWARE_UPDATE": True,
                                                         "OS_VERSION": "14.4",
                                                         "VERSION": "23A214",
                                                         "SOFTWARE_UPDATE_DEVICE_ID": "J413AP"}),
                                    content_type="application/octet-stream")
        self.assertEqual(response.status_code, 200)
        self.assertSuccess(post_event)
        _, data = verify_signed_payload(response.content)
        payload = plistlib.loads(data)
        self.assertEqual(payload["PayloadIdentifier"], "zentral.mdm")

    def test_dep_enroll_max_ios_update_required_min_fallback(self, vicsp, post_event):
        vicsp.side_effect = lambda d: d
        session, _, _ = force_dep_enrollment_session(self.mbu, completed=True)
        enrollment = session.dep_enrollment
        enrollment.ios_min_version = "17.3"
        enrollment.ios_max_version = "18"
        enrollment.save()
        force_software_update(
            device_id="iPad11,7",  # match
            version="17.4.0",
            build="23E52",
            posting_date=datetime.date(2500, 1, 2),  # Not available
            expiration_date=datetime.date(3000, 1, 2)
        )
        response = self.client.post(reverse("mdm_public:dep_enroll", args=(enrollment.enrollment_secret.secret,)),
                                    data=plistlib.dumps({"PRODUCT": "iPad11,7",
                                                         "SERIAL": session.enrolled_device.serial_number,
                                                         "UDID": session.enrolled_device.udid,
                                                         "MDM_CAN_REQUEST_SOFTWARE_UPDATE": True,
                                                         "OS_VERSION": "17.2.1",
                                                         "VERSION": "21C66",
                                                         "SOFTWARE_UPDATE_DEVICE_ID": "iPad11,7"}),
                                    content_type="application/octet-stream")
        self.assertEqual(response.status_code, 403)
        self.assertEqual(
            response.json(),
            {'code': 'com.apple.softwareupdate.required', 'details': {'OSVersion': '17.3'}},
        )
        last_event = post_event.call_args.args[0]
        self.assertIsInstance(last_event, DEPEnrollmentRequestEvent)
        self.assertEqual(last_event.payload["status"], "warning")
        self.assertEqual(last_event.payload["reason"], "OS update to version 17.3 required")

    def test_dep_enroll_no_macos_min_version(self, vicsp, post_event):
        vicsp.side_effect = lambda d: d
        enrollment = force_dep_enrollment(self.mbu)
        response = self.client.post(reverse("mdm_public:dep_enroll", args=(enrollment.enrollment_secret.secret,)),
                                    data=plistlib.dumps({"PRODUCT": "Macmini9,1",
                                                         "SERIAL": get_random_string(10),
                                                         "UDID": str(uuid.uuid4()).upper()}),
                                    content_type="application/octet-stream")
        self.assertEqual(response.status_code, 200)
        session = DEPEnrollmentSession.objects.get(dep_enrollment=enrollment)
        self.assertSuccess(
            post_event,
            enrollment_session={"pk": session.pk, "type": "dep", "status": "STARTED"},
            dep_enrollment={"pk": enrollment.pk, "name": enrollment.name, "uuid": str(enrollment.uuid)},
        )
        _, data = verify_signed_payload(response.content)
        payload = plistlib.loads(data)
        self.assertEqual(payload["PayloadIdentifier"], "zentral.mdm")

    def test_dep_enroll_macos_min_version_ok(self, vicsp, post_event):
        vicsp.side_effect = lambda d: d
        enrollment = force_dep_enrollment(self.mbu)
        enrollment.macos_min_version = "14.0"
        enrollment.save()
        response = self.client.post(reverse("mdm_public:dep_enroll", args=(enrollment.enrollment_secret.secret,)),
                                    data=plistlib.dumps({"PRODUCT": "Macmini9,1",
                                                         "SERIAL": get_random_string(10),
                                                         "UDID": str(uuid.uuid4()).upper(),
                                                         "MDM_CAN_REQUEST_SOFTWARE_UPDATE": True,
                                                         "OS_VERSION": "14.1"}),
                                    content_type="application/octet-stream")
        self.assertEqual(response.status_code, 200)
        self.assertSuccess(post_event)
        _, data = verify_signed_payload(response.content)
        payload = plistlib.loads(data)
        self.assertEqual(payload["PayloadIdentifier"], "zentral.mdm")

    def test_dep_enroll_min_os_version_unknown_product(self, vicsp, post_event):
        vicsp.side_effect = lambda d: d
        enrollment = force_dep_enrollment(self.mbu)
        enrollment.macos_min_version = "14.2"
        enrollment.save()
        response = self.client.post(reverse("mdm_public:dep_enroll", args=(enrollment.enrollment_secret.secret,)),
                                    data=plistlib.dumps({"PRODUCT": "Yolo9,1",
                                                         "SERIAL": get_random_string(10),
                                                         "UDID": str(uuid.uuid4()).upper(),
                                                         "MDM_CAN_REQUEST_SOFTWARE_UPDATE": True,
                                                         "OS_VERSION": "14.1"}),
                                    content_type="application/octet-stream")
        self.assertEqual(response.status_code, 200)
        self.assertSuccess(post_event)
        _, data = verify_signed_payload(response.content)
        payload = plistlib.loads(data)
        self.assertEqual(payload["PayloadIdentifier"], "zentral.mdm")

    def test_dep_enroll_unknown_product_scep_fallback(self, vicsp, post_event):
        vicsp.side_effect = lambda d: d
        enrollment = force_dep_enrollment(self.mbu, acme_issuer=True)
        response = self.client.post(reverse("mdm_public:dep_enroll", args=(enrollment.enrollment_secret.secret,)),
                                    data=plistlib.dumps({"PRODUCT": "Yolo9,1",
                                                         "SERIAL": get_random_string(10),
                                                         "UDID": str(uuid.uuid4()).upper(),
                                                         "MDM_CAN_REQUEST_SOFTWARE_UPDATE": True,
                                                         "OS_VERSION": "14.1"}),
                                    content_type="application/octet-stream")
        self.assertEqual(response.status_code, 200)
        self.assertSuccess(post_event)
        _, data = verify_signed_payload(response.content)
        payload = plistlib.loads(data)
        self.assertEqual(payload["PayloadIdentifier"], "zentral.mdm")
        self.assertFalse(any(p["PayloadType"] == "com.apple.security.acme" for p in payload["PayloadContent"]))
        self.assertTrue(any(p["PayloadType"] == "com.apple.security.scep" for p in payload["PayloadContent"]))

    def test_dep_enroll_version_too_old_scep_fallback(self, vicsp, post_event):
        vicsp.side_effect = lambda d: d
        enrollment = force_dep_enrollment(self.mbu, acme_issuer=True)
        response = self.client.post(reverse("mdm_public:dep_enroll", args=(enrollment.enrollment_secret.secret,)),
                                    data=plistlib.dumps({"PRODUCT": "Macmini9,1",
                                                         "SERIAL": get_random_string(10),
                                                         "UDID": str(uuid.uuid4()).upper(),
                                                         "MDM_CAN_REQUEST_SOFTWARE_UPDATE": True,
                                                         "OS_VERSION": "13.0"}),
                                    content_type="application/octet-stream")
        self.assertEqual(response.status_code, 200)
        self.assertSuccess(post_event)
        _, data = verify_signed_payload(response.content)
        payload = plistlib.loads(data)
        self.assertEqual(payload["PayloadIdentifier"], "zentral.mdm")
        self.assertFalse(any(p["PayloadType"] == "com.apple.security.acme" for p in payload["PayloadContent"]))
        self.assertTrue(any(p["PayloadType"] == "com.apple.security.scep" for p in payload["PayloadContent"]))

    @patch("requests.Session.get")
    def test_dep_enroll_acme(self, requests_get, vicsp, post_event):
        response = Mock()
        response.content.decode.return_value = "challenge password is: <B> 1000000000000002 </B>"
        requests_get.return_value = response
        vicsp.side_effect = lambda d: d
        enrollment = force_dep_enrollment(self.mbu, acme_issuer=True)
        response = self.client.post(reverse("mdm_public:dep_enroll", args=(enrollment.enrollment_secret.secret,)),
                                    data=plistlib.dumps({"PRODUCT": "Macmini9,1",
                                                         "SERIAL": get_random_string(10),
                                                         "UDID": str(uuid.uuid4()).upper(),
                                                         "MDM_CAN_REQUEST_SOFTWARE_UPDATE": True,
                                                         "OS_VERSION": "13.1"}),
                                    content_type="application/octet-stream")
        self.assertEqual(response.status_code, 200)
        self.assertSuccess(post_event)
        _, data = verify_signed_payload(response.content)
        payload = plistlib.loads(data)
        self.assertEqual(payload["PayloadIdentifier"], "zentral.mdm")
        self.assertTrue(any(p["PayloadType"] == "com.apple.security.acme" for p in payload["PayloadContent"]))
        self.assertFalse(any(p["PayloadType"] == "com.apple.security.scep" for p in payload["PayloadContent"]))

    # dep_web_enroll

    def test_dep_web_enroll_custom_view_without_session(self, vicsp, post_event):
        enrollment = force_dep_enrollment(self.mbu)
        response = self.client.get(reverse("mdm_public:dep_web_enroll_custom_view",
                                           args=(enrollment.enrollment_secret.secret, uuid.uuid4())))
        self.assertEqual(response.status_code, 404)

    def test_dep_web_enroll_profile_without_session(self, vicsp, post_event):
        enrollment = force_dep_enrollment(self.mbu)
        response = self.client.get(reverse("mdm_public:dep_web_enroll_profile",
                                           args=(enrollment.enrollment_secret.secret,)))
        self.assertEqual(response.status_code, 404)

    def test_dep_web_enroll_missing_header(self, vicsp, post_event):
        vicsp.side_effect = lambda d: d
        session, _, _ = force_dep_enrollment_session(self.mbu, realm_user=True)
        enrollment = session.dep_enrollment
        response = self.client.get(reverse("mdm_public:dep_web_enroll", args=(enrollment.enrollment_secret.secret,)))
        self.assertEqual(response.status_code, 400)
        self.assertTemplateUsed(response, "mdm/dep_missing_device_info.html")
        self.assertContains(response, "Missing Device Information", status_code=400)
        self.assertContains(response, "Restart the enrollment, or contact your IT support.", status_code=400)
        last_event = post_event.call_args.args[0]
        self.assertIsInstance(last_event, DEPEnrollmentRequestEvent)
        self.assertEqual(last_event.payload["status"], "failure")
        self.assertEqual(last_event.payload["reason"], "Missing x-apple-aspen-deviceinfo header")

    def test_dep_web_enroll_no_realm(self, vicsp, post_event):
        vicsp.side_effect = lambda d: d
        enrollment = force_dep_enrollment(self.mbu)
        response = self.client.get(reverse("mdm_public:dep_web_enroll", args=(enrollment.enrollment_secret.secret,)),
                                   HTTP_X_APPLE_ASPEN_DEVICEINFO=base64.b64encode(
                                       plistlib.dumps({
                                           "PRODUCT": "Macmini9,1",
                                           "SERIAL": get_random_string(10),
                                           "UDID": str(uuid.uuid4()).upper()
                                       })
                                    ).decode("ascii"))
        self.assertEqual(response.status_code, 400)
        self.assertAbort(post_event, "this DEP enrollment has no realm")

    def test_dep_web_enroll_blocked(self, vicsp, post_event):
        vicsp.side_effect = lambda d: d
        session, _, _ = force_dep_enrollment_session(self.mbu, realm_user=True, completed=True)
        enrollment = session.dep_enrollment
        enrolled_device = session.enrolled_device
        enrolled_device.block()
        response = self.client.get(reverse("mdm_public:dep_web_enroll", args=(enrollment.enrollment_secret.secret,)),
                                   HTTP_X_APPLE_ASPEN_DEVICEINFO=base64.b64encode(
                                       plistlib.dumps({
                                           "PRODUCT": "Macmini9,1",
                                           "SERIAL": enrolled_device.serial_number,
                                           "UDID": enrolled_device.udid,
                                       })
                                    ).decode("ascii"))
        self.assertEqual(response.status_code, 400)
        self.assertAbort(post_event, "Device blocked")

    def test_dep_web_enroll_ios_update_required(self, vicsp, post_event):
        vicsp.side_effect = lambda d: d
        session, _, _ = force_dep_enrollment_session(self.mbu, realm_user=True, completed=True)
        enrollment = session.dep_enrollment
        enrollment.ios_min_version = "17.1 (b)"
        enrollment.save()
        response = self.client.get(reverse("mdm_public:dep_web_enroll", args=(enrollment.enrollment_secret.secret,)),
                                   HTTP_X_APPLE_ASPEN_DEVICEINFO=base64.b64encode(
                                       plistlib.dumps({
                                           "PRODUCT": "iPhone14,5",
                                           "SERIAL": session.enrolled_device.serial_number,
                                           "UDID": session.enrolled_device.udid,
                                           "MDM_CAN_REQUEST_SOFTWARE_UPDATE": True,
                                           "OS_VERSION": "17.0 (a)"
                                        })
                                    ).decode("ascii"))
        self.assertEqual(response.status_code, 403)
        self.assertEqual(
            response.json(),
            {'code': 'com.apple.softwareupdate.required', 'details': {'OSVersion': '17.1 (b)'}}
        )
        last_event = post_event.call_args.args[0]
        self.assertIsInstance(last_event, DEPEnrollmentRequestEvent)
        self.assertEqual(last_event.payload["status"], "warning")
        self.assertEqual(last_event.payload["reason"], "OS update to version 17.1 (b) required")

    @patch("requests.Session.get")
    def test_dep_web_enroll_no_custom_views(self, requests_get, vicsp, post_event):
        response = Mock()
        response.content.decode.return_value = "challenge password is: <B> 1000000000000002 </B>"
        requests_get.return_value = response
        vicsp.side_effect = lambda d: d
        display_name = get_random_string(12)
        session, _, _ = force_dep_enrollment_session(
            self.mbu,
            realm_user=True,
            enrollment_display_name=display_name,
            acme_issuer=True
        )
        enrollment = session.dep_enrollment
        serial_number = get_random_string(10)
        udid = str(uuid.uuid4()).upper()
        payload = {"PRODUCT": "Macmini9,1", "SERIAL": serial_number, "UDID": udid, "OS_VERSION": "15.6.1"}
        # first  request redirects to realm auth
        response = self.client.get(reverse("mdm_public:dep_web_enroll", args=(enrollment.enrollment_secret.secret,)),
                                   HTTP_X_APPLE_ASPEN_DEVICEINFO=base64.b64encode(
                                       plistlib.dumps(payload)
                                    ).decode("ascii"))
        self.assertEqual(response.status_code, 302)
        realm = enrollment.realm
        ras = realm.realmauthenticationsession_set.first()
        self.assertEqual(response.url, f"/public/realms/{realm.pk}/ldap/{ras.pk}/login/")
        self.assertEqual(ras.callback, "zentral.contrib.mdm.public_views.dep.dep_web_enroll_callback")
        self.assertEqual(ras.callback_kwargs, {"dep_enrollment_pk": enrollment.pk,
                                               "serial_number": serial_number,
                                               "udid": udid,
                                               "payload": payload})
        # fake the realm auth
        _, ras.user = force_realm_user(realm)
        request = Mock()
        request.session = self.client.session
        url = dep_web_enroll_callback(request, ras, enrollment.pk, serial_number, udid, payload)
        request.session.save()
        # second request returns the MDM profile
        self.assertEqual(url, reverse("mdm_public:dep_web_enroll_profile",
                                      args=(enrollment.enrollment_secret.secret,)))
        response = self.client.get(url)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response["Content-Type"], "application/x-apple-aspen-config")
        _, profile_data = verify_signed_payload(response.content)
        profile = plistlib.loads(profile_data)
        self.assertEqual(profile["PayloadIdentifier"], "zentral.mdm")
        self.assertEqual(profile["PayloadOrganization"], display_name)
        self.assertTrue(any(p["PayloadType"] == "com.apple.security.acme" for p in profile["PayloadContent"]))
        self.assertFalse(any(p["PayloadType"] == "com.apple.security.scep" for p in profile["PayloadContent"]))

    def test_dep_web_enroll_custom_view_unknown_dep_enrollment_session(self, vicsp, post_event):
        vicsp.side_effect = lambda d: d
        display_name = get_random_string(12)
        session, _, _ = force_dep_enrollment_session(self.mbu, realm_user=True, enrollment_display_name=display_name)
        enrollment = session.dep_enrollment
        cv = force_dep_enrollment_custom_view(enrollment, 10, requires_authentication=True, extra="CV")
        serial_number = get_random_string(10)
        udid = str(uuid.uuid4()).upper()
        payload = {"PRODUCT": "Macmini9,1", "SERIAL": serial_number, "UDID": udid}
        # first  request redirects to realm auth
        response = self.client.get(reverse("mdm_public:dep_web_enroll", args=(enrollment.enrollment_secret.secret,)),
                                   HTTP_X_APPLE_ASPEN_DEVICEINFO=base64.b64encode(
                                       plistlib.dumps(payload)
                                    ).decode("ascii"))
        self.assertEqual(response.status_code, 302)
        realm = enrollment.realm
        ras = realm.realmauthenticationsession_set.first()
        self.assertEqual(response.url, f"/public/realms/{realm.pk}/ldap/{ras.pk}/login/")
        self.assertEqual(ras.callback, "zentral.contrib.mdm.public_views.dep.dep_web_enroll_callback")
        self.assertEqual(ras.callback_kwargs, {"dep_enrollment_pk": enrollment.pk,
                                               "serial_number": serial_number,
                                               "udid": udid,
                                               "payload": payload})
        # fake the realm auth, with bad session
        _, ras.user = force_realm_user(realm)
        request = Mock()
        request.session = self.client.session
        url = dep_web_enroll_callback(request, ras, enrollment.pk, serial_number, udid, payload)
        request.session[DEP_ENROLLMENT_SESSION_KEY] = 2**16  # not a match!!!
        request.session.save()
        # second request triggers the 'Unknown DEP enrollment session' error
        self.assertEqual(url, reverse("mdm_public:dep_web_enroll_custom_view",
                                      args=(enrollment.enrollment_secret.secret, cv.pk)))
        response = self.client.get(url)
        self.assertEqual(response.status_code, 302)
        # it redirects to the realm auth
        ras = realm.realmauthenticationsession_set.order_by("-created_at").first()
        self.assertEqual(response.url, f"/public/realms/{realm.pk}/ldap/{ras.pk}/login/")

    def _dep_web_enroll_with_deleted_realm_user(self, custom_view):
        session, _, _ = force_dep_enrollment_session(self.mbu, realm_user=True)
        enrollment = session.dep_enrollment
        if custom_view:
            force_dep_enrollment_custom_view(enrollment, 10, requires_authentication=True, extra="CV")
        serial_number = get_random_string(10)
        udid = str(uuid.uuid4()).upper()
        payload = {"PRODUCT": "Macmini9,1", "SERIAL": serial_number, "UDID": udid}
        self.client.get(reverse("mdm_public:dep_web_enroll", args=(enrollment.enrollment_secret.secret,)),
                        HTTP_X_APPLE_ASPEN_DEVICEINFO=base64.b64encode(plistlib.dumps(payload)).decode("ascii"))
        realm = enrollment.realm
        ras = realm.realmauthenticationsession_set.first()
        _, ras.user = force_realm_user(realm)
        request = Mock()
        request.session = self.client.session
        url = dep_web_enroll_callback(request, ras, enrollment.pk, serial_number, udid, payload)
        request.session.save()
        # the IdP deletes the realm user after the authentication
        ras.user.deleted_at = timezone.now()
        ras.user.save()
        return realm, ras.user, serial_number, url

    def test_dep_web_enroll_custom_view_deleted_realm_user(self, vicsp, post_event):
        vicsp.side_effect = lambda d: d
        realm, _, _, url = self._dep_web_enroll_with_deleted_realm_user(custom_view=True)
        with self.assertLogs("zentral.contrib.mdm.public_views.dep", level="WARNING"):
            response = self.client.get(url)
        # it redirects to the realm auth
        self.assertEqual(response.status_code, 302)
        ras = realm.realmauthenticationsession_set.order_by("-created_at").first()
        self.assertEqual(response.url, f"/public/realms/{realm.pk}/ldap/{ras.pk}/login/")
        self.assertNotIn(DEP_ENROLLMENT_SESSION_KEY, self.client.session)

    def test_dep_web_enroll_profile_deleted_realm_user(self, vicsp, post_event):
        vicsp.side_effect = lambda d: d
        _, realm_user, serial_number, url = self._dep_web_enroll_with_deleted_realm_user(custom_view=False)
        response = self.client.get(url)
        self.assertEqual(response.status_code, 400)
        self.assertAbort(post_event, "realm user deleted",
                         serial_number=serial_number,
                         realm_user={"pk": str(realm_user.pk), "username": realm_user.username})

    @patch("requests.Session.get")
    def test_dep_web_enroll_custom_views(self, requests_get, vicsp, post_event):
        response = Mock()
        response.content.decode.return_value = "challenge password is: <B> 1000000000000002 </B>"
        requests_get.return_value = response
        vicsp.side_effect = lambda d: d
        display_name = get_random_string(12)
        session, _, _ = force_dep_enrollment_session(
            self.mbu, realm_user=True, enrollment_display_name=display_name, acme_issuer=True
        )
        enrollment = session.dep_enrollment
        cv1 = force_dep_enrollment_custom_view(enrollment, 100, requires_authentication=False, extra="CV1")
        cv2 = force_dep_enrollment_custom_view(enrollment, 200, requires_authentication=False, extra="CV2")
        cv3 = force_dep_enrollment_custom_view(enrollment, 10, requires_authentication=True, extra="CV3")
        serial_number = get_random_string(10)
        udid = str(uuid.uuid4()).upper()
        payload = {"PRODUCT": "Macmini9,1", "SERIAL": serial_number, "UDID": udid, "OS_VERSION": "13.1"}
        # first request redirects to first custom view
        response = self.client.get(reverse("mdm_public:dep_web_enroll", args=(enrollment.enrollment_secret.secret,)),
                                   HTTP_X_APPLE_ASPEN_DEVICEINFO=base64.b64encode(
                                       plistlib.dumps(payload)
                                    ).decode("ascii"),
                                   follow=True)
        resolver_match = response.resolver_match
        self.assertEqual(resolver_match.view_name, "mdm_public:dep_web_enroll_custom_view")
        self.assertEqual(resolver_match.kwargs["pk"], cv1.pk)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.content.decode("utf-8"), f"{serial_number} NO REALM USER CV1")
        # second request redirects to second custom view
        response = self.client.post(reverse(resolver_match.view_name, kwargs=resolver_match.kwargs), follow=True)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.resolver_match.view_name, "mdm_public:dep_web_enroll_custom_view")
        self.assertEqual(response.resolver_match.kwargs["pk"], cv2.pk)
        self.assertEqual(response.content.decode("utf-8"), f"{serial_number} NO REALM USER CV2")
        # third request redirects to auth view
        resolver_match = response.resolver_match
        response = self.client.post(reverse(resolver_match.view_name, kwargs=resolver_match.kwargs))
        self.assertEqual(response.status_code, 302)
        realm = enrollment.realm
        ras = realm.realmauthenticationsession_set.first()
        self.assertEqual(response.url, f"/public/realms/{realm.pk}/ldap/{ras.pk}/login/")
        self.assertEqual(ras.callback, "zentral.contrib.mdm.public_views.dep.dep_web_enroll_callback")
        self.assertEqual(ras.callback_kwargs, {"dep_enrollment_pk": enrollment.pk,
                                               "serial_number": serial_number,
                                               "udid": udid,
                                               "payload": payload})
        # fake the realm auth
        _, ras.user = force_realm_user(realm)
        request = Mock()
        request.session = self.client.session
        url = dep_web_enroll_callback(request, ras, enrollment.pk, serial_number, udid, payload)
        request.session.save()
        # fourth request redirects to third custom view
        self.assertEqual(url, reverse("mdm_public:dep_web_enroll_custom_view",
                                      args=(enrollment.enrollment_secret.secret, cv3.pk)))
        response = self.client.get(url)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.resolver_match.view_name, "mdm_public:dep_web_enroll_custom_view")
        self.assertEqual(response.resolver_match.kwargs["pk"], cv3.pk)
        self.assertEqual(response.content.decode("utf-8"), f"{serial_number} {ras.user.username} CV3")
        # fith request redirects to MDM profile
        response = self.client.post(url, follow=True)
        self.assertEqual(response.status_code, 200)
        resolver_match = response.resolver_match
        self.assertEqual(resolver_match.view_name, "mdm_public:dep_web_enroll_profile")
        self.assertEqual(resolver_match.kwargs, {"dep_enrollment_secret": enrollment.enrollment_secret.secret})
        self.assertEqual(response["Content-Type"], "application/x-apple-aspen-config")
        _, profile_data = verify_signed_payload(response.content)
        profile = plistlib.loads(profile_data)
        self.assertEqual(profile["PayloadIdentifier"], "zentral.mdm")
        self.assertEqual(profile["PayloadOrganization"], display_name)
        cert_profile = profile["PayloadContent"][1]
        self.assertEqual(cert_profile["PayloadType"], "com.apple.security.acme")
        self.assertTrue(cert_profile["Attest"] is True)
        self.assertTrue(cert_profile["HardwareBound"] is True)
        self.assertEqual(cert_profile["ClientIdentifier"], "1000000000000002")
