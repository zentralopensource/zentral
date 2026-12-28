import uuid
from importlib import import_module

from django.db import connection
from django.test import TestCase
from django.utils.crypto import get_random_string

from tests.mdm.utils import force_dep_enrollment_session, force_push_certificate
from tests.zentral_test_utils.assertions.serialization_assertions import SerializeForEventAssertions
from zentral.contrib.inventory.models import MetaBusinessUnit
from zentral.contrib.mdm.models import EnrolledDevice
from zentral.utils.time import naive_utcnow


class TestMDMEnrolledDeviceModel(TestCase, SerializeForEventAssertions):

    def test_enrolled_device_get_secret_engine_kwargs(self):
        uid = uuid.uuid4()
        enrolled_device = EnrolledDevice.objects.create(
            udid=uid,
            serial_number="0123456789",
            push_certificate=force_push_certificate(),
        )
        self.assertEqual(
            {"field": "serial_number", "model": "mdm.enrolleddevice", "udid": uid},
            enrolled_device._get_secret_engine_kwargs("serial_number"),
        )

    def test_enrolled_device_get_secret_engine_kwargs_raise(self):
        enrolled_device = EnrolledDevice.objects.create(
            serial_number="0123456789",
            push_certificate=force_push_certificate(),
        )
        with self.assertRaises(ValueError) as e:
            enrolled_device._get_secret_engine_kwargs("serial_number")
        self.assertEqual(e.exception.args[0], "EnrolledDevice must have a UDID")

    def test_enrolled_device_set_bootstrap_token_none(self):
        enrolled_device = EnrolledDevice.objects.create(
            udid=uuid.uuid4(),
            serial_number=get_random_string(12),
            push_certificate=force_push_certificate(),
        )
        enrolled_device.set_bootstrap_token(None)
        self.assertIsNone(enrolled_device.bootstrap_token)
        self.assertIsNone(enrolled_device.get_bootstrap_token())

    def test_enrolled_device_set_unlock_token_none(self):
        enrolled_device = EnrolledDevice.objects.create(
            udid=uuid.uuid4(),
            serial_number=get_random_string(12),
            push_certificate=force_push_certificate(),
        )
        enrolled_device.set_unlock_token(None)
        self.assertIsNone(enrolled_device.unlock_token)
        self.assertIsNone(enrolled_device.get_unlock_token())

    def test_enrolled_device_set_filevault_escrow_key_none(self):
        enrolled_device = EnrolledDevice.objects.create(
            udid=uuid.uuid4(),
            serial_number=get_random_string(12),
            push_certificate=force_push_certificate(),
        )
        enrolled_device.set_filevault_escrow_key(None)
        self.assertIsNone(enrolled_device.filevault_escrow_key)
        self.assertIsNone(enrolled_device.get_filevault_escrow_key())

    def test_enrolled_device_set_filevault_prk_none(self):
        enrolled_device = EnrolledDevice.objects.create(
            udid=uuid.uuid4(),
            serial_number=get_random_string(12),
            push_certificate=force_push_certificate(),
        )
        enrolled_device.set_filevault_prk(None)
        self.assertIsNone(enrolled_device.filevault_prk)
        self.assertIsNone(enrolled_device.get_filevault_prk())

    def test_enrolled_device_set_recovery_password_none(self):
        enrolled_device = EnrolledDevice.objects.create(
            udid=uuid.uuid4(),
            serial_number=get_random_string(12),
            push_certificate=force_push_certificate(),
        )
        enrolled_device.set_recovery_password(None)
        self.assertIsNone(enrolled_device.recovery_password)
        self.assertIsNone(enrolled_device.get_recovery_password())

    def test_enrolled_device_set_pending_firmware_password_none(self):
        enrolled_device = EnrolledDevice.objects.create(
            udid=uuid.uuid4(),
            serial_number=get_random_string(12),
            push_certificate=force_push_certificate(),
        )
        enrolled_device.set_pending_firmware_password(None)
        self.assertIsNone(enrolled_device.recovery_password)
        self.assertIsNone(enrolled_device.pending_firmware_password_created_at)
        self.assertIsNone(enrolled_device.get_pending_firmware_password())

    def test_enrolled_device_rewrap_secrets(self):
        enrolled_device = EnrolledDevice.objects.create(
            udid=uuid.uuid4(),
            serial_number=get_random_string(12),
            push_certificate=force_push_certificate(),
        )
        bootstrap_token = get_random_string(12).encode("utf-8")
        enrolled_device.set_bootstrap_token(bootstrap_token)
        unlock_token = get_random_string(12).encode("utf-8")
        enrolled_device.set_unlock_token(unlock_token)
        filevault_escrow_key = get_random_string(12).encode("utf-8")
        enrolled_device.set_filevault_escrow_key(filevault_escrow_key)
        filevault_prk = get_random_string(12)
        enrolled_device.set_filevault_prk(filevault_prk)
        recovery_password = get_random_string(12)
        enrolled_device.set_recovery_password(recovery_password)
        pending_firmware_password = get_random_string(12)
        enrolled_device.set_pending_firmware_password(pending_firmware_password)
        admin_password = get_random_string(12)
        enrolled_device.set_admin_password(admin_password)
        device_lock_pin = get_random_string(6, "0123456789")
        enrolled_device.set_device_lock_pin(device_lock_pin)
        enrolled_device.rewrap_secrets()
        self.assertEqual(enrolled_device.get_bootstrap_token(), bootstrap_token)
        self.assertEqual(enrolled_device.get_unlock_token(), unlock_token)
        self.assertEqual(enrolled_device.get_filevault_escrow_key(), filevault_escrow_key)
        self.assertEqual(enrolled_device.get_filevault_prk(), filevault_prk)
        self.assertEqual(enrolled_device.get_recovery_password(), recovery_password)
        self.assertEqual(enrolled_device.get_pending_firmware_password(), pending_firmware_password)
        self.assertEqual(enrolled_device.get_admin_password(), admin_password)
        self.assertEqual(enrolled_device.get_device_lock_pin(), device_lock_pin)

    # urlsafe serial number

    def test_enrolled_device_get_urlsafe_serial_number(self):
        enrolled_device = EnrolledDevice.objects.create(
            udid=uuid.uuid4(),
            serial_number="0123456789",
            push_certificate=force_push_certificate(),
        )
        self.assertEqual("0123456789", enrolled_device.get_urlsafe_serial_number())

    # current enrollment / enrollment session

    def test_enrolled_device_blocked_no_current_enrollment_session(self):
        enrolled_device = EnrolledDevice.objects.create(
            udid=uuid.uuid4(),
            serial_number="0123456789",
            push_certificate=force_push_certificate(),
            blocked_at=naive_utcnow(),
        )
        self.assertIsNone(enrolled_device.current_enrollment_session)
        self.assertIsNone(enrolled_device.current_enrollment)

    def test_enrolled_device_blocked_latest_enrollment_session(self):
        mbu = MetaBusinessUnit.objects.create(name=get_random_string(12))
        session, _, _ = force_dep_enrollment_session(mbu, authenticated=True, completed=True)
        enrolled_device = session.enrolled_device
        enrolled_device.block()
        self.assertEqual(enrolled_device.latest_enrollment_session, session)

    def test_enrolled_device_no_current_enrollment_session(self):
        enrolled_device = EnrolledDevice.objects.create(
            udid=uuid.uuid4(),
            serial_number="0123456789",
            push_certificate=force_push_certificate(),
        )
        self.assertIsNone(enrolled_device.current_enrollment_session)
        self.assertIsNone(enrolled_device.current_enrollment)

    # auto admin

    def test_enrolled_device_auto_admin_info(self):
        enrolled_device = EnrolledDevice.objects.create(
            udid=uuid.uuid4(),
            serial_number="0123456789",
            push_certificate=force_push_certificate(),
            device_information={
                "AutoSetupAdminAccounts": [
                    {"GUID": "yolo", "shortName": "fomo"}
                ]
            }
        )
        self.assertEqual(enrolled_device.admin_guid, "yolo")
        self.assertEqual(enrolled_device.admin_shortname, "fomo")
        self.assertFalse(enrolled_device.admin_password_escrowed)
        enrolled_device.set_admin_password("pwd")
        self.assertTrue(enrolled_device.admin_password_escrowed)

    def test_enrolled_device_no_auto_admin_info(self):
        enrolled_device = EnrolledDevice.objects.create(
            udid=uuid.uuid4(),
            serial_number="0123456789",
            push_certificate=force_push_certificate(),
            device_information={
                "AutoSetupAdminAccounts": [
                    {"GUID": "yolo", "shortName": "fomo"},
                    {"GUID": "yolo2", "shortName": "fomo2"}  # Zentral only manages 1 auto admin
                ]
            }
        )
        self.assertIsNone(enrolled_device.admin_guid)
        self.assertIsNone(enrolled_device.admin_shortname)
        self.assertFalse(enrolled_device.admin_password_escrowed)

    def test_enrolled_device_set_build_version_extra_build_version(self):
        enrolled_device = EnrolledDevice(build_version="22E261", build_version_extra="22D772610a")
        self.assertTrue(enrolled_device.set_build_version_extra("22E261"))
        self.assertEqual(enrolled_device.build_version_extra, "")
        for build_version_extra in ("22E261", "", None):
            self.assertFalse(enrolled_device.set_build_version_extra(build_version_extra))
            self.assertEqual(enrolled_device.build_version_extra, "")

    def test_enrolled_device_set_build_version_extra_background_security_improvement(self):
        enrolled_device = EnrolledDevice(build_version="22E261", build_version_extra="")
        self.assertTrue(enrolled_device.set_build_version_extra("22E772610a"))
        self.assertEqual(enrolled_device.build_version_extra, "22E772610a")
        self.assertFalse(enrolled_device.set_build_version_extra("22E772610a"))

    def test_enrolled_device_filevault_enabled_migration(self):
        migration = import_module("zentral.contrib.mdm.migrations."
                                  "0113_enrolleddevice_filevault_and_software_update_status")
        enrolled_devices = []
        for security_info, expected in (({"FDE_Enabled": True}, True),
                                        ({"FDE_Enabled": False}, False),
                                        ({"FDE_Enabled": "yes"}, None),
                                        ({}, None),
                                        (None, None)):
            enrolled_device = EnrolledDevice.objects.create(
                udid=uuid.uuid4(),
                serial_number=get_random_string(12),
                push_certificate=force_push_certificate(),
                security_info=security_info,
            )
            self.assertIsNone(enrolled_device.filevault_enabled)
            enrolled_devices.append((enrolled_device, expected))
        with connection.cursor() as cursor:
            cursor.execute(migration.Migration.operations[-1].sql)
        for enrolled_device, expected in enrolled_devices:
            enrolled_device.refresh_from_db()
            self.assertEqual(enrolled_device.filevault_enabled, expected)

    def test_enrolled_device_serialize_for_event_keys_only(self):
        enrolled_device = EnrolledDevice.objects.create(
            udid=str(uuid.uuid4()),
            serial_number="SN123",
            platform="macOS",
            name="Workstation",
            push_certificate=force_push_certificate(),
        )
        self.assertEqual(
            enrolled_device.serialize_for_event(keys_only=True),
            {"pk": enrolled_device.pk, "udid": enrolled_device.udid, "serial_number": "SN123"},
        )

    def test_enrolled_device_serialize_for_event_blocked_at(self):
        enrolled_device = EnrolledDevice.objects.create(
            udid=str(uuid.uuid4()),
            serial_number="SN123",
            platform="macOS",
            name="Workstation",
            push_certificate=force_push_certificate(),
        )
        self.assertEqual(
            enrolled_device.serialize_for_event(),
            {"pk": enrolled_device.pk, "udid": enrolled_device.udid, "serial_number": "SN123",
             "platform": "macOS", "name": "Workstation", "blueprint": None, "blocked_at": None},
        )
        self.assert_serialize_for_event_is_json_native(enrolled_device)
        enrolled_device.block()
        self.assertEqual(
            enrolled_device.serialize_for_event()["blocked_at"],
            enrolled_device.blocked_at.isoformat(),
        )
        # a raw datetime would be enveloped by kombu instead of reaching the stores as a string
        self.assert_serialize_for_event_is_json_native(enrolled_device)

    def test_enrolled_device_serialize_for_event_blueprint(self):
        from zentral.contrib.mdm.models import Blueprint
        enrolled_device = EnrolledDevice.objects.create(
            udid=str(uuid.uuid4()),
            serial_number=get_random_string(12),
            push_certificate=force_push_certificate(),
        )
        self.assertIsNone(enrolled_device.serialize_for_event()["blueprint"])
        blueprint = Blueprint.objects.create(name=get_random_string(12))
        enrolled_device.blueprint = blueprint
        enrolled_device.save()
        self.assertEqual(
            enrolled_device.serialize_for_event()["blueprint"],
            {"pk": blueprint.pk, "name": blueprint.name},
        )
        self.assert_serialize_for_event_is_json_native(enrolled_device)

    def test_enrolled_user_serialize_for_event_keys_only(self):
        from zentral.contrib.mdm.models import EnrolledUser
        enrolled_device = EnrolledDevice.objects.create(
            udid=str(uuid.uuid4()),
            serial_number=get_random_string(12),
            push_certificate=force_push_certificate(),
        )
        enrolled_user = EnrolledUser.objects.create(
            enrolled_device=enrolled_device,
            user_id=get_random_string(36),
            long_name="Long",
            short_name="short",
            token=b"x" * 16,
        )
        self.assertEqual(
            enrolled_user.serialize_for_event(keys_only=True),
            {"pk": enrolled_user.pk, "user_id": enrolled_user.user_id},
        )
