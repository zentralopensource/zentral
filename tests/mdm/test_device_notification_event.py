from unittest.mock import patch
from django.test import TestCase
from django.utils.crypto import get_random_string
from zentral.contrib.inventory.models import MachineSnapshotCommit, MetaBusinessUnit
from zentral.contrib.mdm.events import build_mdm_device_notification_event
from zentral.contrib.mdm.models import EnrolledDevice, ReEnrollmentSession
from zentral.core.events.pipeline import enrich_event
from zentral.core.probes.conf import all_probes
from .utils import force_dep_enrollment_session


class MDMDeviceNotificationEventMetaBusinessUnitTestCase(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.mbu = MetaBusinessUnit.objects.create(name=get_random_string(12))
        cls.mbu.create_enrollment_business_unit()
        all_probes.clear()

    def setUp(self):
        # one device per test, because the machine information is cached by serial number
        self.session, self.udid, self.serial_number = force_dep_enrollment_session(
            self.mbu, authenticated=True, completed=True
        )

    def _enriched_objects(self, serial_number=None, udid=None):
        event = build_mdm_device_notification_event(
            serial_number or self.serial_number, udid or self.udid, 10, 3600, True
        )
        events = list(enrich_event(event.serialize(machine_metadata=False)))
        self.assertEqual(len(events), 1)
        return events[0].serialize()["_zentral"].get("objects")

    def test_no_inventory(self):
        self.assertEqual(self._enriched_objects(), {"meta_business_unit": [str(self.mbu.pk)]})

    def test_no_inventory_blocked_device(self):
        self.session.enrolled_device.block()
        self.assertEqual(self._enriched_objects(), {"meta_business_unit": [str(self.mbu.pk)]})

    def test_no_inventory_latest_enrollment_session(self):
        mbu = MetaBusinessUnit.objects.create(name=get_random_string(12))
        mbu.create_enrollment_business_unit()
        session = ReEnrollmentSession.objects.create_from_enrollment_session(self.session)
        session.enrollment_secret.meta_business_unit = mbu
        session.enrollment_secret.save()
        self.assertEqual(self._enriched_objects(), {"meta_business_unit": [str(mbu.pk)]})

    def test_no_inventory_no_enrollment_session(self):
        self.session.delete()
        self.assertTrue(EnrolledDevice.objects.filter(udid=self.udid).exists())
        self.assertIsNone(self._enriched_objects())

    def test_no_inventory_unknown_device(self):
        self.assertIsNone(self._enriched_objects(get_random_string(12), get_random_string(12)))

    def test_inventory_wins(self):
        mbu = MetaBusinessUnit.objects.create(name=get_random_string(12))
        MachineSnapshotCommit.objects.commit_machine_snapshot_tree({
            "source": {"module": "tests.zentral.io", "name": "tests"},
            "serial_number": self.serial_number,
            "business_unit": mbu.create_enrollment_business_unit().serialize(),
        })
        with patch.object(EnrolledDevice.objects, "filter") as enrolled_device_filter:
            self.assertEqual(self._enriched_objects(), {"meta_business_unit": [str(mbu.pk)]})
        enrolled_device_filter.assert_not_called()
