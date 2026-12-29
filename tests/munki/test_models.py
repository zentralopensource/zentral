from django.test import SimpleTestCase, TestCase

from zentral.contrib.munki.events import (MunkiEnrollmentEvent, MunkiInstallEvent, MunkiRequestEvent,
                                          MunkiScriptCheckStatusUpdated)
from zentral.core.events.base import EventMetadata

from tests.zentral_test_utils.assertions.serialization_assertions import SerializeForEventAssertions
from .utils import force_configuration, force_script_check


class MunkiSerializationTestCase(TestCase, SerializeForEventAssertions):
    def test_serialize_for_event_is_json_native(self):
        for obj in (force_configuration(),
                    force_script_check()):
            with self.subTest(obj._meta.model_name):
                self.assert_serialize_for_event_is_json_native(obj)


class MunkiEventLinkedObjectsKeysTestCase(SimpleTestCase):
    def test_configuration(self):
        for event_cls in (MunkiEnrollmentEvent, MunkiInstallEvent, MunkiRequestEvent, MunkiScriptCheckStatusUpdated):
            for payload, expected_keys in (({}, {}),
                                           ({"configuration": {"pk": 1, "name": "yolo"}},
                                            {"munki_configuration": [(1,)]})):
                with self.subTest(event_type=event_cls.event_type, payload=payload):
                    self.assertEqual(event_cls(EventMetadata(), payload).get_linked_objects_keys(), expected_keys)
