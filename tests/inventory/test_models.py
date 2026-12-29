import json
from datetime import datetime
from unittest.mock import patch

from django.test import TestCase
from django.utils.crypto import get_random_string

from tests.mdm.utils import force_software_update_enforcement
from tests.munki.utils import force_enrollment as force_munki_enrollment
from zentral.conf import settings
from zentral.contrib.inventory.models import (
    BusinessUnit,
    EnrollmentSecret,
    MachineTag,
    MetaBusinessUnit,
    MetaMachine,
    Tag,
    Taxonomy,
)


class InventoryModelsTestCase(TestCase):

    # MetaMachine

    def test_meta_machine_get_url(self):
        machine = MetaMachine(get_random_string(12))
        self.assertEqual(machine.get_url(),
                         f'https://{settings["api"]["fqdn"]}{machine.get_absolute_url()}')

    def test_meta_machine_get_url_missing_fqdn(self):
        machine = MetaMachine(get_random_string(12))
        with patch("zentral.contrib.inventory.models.api_base_url", side_effect=KeyError("fqdn")):
            with self.assertLogs("zentral.contrib.inventory.models", level="WARNING") as cm:
                self.assertIsNone(machine.get_url())
        self.assertIn("Missing api.fqdn configuration key", cm.output[0])

    # BusinessUnit

    def test_business_unit_key(self):
        business_unit, _ = BusinessUnit.objects.commit({
            "name": "un",
            "reference": "#1",
            "source": {
                "module": "io.zentral.tests",
                "name": "test"
            }
        })
        self.assertEqual(business_unit.key, "bcb623ccac3ccabd4761d2aaaf568ba00b4d6edb")

    def test_business_unit_key_equality(self):
        # key only based on reference and source
        reference = get_random_string(12)
        business_unit1, _ = BusinessUnit.objects.commit({
            "name": get_random_string(12),
            "reference": reference,
            "source": {
                "module": "io.zentral.tests",
                "name": "test"
            }
        })
        business_unit2, _ = BusinessUnit.objects.commit({
            "name": get_random_string(11),
            "reference": reference,
            "source": {
                "module": "io.zentral.tests",
                "name": "test"
            }
        })
        self.assertNotEqual(business_unit1, business_unit2)
        self.assertEqual(business_unit1.key, business_unit2.key)

    def test_business_unit_meta_business_unit_different_key_different_name(self):
        # business units with different key and name will be attached to different meta business units
        business_unit1, _ = BusinessUnit.objects.commit({
            "name": get_random_string(12),
            "reference": get_random_string(12),
            "source": {
                "module": "io.zentral.tests",
                "name": "test"
            }
        })
        business_unit2, _ = BusinessUnit.objects.commit({
            "name": get_random_string(12),
            "reference": get_random_string(12),
            "source": {
                "module": "io.zentral.tests2",
                "name": "test2"
            }
        })
        self.assertNotEqual(business_unit1.meta_business_unit, business_unit2.meta_business_unit)
        self.assertEqual(business_unit1.meta_business_unit.name, business_unit1.name)
        self.assertEqual(business_unit2.meta_business_unit.name, business_unit2.name)

    def test_business_unit_meta_business_unit_same_key(self):
        # business units with same key will be attached to same meta business unit
        reference = get_random_string(12)
        business_unit1, _ = BusinessUnit.objects.commit({
            "name": get_random_string(12),
            "reference": reference,
            "source": {
                "module": "io.zentral.tests",
                "name": "test"
            }
        })
        business_unit2, _ = BusinessUnit.objects.commit({
            "name": get_random_string(11),
            "reference": reference,
            "source": {
                "module": "io.zentral.tests",
                "name": "test"
            }
        })
        self.assertEqual(business_unit1.meta_business_unit, business_unit2.meta_business_unit)
        self.assertEqual(business_unit1.meta_business_unit.name, business_unit1.name)

    def test_business_unit_meta_business_unit_same_name(self):
        # business unit with unknown key will be attached to know meta business unit with same name
        name = get_random_string(12)
        business_unit1, _ = BusinessUnit.objects.commit({
            "name": name,
            "reference": get_random_string(12),
            "source": {
                "module": "io.zentral.tests",
                "name": "test"
            }
        })
        business_unit2, _ = BusinessUnit.objects.commit({
            "name": name,
            "reference": get_random_string(12),
            "source": {
                "module": "io.zentral.tests2",
                "name": "test2"
            }
        })
        self.assertEqual(business_unit1.meta_business_unit, business_unit2.meta_business_unit)
        self.assertEqual(business_unit1.meta_business_unit.name, business_unit1.name)

    # MBU

    def test_meta_business_unit_serialize_for_event_keys_only(self):
        mbu = MetaBusinessUnit.objects.create(name=get_random_string(12))
        mbu.create_enrollment_business_unit()
        self.assertEqual(
            mbu.serialize_for_event(keys_only=True),
            {"pk": mbu.pk, "name": mbu.name}
        )

    def test_meta_business_unit_serialize_for_event(self):
        mbu = MetaBusinessUnit.objects.create(name=get_random_string(12))
        mbu.create_enrollment_business_unit()
        self.assertEqual(
            mbu.serialize_for_event(),
            {"pk": mbu.pk, "name": mbu.name,
             "api_enrollment_enabled": True,
             "created_at": mbu.created_at,
             "updated_at": mbu.updated_at}
        )

    def test_taxonomy_serialize_for_event_keys_only(self):
        mbu = MetaBusinessUnit.objects.create(name=get_random_string(12))
        name = get_random_string(12)
        taxonomy = Taxonomy.objects.create(name=name, meta_business_unit=mbu)
        self.assertEqual(
            taxonomy.serialize_for_event(keys_only=True),
            {"pk": taxonomy.pk, "name": taxonomy.name}
        )

    def test_taxonomy_serialize_for_event(self):
        mbu = MetaBusinessUnit.objects.create(name=get_random_string(12))
        name = get_random_string(12)
        taxonomy = Taxonomy.objects.create(name=name, meta_business_unit=mbu)
        self.assertEqual(
            taxonomy.serialize_for_event(),
            {"pk": taxonomy.pk, "name": taxonomy.name,
             "meta_business_unit": {"pk": mbu.pk, "name": mbu.name},
             "created_at": taxonomy.created_at,
             "updated_at": taxonomy.updated_at}
        )

    # EnrollmentSecret / BaseEnrollment

    def test_enrollment_secret_serialize_for_event(self):
        mbu = MetaBusinessUnit.objects.create(name=get_random_string(12))
        tag = Tag.objects.create(name=get_random_string(12))
        secret = EnrollmentSecret.objects.create(meta_business_unit=mbu, quota=5)
        secret.tags.set([tag])
        self.assertEqual(
            secret.serialize_for_event(),
            {"enrollment_secret": {
                "pk": secret.pk,
                "quota": 5,
                "request_count": 0,
                "is_used_up": False,
                "is_revoked": False,
                "is_expired": False,
                "created_at": secret.created_at.isoformat(),
                "meta_business_unit": {"pk": mbu.pk, "name": mbu.name},
                "tags": [{"pk": tag.pk, "name": tag.name}],
            }}
        )

    def test_enrollment_secret_serialize_for_event_revoked_and_expired(self):
        mbu = MetaBusinessUnit.objects.create(name=get_random_string(12))
        revoked_at = datetime(2026, 7, 28, 10, 30)
        expired_at = datetime(2026, 7, 27, 9, 15)
        secret = EnrollmentSecret.objects.create(meta_business_unit=mbu,
                                                 revoked_at=revoked_at, expired_at=expired_at)
        d = secret.serialize_for_event()["enrollment_secret"]
        self.assertEqual(d["revoked_at"], revoked_at.isoformat())
        self.assertEqual(d["expired_at"], expired_at.isoformat())
        self.assertTrue(d["is_revoked"])
        self.assertTrue(d["is_expired"])

    def test_enrollment_serialize_for_event_is_json_native(self):
        # BaseEnrollment is abstract: munki's Enrollment is a plain concrete subclass of it. A datetime
        # left in the payload does not raise in the pipeline — kombu envelopes it — so assert with the
        # stdlib encoder, which does.
        enrollment = force_munki_enrollment()
        d = enrollment.serialize_for_event()
        self.assertEqual(d["created_at"], enrollment.created_at.isoformat())
        self.assertEqual(d["enrollment_secret"]["created_at"], enrollment.secret.created_at.isoformat())
        json.dumps(d)

    # Tag

    def test_tag_serialize_for_event_keys_only(self):
        name = get_random_string(12)
        tag = Tag.objects.create(name=name)
        self.assertEqual(
            tag.serialize_for_event(keys_only=True),
            {"pk": tag.pk, "name": name}
        )

    def test_tag_serialize_for_event(self):
        name = get_random_string(12)
        taxonomy_name = get_random_string(12)
        taxonomy = Taxonomy.objects.create(name=taxonomy_name)
        tag = Tag.objects.create(taxonomy=taxonomy, name=name)
        self.assertEqual(
            tag.serialize_for_event(),
            {"pk": tag.pk, "name": name,
             "taxonomy": {"pk": taxonomy.pk, "name": taxonomy.name},
             "color": "0079bf",
             "slug": name.lower()}
        )

    def test_tag_str_no_mbu_no_taxonomy(self):
        name = get_random_string(12)
        tag = Tag(name=name)
        self.assertEqual(str(tag), name)

    def test_tag_str_mbu_no_taxonomy(self):
        mbu_name = get_random_string(12)
        mbu = MetaBusinessUnit(name=mbu_name)
        name = get_random_string(12)
        tag = Tag(meta_business_unit=mbu, name=name)
        self.assertEqual(str(tag), f"{mbu_name}/{name}")

    def test_tag_str_no_mbu_taxonomy(self):
        taxonomy_name = get_random_string(12)
        taxonomy = Taxonomy(name=taxonomy_name)
        name = get_random_string(12)
        tag = Tag(taxonomy=taxonomy, name=name)
        self.assertEqual(str(tag), f"{taxonomy_name}: {name}")

    def test_tag_links(self):
        taxonomy = Taxonomy.objects.create(name=get_random_string(12))
        tag = Tag.objects.create(taxonomy=taxonomy, name=get_random_string(12))
        mbu = MetaBusinessUnit.objects.create(name=get_random_string(12))
        enrollment_secret = EnrollmentSecret.objects.create(meta_business_unit=mbu)
        enrollment_secret.tags.add(tag)
        MachineTag.objects.create(serial_number="12345678910", tag=tag)
        force_software_update_enforcement(tags=[tag])
        self.assertEqual(
            sorted(tag.links()),
            [('1 enrollment secret', None),
             ('1 machine', f'/inventory/?tag={tag.id}'),
             ('1 software update enforcement', None)]
        )

    # linked objects of the audit events

    def test_taxonomy_linked_objects_keys(self):
        mbu = MetaBusinessUnit.objects.create(name=get_random_string(12))
        for meta_business_unit, expected_keys in ((None, {}),
                                                  (mbu, {"meta_business_unit": [(mbu.pk,)]})):
            with self.subTest(meta_business_unit=meta_business_unit):
                taxonomy = Taxonomy.objects.create(name=get_random_string(12), meta_business_unit=meta_business_unit)
                self.assertEqual(taxonomy.linked_objects_keys_for_event(), expected_keys)

    def test_tag_linked_objects_keys(self):
        mbu = MetaBusinessUnit.objects.create(name=get_random_string(12))
        taxonomy_mbu = MetaBusinessUnit.objects.create(name=get_random_string(12))
        taxonomy = Taxonomy.objects.create(name=get_random_string(12), meta_business_unit=taxonomy_mbu)
        for kwargs, expected_keys in (
            ({}, {}),
            ({"meta_business_unit": mbu},
             {"meta_business_unit": [(mbu.pk,)]}),
            ({"taxonomy": taxonomy},
             {"taxonomy": [(taxonomy.pk,)],
              "meta_business_unit": [(taxonomy_mbu.pk,)]}),
            ({"taxonomy": taxonomy, "meta_business_unit": mbu},
             {"taxonomy": [(taxonomy.pk,)],
              "meta_business_unit": [(taxonomy_mbu.pk,), (mbu.pk,)]}),
        ):
            with self.subTest(kwargs=kwargs):
                tag = Tag.objects.create(name=get_random_string(12), **kwargs)
                self.assertEqual(tag.linked_objects_keys_for_event(), expected_keys)
