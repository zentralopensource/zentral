from django.test import TestCase
from django.utils.crypto import get_random_string

from zentral.contrib.inventory.models import MetaBusinessUnit, Tag
from zentral.contrib.monolith.models import (
    CachedPkgInfo,
    Manifest,
    ManifestCatalog,
    ManifestSubManifest,
    PkgInfo,
    PkgInfoName,
    SubManifest,
)
from zentral.contrib.munki.models import ManagedInstall
from zentral.utils.time import naive_utcnow

from tests.zentral_test_utils.assertions.serialization_assertions import SerializeForEventAssertions
from .utils import (
    force_catalog,
    force_category,
    force_condition,
    force_enrollment,
    force_manifest,
    force_manifest_enrollment_package,
    force_pkg_info,
    force_repository,
    force_sub_manifest,
    force_sub_manifest_pkg_info,
)


def sorted_objects(object_list):
    return sorted(object_list, key=lambda o: o.pk)


class MonolithModelsTestCase(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.meta_business_unit = MetaBusinessUnit.objects.create(name=get_random_string(13))
        cls.manifest = Manifest.objects.create(meta_business_unit=cls.meta_business_unit, name=get_random_string(13))
        cls.catalog_1 = force_catalog()
        cls.catalog_2 = force_catalog(repository=cls.catalog_1.repository)
        cls.sub_manifest_1 = SubManifest.objects.create(
            meta_business_unit=cls.meta_business_unit, name=get_random_string(13))
        cls.sub_manifest_2 = SubManifest.objects.create(
            meta_business_unit=cls.meta_business_unit, name=get_random_string(13))
        cls.tag_1 = Tag.objects.create(name=get_random_string(13))
        cls.tag_2 = Tag.objects.create(name=get_random_string(13))
        cls.tag_3 = Tag.objects.create(name=get_random_string(13))
        ManifestCatalog.objects.create(manifest=cls.manifest, catalog=cls.catalog_1)
        cls.mc = ManifestCatalog.objects.create(manifest=cls.manifest, catalog=cls.catalog_2)
        cls.mc.tags.set([cls.tag_1, cls.tag_2])
        ManifestSubManifest.objects.create(manifest=cls.manifest, sub_manifest=cls.sub_manifest_1)
        cls.msm = ManifestSubManifest.objects.create(manifest=cls.manifest, sub_manifest=cls.sub_manifest_2)
        cls.msm.tags.set([cls.tag_1, cls.tag_2])
        cls.pkginfo_name_1 = PkgInfoName.objects.create(name="aaaa first name")
        cls.pkginfo_1_1 = PkgInfo.objects.create(repository=cls.catalog_1.repository,
                                                 name=cls.pkginfo_name_1, version="1.0",
                                                 data={"name": cls.pkginfo_name_1.name,
                                                       "version": "1.0",
                                                       "zentral_monolith": {
                                                           "shards": {"modulo": 17}
                                                        }})
        cls.pkginfo_1_1.catalogs.set([cls.catalog_1, cls.catalog_2])
        cls.pkginfo_1_2 = PkgInfo.objects.create(repository=cls.catalog_2.repository,
                                                 name=cls.pkginfo_name_1, version="2.0",
                                                 data={"name": cls.pkginfo_name_1.name,
                                                       "version": "2.0",
                                                       "zentral_monolith": {
                                                           "excluded_tags": [cls.tag_1.name],
                                                           "shards": {
                                                               "default": 0,
                                                               "modulo": 16,
                                                               "tags": {cls.tag_2.name: 12}
                                                            }
                                                        }})
        cls.pkginfo_1_2.catalogs.set([cls.catalog_2])
        cls.pkginfo_name_2 = PkgInfoName.objects.create(name="bbbb second name")
        cls.pkginfo_2_1 = PkgInfo.objects.create(repository=cls.catalog_1.repository,
                                                 name=cls.pkginfo_name_2, version="1.0",
                                                 data={"name": cls.pkginfo_name_2.name,
                                                       "version": "1.0"})
        cls.pkginfo_2_1.catalogs.set([cls.catalog_1, cls.catalog_2])
        cls.pkginfo_name_3 = PkgInfoName.objects.create(name="bbbb third name")
        # simulate 1 install of 1v1 and 3 installs of 1v2, 1 install of 2v1
        ManagedInstall.objects.create(
            machine_serial_number=get_random_string(12),
            name=cls.pkginfo_name_1.name,
            installed_version=cls.pkginfo_1_1.version,
            installed_at=naive_utcnow()
        )
        for i in range(3):
            ManagedInstall.objects.create(
                machine_serial_number=get_random_string(12),
                name=cls.pkginfo_name_1.name,
                installed_version=cls.pkginfo_1_2.version,
                installed_at=naive_utcnow()
            )
        ManagedInstall.objects.create(
            machine_serial_number=get_random_string(12),
            name=cls.pkginfo_name_2.name,
            installed_version=cls.pkginfo_2_1.version,
            installed_at=naive_utcnow()
        )

    # repository backend kwargs

    def test_s3_repository_get_s3_kwargs(self):
        repository = force_repository()
        self.assertEqual(
            repository.get_s3_kwargs(),
            repository.get_backend_kwargs(),
        )

    def test_s3_repository_get_virtual_kwargs_err(self):
        repository = force_repository()
        self.assertIsNone(repository.get_virtual_kwargs())

    def test_virtual_repository_get_virtual_kwargs(self):
        repository = force_repository(virtual=True)
        self.assertEqual({}, repository.get_virtual_kwargs())

    def test_virtual_repository_get_s3_kwargs(self):
        repository = force_repository(virtual=True)
        self.assertIsNone(repository.get_s3_kwargs())

    def test_s3_repository_get_unknown_kwargs_err(self):
        repository = force_repository()
        with self.assertRaises(AttributeError):
            repository.get_unknown_kwargs()

    def test_pkg_info_name_has_active_pkginfos(self):
        self.assertTrue(self.pkginfo_name_1.has_active_pkginfos)
        self.assertTrue(self.pkginfo_name_2.has_active_pkginfos)
        self.assertFalse(self.pkginfo_name_3.has_active_pkginfos)

    def test_manifest_sub_manifest(self):
        self.assertEqual(self.manifest.sub_manifest(self.sub_manifest_1.pk),
                         self.sub_manifest_1)
        self.assertEqual(self.manifest.sub_manifest(self.sub_manifest_1.pk, [self.tag_1, self.tag_3]),
                         self.sub_manifest_1)
        self.assertEqual(self.manifest.sub_manifest(self.sub_manifest_2.pk),
                         None)
        self.assertEqual(self.manifest.sub_manifest(self.sub_manifest_2.pk, [self.tag_3]),
                         None)
        self.assertEqual(self.manifest.sub_manifest(self.sub_manifest_2.pk, [self.tag_1]),
                         self.sub_manifest_2)
        self.assertEqual(self.manifest.sub_manifest(self.sub_manifest_2.pk, [self.tag_2]),
                         self.sub_manifest_2)
        self.assertEqual(self.manifest.sub_manifest(self.sub_manifest_2.pk, [self.tag_2, self.tag_3]),
                         self.sub_manifest_2)
        self.assertEqual(self.manifest.sub_manifest(self.sub_manifest_2.pk, [self.tag_1, self.tag_2]),
                         self.sub_manifest_2)

    def test_manifest_sub_manifests(self):
        self.assertEqual(self.manifest.sub_manifests(),
                         [self.sub_manifest_1])
        self.assertEqual(self.manifest.sub_manifests([self.tag_3]),
                         [self.sub_manifest_1])
        self.assertEqual(sorted_objects(self.manifest.sub_manifests([self.tag_1, self.tag_3])),
                         sorted_objects([self.sub_manifest_1, self.sub_manifest_2]))
        self.assertEqual(sorted_objects(self.manifest.sub_manifests([self.tag_2])),
                         sorted_objects([self.sub_manifest_1, self.sub_manifest_2]))
        self.assertEqual(sorted_objects(self.manifest.sub_manifests([self.tag_2, self.tag_1])),
                         sorted_objects([self.sub_manifest_1, self.sub_manifest_2]))

    def test_manifest_catalogs(self):
        self.assertEqual(self.manifest.catalogs(),
                         [self.catalog_1])
        self.assertEqual(self.manifest.catalogs([self.tag_3]),
                         [self.catalog_1])
        self.assertEqual(sorted_objects(self.manifest.catalogs([self.tag_1, self.tag_3])),
                         sorted_objects([self.catalog_1, self.catalog_2]))
        self.assertEqual(sorted_objects(self.manifest.catalogs([self.tag_2])),
                         sorted_objects([self.catalog_1, self.catalog_2]))
        self.assertEqual(sorted_objects(self.manifest.catalogs([self.tag_2, self.tag_1])),
                         sorted_objects([self.catalog_1, self.catalog_2]))

    def test_munki_manifest_enrollment_package_installcheck_script_skips_turbo_machines(self):
        mep = force_manifest_enrollment_package(self.manifest, module="munki")
        mep.refresh_from_db()
        installcheck_script = mep.pkg_info["installcheck_script"]
        # the Turbo test comes before every test that installs the package
        self.assertIn(
            'PLUTIL="/usr/bin/plutil"\n'
            '[[ -d "/opt/zentral/lib/Turbo.app" || -d "/Applications/Turbo.app" ]] && exit 1\n'
            '[[ ! -f "$ENROLLMENT_PLIST" ]] && exit 0\n',
            installcheck_script
        )

    def test_osquery_manifest_enrollment_package_installcheck_script_installs_on_turbo_machines(self):
        mep = force_manifest_enrollment_package(self.manifest, module="osquery")
        mep.refresh_from_db()
        self.assertNotIn("Turbo.app", mep.pkg_info["installcheck_script"])

    def test_manifest_enrollment_package(self):
        mep_1 = force_manifest_enrollment_package(self.manifest, module="munki")
        mep_2 = force_manifest_enrollment_package(self.manifest, module="osquery",
                                                  tags=[self.tag_1, self.tag_2])
        self.assertEqual(self.manifest.enrollment_packages(),
                         {mep_1.builder: mep_1})
        self.assertEqual(self.manifest.enrollment_packages([self.tag_3]),
                         {mep_1.builder: mep_1})
        self.assertEqual(self.manifest.enrollment_packages([self.tag_1, self.tag_3]),
                         {mep_1.builder: mep_1})
        self.assertEqual(self.manifest.enrollment_packages([self.tag_2]),
                         {mep_1.builder: mep_1})
        # Only with fully matching tags do we get the second manifest enrollment package
        self.assertEqual(self.manifest.enrollment_packages([self.tag_2, self.tag_1]),
                         {mep_1.builder: mep_1,
                          mep_2.builder: mep_2})

    def test_pkginfocategory_serialize_for_event(self):
        category = force_category()
        result = {
            'pk': category.pk,
            'repository': category.repository.serialize_for_event(keys_only=True),
            'name': category.name
        }
        d = category.serialize_for_event(keys_only=True)
        self.assertEqual(d, result)
        result['created_at'] = category.created_at.isoformat()
        d = category.serialize_for_event(keys_only=False)
        self.assertEqual(d, result)

    def test_pkginfo_serialize_for_event(self):
        d = self.pkginfo_1_1.serialize_for_event(keys_only=True)
        self.assertEqual(d, {'pk': self.pkginfo_1_1.pk,
                             'name': self.pkginfo_1_1.name.name,
                             'version': self.pkginfo_1_1.version})

    def test_submanifest_serialize_for_event(self):
        d = self.sub_manifest_1.serialize_for_event(keys_only=True)
        self.assertEqual(d, {'pk': self.sub_manifest_1.pk, 'name': self.sub_manifest_1.name})

    def test_manifestcatalog_serialize_for_event(self):
        d = self.msm.serialize_for_event(keys_only=True)
        self.assertEqual(d, {'pk': self.msm.pk})
        d = self.msm.serialize_for_event(keys_only=False)
        self.assertEqual(d, {'pk': self.msm.pk,
                             'sub_manifest': self.sub_manifest_2.serialize_for_event(keys_only=True),
                             'manifest': self.manifest.serialize_for_event(keys_only=True),
                             'tags': [t.serialize_for_event(keys_only=True) for t in self.msm.tags.all()]})

    def test_manifestsubmanifest_serialize_for_event(self):
        d = self.mc.serialize_for_event(keys_only=True)
        self.assertEqual(d, {'pk': self.mc.pk})
        d = self.mc.serialize_for_event(keys_only=False)
        self.assertEqual(d, {'pk': self.mc.pk,
                             'catalog': self.catalog_2.serialize_for_event(keys_only=True),
                             'manifest': self.manifest.serialize_for_event(keys_only=True),
                             'tags': [t.serialize_for_event(keys_only=True) for t in self.mc.tags.all()]})

    def test_manifestenrollmentpackage_serialize_for_event(self):
        mep = force_manifest_enrollment_package(self.manifest, module="munki")
        # TODO: check the different signature and return format of serialize_for_event
        d = mep.serialize_for_event()
        self.assertEqual(d, {"monolith_manifest_enrollment_package": {
            'pk': mep.pk,
            'manifest': mep.manifest.serialize_for_event(keys_only=True)}})

    # PkgInfo.objects.alles

    def test_alles_all(self):
        name_c, info_c, pkg_name_list = PkgInfo.objects.alles()
        self.assertEqual(name_c, 2)
        self.assertEqual(info_c, 3)
        self.assertEqual(len(pkg_name_list), 2)

        pkg_name_r_1 = pkg_name_list[0]
        self.assertEqual(len(pkg_name_r_1["pkg_infos"]), 2)
        self.assertEqual(pkg_name_r_1["name"], "aaaa first name")
        for pkg_info_r in pkg_name_r_1["pkg_infos"]:
            options = pkg_info_r["options"]
            if pkg_info_r["version"] == "1.0":
                self.assertNotIn("excluded_tags", options)
                shards = options["shards"]
                self.assertEqual(shards["default"], 17)
                self.assertEqual(shards["modulo"], 17)
                self.assertNotIn("tags", shards)
                self.assertEqual(len(pkg_info_r["catalogs"]), 2)
                self.assertEqual(pkg_info_r["count"], 1)
                self.assertEqual(pkg_info_r["percent"], 25)
            else:
                self.assertEqual(options["excluded_tags"], [self.tag_1])
                shards = options["shards"]
                self.assertEqual(shards["default"], 0)
                self.assertEqual(shards["modulo"], 16)
                self.assertEqual(shards["tags"], [(self.tag_2, 12)])
                self.assertEqual(len(pkg_info_r["catalogs"]), 1)
                self.assertEqual(pkg_info_r["count"], 3)
                self.assertEqual(pkg_info_r["percent"], 75)
        self.assertEqual(pkg_name_r_1["count"], 4)

        pkg_name_r_2 = pkg_name_list[1]
        self.assertEqual(pkg_name_r_2["name"], "bbbb second name")
        self.assertEqual(len(pkg_name_r_2["pkg_infos"]), 1)
        for pkg_info_r in pkg_name_r_2["pkg_infos"]:
            self.assertNotIn("options", pkg_info_r)
            self.assertEqual(len(pkg_info_r["catalogs"]), 2)
            self.assertEqual(pkg_info_r["count"], 1)
            self.assertEqual(pkg_info_r["percent"], 100)
        self.assertEqual(pkg_name_r_2["count"], 1)

    def test_alles_name(self):
        name_c, info_c, pkg_name_list = PkgInfo.objects.alles(name="first")
        self.assertEqual(name_c, 1)
        self.assertEqual(info_c, 2)
        self.assertEqual(len(pkg_name_list), 1)

        pkg_name_r_1 = pkg_name_list[0]
        self.assertEqual(len(pkg_name_r_1["pkg_infos"]), 2)
        for pkg_info_r in pkg_name_r_1["pkg_infos"]:
            if pkg_info_r["version"] == "1.0":
                self.assertEqual(len(pkg_info_r["catalogs"]), 2)
                self.assertEqual(pkg_info_r["count"], 1)
                self.assertEqual(pkg_info_r["percent"], 25)
            else:
                self.assertEqual(len(pkg_info_r["catalogs"]), 1)
                self.assertEqual(pkg_info_r["count"], 3)
                self.assertEqual(pkg_info_r["percent"], 75)
        self.assertEqual(pkg_name_r_1["count"], 4)

    def test_alles_name_id(self):
        name_c, info_c, pkg_name_list = PkgInfo.objects.alles(name_id=self.pkginfo_name_2.pk)
        self.assertEqual(name_c, 1)
        self.assertEqual(info_c, 1)
        self.assertEqual(len(pkg_name_list), 1)

        pkg_name_r_2 = pkg_name_list[0]
        self.assertEqual(len(pkg_name_r_2["pkg_infos"]), 1)
        for pkg_info_r in pkg_name_r_2["pkg_infos"]:
            self.assertEqual(len(pkg_info_r["catalogs"]), 2)
            self.assertEqual(pkg_info_r["count"], 1)
            self.assertEqual(pkg_info_r["percent"], 100)
        self.assertEqual(pkg_name_r_2["count"], 1)

    def test_alles_catalog(self):
        name_c, info_c, pkg_name_list = PkgInfo.objects.alles(catalog=self.catalog_1)
        self.assertEqual(name_c, 2)
        self.assertEqual(info_c, 2)
        self.assertEqual(len(pkg_name_list), 2)

        pkg_name_r_1 = pkg_name_list[0]
        self.assertEqual(len(pkg_name_r_1["pkg_infos"]), 1)
        for pkg_info_r in pkg_name_r_1["pkg_infos"]:
            self.assertEqual(pkg_info_r["version"], self.pkginfo_1_1.version)
            self.assertEqual(len(pkg_info_r["catalogs"]), 1)
            self.assertEqual(pkg_info_r["count"], 1)  # count do not change with a catalog filter
            self.assertEqual(pkg_info_r["percent"], 25)  # idem
        self.assertEqual(pkg_name_r_1["count"], 4)  # idem

        pkg_name_r_2 = pkg_name_list[1]
        self.assertEqual(len(pkg_name_r_2["pkg_infos"]), 1)
        for pkg_info_r in pkg_name_r_2["pkg_infos"]:
            self.assertEqual(len(pkg_info_r["catalogs"]), 1)  # this changes
            self.assertEqual(pkg_info_r["count"], 1)
            self.assertEqual(pkg_info_r["percent"], 100)
        self.assertEqual(pkg_name_r_2["count"], 1)

    # _enrollment_packages_pkginfo_deps

    def test_enrollment_packages_pkginfo_deps_1(self):
        force_manifest_enrollment_package(self.manifest, module="munki",
                                          catalog=self.catalog_1)
        force_manifest_enrollment_package(self.manifest, module="osquery",
                                          tags=[self.tag_1, self.tag_2],
                                          catalog=self.catalog_2)
        cpis = list(self.manifest._enrollment_packages_pkginfo_deps([]))
        self.assertEqual(len(cpis), 1)
        cpi = cpis[0]
        self.assertIsInstance(cpi, CachedPkgInfo)
        self.assertEqual(cpi.name, "munkitools_core")

    def test_enrollment_packages_pkginfo_deps_2(self):
        force_manifest_enrollment_package(self.manifest, module="munki",
                                          catalog=self.catalog_1)
        force_manifest_enrollment_package(self.manifest, module="osquery",
                                          tags=[self.tag_1, self.tag_2],
                                          catalog=self.catalog_2)
        cpis = sorted(
            self.manifest._enrollment_packages_pkginfo_deps([self.tag_1, self.tag_2]),
            key=lambda cpi: cpi.name
        )
        self.assertEqual(len(cpis), 2)
        self.assertIsInstance(cpis[0], CachedPkgInfo)
        self.assertEqual(cpis[0].name, "munkitools_core")
        self.assertIsInstance(cpis[1], CachedPkgInfo)
        self.assertEqual(cpis[1].name, "osquery")

    # _pkginfos_with_deps_and_updates

    def test_pkginfos_with_deps_and_updates_1(self):
        pkg_info_1 = force_pkg_info(catalog=self.catalog_1, sub_manifest=self.sub_manifest_1)
        force_pkg_info(catalog=self.catalog_2, sub_manifest=self.sub_manifest_2)
        cpis = list(self.manifest._pkginfos_with_deps_and_updates([]))
        self.assertEqual(len(cpis), 1)
        cpi = cpis[0]
        self.assertIsInstance(cpi, CachedPkgInfo)
        self.assertEqual(cpi.name, pkg_info_1.name.name)

    def test_pkginfos_with_deps_and_updates_2(self):
        pkg_info_1 = force_pkg_info(catalog=self.catalog_1, sub_manifest=self.sub_manifest_1)
        pkg_info_2 = force_pkg_info(catalog=self.catalog_2, sub_manifest=self.sub_manifest_2)
        cpis = sorted(
            self.manifest._pkginfos_with_deps_and_updates([self.tag_1, self.tag_2]),
            key=lambda cpi: cpi.name == pkg_info_2.name.name
        )
        self.assertEqual(len(cpis), 2)
        self.assertIsInstance(cpis[0], CachedPkgInfo)
        self.assertEqual(cpis[0].name, pkg_info_1.name.name)
        self.assertIsInstance(cpis[1], CachedPkgInfo)
        self.assertEqual(cpis[1].name, pkg_info_2.name.name)

    # get_pkginfo_for_cache

    def test_get_pkginfo_for_cache_pkg(self):
        pkg_info = force_pkg_info(catalog=self.catalog_1, sub_manifest=self.sub_manifest_1)
        cpi = self.manifest.get_pkginfo_for_cache([self.tag_3], pkg_info.pk)
        self.assertEqual(cpi.name, pkg_info.name.name)

    def test_get_pkginfo_for_cache_mep(self):
        force_manifest_enrollment_package(self.manifest, module="osquery",
                                          tags=[self.tag_1, self.tag_2],
                                          catalog=self.catalog_2)
        pkg_info = PkgInfo.objects.get(name__name="osquery")
        cpi = self.manifest.get_pkginfo_for_cache([self.tag_1, self.tag_2], pkg_info.pk)
        self.assertEqual(cpi.name, pkg_info.name.name)

    def test_submanifestpkginfo_serialize_for_event(self):
        smpi = force_sub_manifest_pkg_info(sub_manifest=self.sub_manifest_1)
        d = smpi.serialize_for_event(keys_only=True)
        self.assertEqual(d, {'pk': smpi.pk})


class MonolithSerializationTestCase(TestCase, SerializeForEventAssertions):
    def test_serialize_for_event_is_json_native(self):
        pkg_info = force_pkg_info(archived=True)
        for obj in (force_repository(),
                    force_catalog(archived=True),
                    force_category(),
                    pkg_info.name,
                    pkg_info,
                    force_sub_manifest(),
                    force_condition(),
                    force_sub_manifest_pkg_info(),
                    force_manifest()):
            with self.subTest(obj._meta.model_name):
                self.assert_serialize_for_event_is_json_native(obj)


class MonolithLinkedObjectsKeysTestCase(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.mbu = MetaBusinessUnit.objects.create(name=get_random_string(12))
        cls.mbu_keys = {"meta_business_unit": [(cls.mbu.pk,)]}

    def test_repository(self):
        self.assertEqual(force_repository().linked_objects_keys_for_event(), {})
        self.assertEqual(force_repository(mbu=self.mbu).linked_objects_keys_for_event(), self.mbu_keys)

    def test_repository_children(self):
        for mbu, expected_mbu_keys in ((None, {}), (self.mbu, self.mbu_keys)):
            repository = force_repository(mbu=mbu)
            for obj in (force_catalog(repository=repository), force_category(repository=repository)):
                with self.subTest(model=obj._meta.model_name, mbu=mbu):
                    self.assertEqual(obj.linked_objects_keys_for_event(),
                                     {"monolith_repository": [(repository.pk,)], **expected_mbu_keys})

    def test_pkg_info(self):
        repository = force_repository(mbu=self.mbu)
        catalogs = [force_catalog(repository=repository) for _ in range(2)]
        pkg_info = force_pkg_info(catalog=catalogs[0])
        pkg_info.catalogs.add(catalogs[1])
        keys = pkg_info.linked_objects_keys_for_event()
        self.assertCountEqual(keys["monolith_catalog"], [(catalog.pk,) for catalog in catalogs])
        self.assertEqual(keys["monolith_repository"], [(repository.pk,)])
        self.assertEqual(keys["meta_business_unit"], [(self.mbu.pk,)])

    def test_sub_manifest(self):
        self.assertEqual(force_sub_manifest().linked_objects_keys_for_event(), {})
        self.assertEqual(force_sub_manifest(mbu=self.mbu).linked_objects_keys_for_event(), self.mbu_keys)

    def test_sub_manifest_pkg_info(self):
        sub_manifest = force_sub_manifest(mbu=self.mbu)
        smpi = force_sub_manifest_pkg_info(sub_manifest=sub_manifest)
        self.assertEqual(smpi.linked_objects_keys_for_event(),
                         {"monolith_sub_manifest": [(sub_manifest.pk,)],
                          "monolith_pkg_info_name": [(smpi.pkg_info_name.pk,)],
                          **self.mbu_keys})

    def test_manifest_children(self):
        manifest = force_manifest(mbu=self.mbu)
        self.assertEqual(manifest.linked_objects_keys_for_event(), self.mbu_keys)
        for obj in (ManifestCatalog.objects.create(manifest=manifest, catalog=force_catalog()),
                    ManifestSubManifest.objects.create(manifest=manifest, sub_manifest=force_sub_manifest()),
                    force_manifest_enrollment_package(manifest=manifest)):
            with self.subTest(obj._meta.model_name):
                self.assertEqual(obj.linked_objects_keys_for_event(),
                                 {"monolith_manifest": [(manifest.pk,)], **self.mbu_keys})

    def test_enrollment(self):
        enrollment, _ = force_enrollment(mbu=self.mbu)
        self.assertEqual(enrollment.linked_objects_keys_for_event(),
                         {"monolith_manifest": [(enrollment.manifest.pk,)], **self.mbu_keys})
