import gzip
import io
import os
import plistlib
import subprocess
import tempfile
from unittest.mock import patch
from django.test import TestCase
from zentral.contrib.monolith.utils import make_package_info
from zentral.contrib.osquery.osx_package.builder import (EXTENSIONS_DIR, EXTENSIONS_LOAD_FILE,
                                                         EXTENSIONS_STATE_SCRIPT,
                                                         LAUNCH_DAEMON_LABEL, LAUNCH_DAEMON_PLIST,
                                                         OSQUERYD_PATHS, OsqueryZentralEnrollPkgBuilder)
from .utils import force_enrollment


ORBIT_PATH = "/opt/orbit/bin/osqueryd/macos-app/stable/osquery.app/Contents/MacOS/osqueryd"
STANDARD_PATH = "/opt/osquery/lib/osquery.app/Contents/MacOS/osqueryd"


class OsqueryOSXPackageTestCase(TestCase):
    @staticmethod
    def _extract_files(package_content, archive, paths):
        with tempfile.TemporaryDirectory() as tmpdir:
            package_path = os.path.join(tmpdir, "test.pkg")
            with open(package_path, "wb") as f:
                f.write(package_content)
            arch = subprocess.run(["xar", "-f", package_path, "-x", "--to-stdout", archive],
                                  capture_output=True, check=True).stdout
            arch_dir = os.path.join(tmpdir, "arch")
            os.mkdir(arch_dir)
            subprocess.run(["bsdcpio", "-i", "--quiet"],
                           input=gzip.GzipFile(fileobj=io.BytesIO(arch)).read(),
                           cwd=arch_dir, check=True, capture_output=True)
            files = {}
            for path in paths:
                with open(os.path.join(arch_dir, path)) as f:
                    files[path] = f.read()
            return files

    @staticmethod
    def _build_package(enrollment=None):
        if enrollment is None:
            enrollment = force_enrollment()
        builder = OsqueryZentralEnrollPkgBuilder(enrollment)
        _, _, package_content = builder.build()
        return package_content

    def _build_scripts(self, enrollment=None):
        return self._extract_files(self._build_package(enrollment), "Scripts", ("preinstall", "postinstall"))

    def _build_flagfile(self, enrollment=None):
        path = "usr/local/zentral/osquery/flagfile.txt"
        return self._extract_files(self._build_package(enrollment), "Payload", (path,))[path].splitlines()

    # osqueryd paths

    def test_osqueryd_paths_order(self):
        self.assertEqual(OSQUERYD_PATHS[0], STANDARD_PATH)
        self.assertEqual(OSQUERYD_PATHS[1], ORBIT_PATH)
        self.assertEqual(OSQUERYD_PATHS[-1], "/usr/local/bin/osqueryd")

    def test_scripts_have_no_placeholder_left(self):
        for name, content in self._build_scripts().items():
            self.assertNotIn("%", content, name)

    def test_scripts_include_all_osqueryd_paths(self):
        scripts = self._build_scripts()
        serialized_paths = " ".join(f'"{p}"' for p in OSQUERYD_PATHS)
        for name, content in scripts.items():
            self.assertIn(f"for CANDIDATE_PATH in {serialized_paths}", content, name)

    def test_preinstall_requires_an_osqueryd_if_none_included(self):
        scripts = self._build_scripts()
        self.assertIn('if [[ -z "$OSQUERYD_PATH" ]] && [[ "0" != "1" ]]', scripts["preinstall"])

    def test_preinstall_does_not_require_an_osqueryd_if_one_is_included(self):
        enrollment = force_enrollment()
        enrollment.osquery_release = "5.10.2"
        # keep a component package, the release asset is not available in the tests
        with patch.object(OsqueryZentralEnrollPkgBuilder, "get_extra_packages", return_value=[]), \
             patch.object(OsqueryZentralEnrollPkgBuilder, "get_product_archive_title", return_value=None):
            scripts = self._build_scripts(enrollment)
        self.assertIn('if [[ -z "$OSQUERYD_PATH" ]] && [[ "1" != "1" ]]', scripts["preinstall"])

    def test_postinstall_updates_the_launch_daemon_and_the_enrollment_plist(self):
        postinstall = self._build_scripts()["postinstall"]
        self.assertIn(f'ZENTRAL_OSQUERY_PLIST="{LAUNCH_DAEMON_PLIST}"', postinstall)
        self.assertIn(
            '/usr/libexec/PlistBuddy -c "Set :ProgramArguments:0 $OSQUERYD_PATH" "$ZENTRAL_OSQUERY_PLIST"',
            postinstall
        )
        self.assertIn(
            '/usr/bin/plutil -replace osqueryd_path -string "$OSQUERYD_PATH" "$ENROLLMENT_PLIST"',
            postinstall
        )

    # osquery database

    def test_preinstall_keeps_the_database_of_the_same_enrollment_on_the_same_server(self):
        enrollment = force_enrollment()
        preinstall = self._build_scripts(enrollment)["preinstall"]
        self.assertIn('ENROLLMENT_PLIST="$ZENTRAL_OSQUERY_ROOT/enrollment.plist"', preinstall)
        self.assertIn(
            'if [[ -d "$OSQUERY_ROCKSDB_PATH" ]]; then\n'
            '    INSTALLED_ENROLLMENT_ID="$(/usr/bin/plutil -extract enrollment.id raw "$ENROLLMENT_PLIST" '
            '2> /dev/null)"\n'
            '    INSTALLED_FQDN="$(/usr/bin/plutil -extract fqdn raw "$ENROLLMENT_PLIST" 2> /dev/null)"\n'
            f'    if [[ "$INSTALLED_ENROLLMENT_ID" != "{enrollment.pk}" ]] '
            '|| [[ "$INSTALLED_FQDN" != "zentral" ]]; then\n'
            '        /bin/rm -rf "$OSQUERY_ROCKSDB_PATH"\n'
            '    fi\n'
            'fi\n',
            preinstall
        )
        self.assertEqual(preinstall.count("/bin/rm -rf"), 1)

    # extensions

    def test_extensions_state_script(self):
        self.assertEqual(EXTENSIONS_DIR, "/opt/osquery-extensions")
        self.assertEqual(
            EXTENSIONS_STATE_SCRIPT,
            'EXTENSIONS_STATE=""\n'
            'if [[ -n "$(/usr/bin/find "/opt/osquery-extensions" -maxdepth 0 -type d -user 0 ! -perm +022 '
            '2> /dev/null)" ]]\n'
            'then\n'
            'EXTENSIONS_STATE="$(/usr/bin/find "/opt/osquery-extensions" -maxdepth 1 -type f -name "*.ext" -user 0 '
            '-perm -100 ! -perm +022 -exec /usr/bin/cksum {} + 2> /dev/null | /usr/bin/sort)"\n'
            'fi\n'
        )

    def test_postinstall_writes_the_extensions_load_file_and_the_extensions_state(self):
        postinstall = self._build_scripts()["postinstall"]
        self.assertEqual(EXTENSIONS_LOAD_FILE, "/usr/local/zentral/osquery/extensions.load")
        self.assertIn(
            'if [[ "1" == "1" ]]\n'
            'then\n'
            + EXTENSIONS_STATE_SCRIPT
            + '\n    echo "$EXTENSIONS_STATE" | /usr/bin/cut -d " " -f 3- > '
            '"/usr/local/zentral/osquery/extensions.load"\n',
            postinstall
        )
        self.assertIn(
            '    /usr/bin/plutil -replace extensions -string "$EXTENSIONS_STATE" "$ENROLLMENT_PLIST"\n'
            'fi\n',
            postinstall
        )
        self.assertTrue(postinstall.index("extensions.load") < postinstall.index("/bin/launchctl load"))

    def test_flagfile_has_the_extensions_load_file(self):
        flagfile = self._build_flagfile()
        self.assertEqual(
            [flag for flag in flagfile if flag.startswith("--extensions_autoload=")],
            ["--extensions_autoload=/usr/local/zentral/osquery/extensions.load"]
        )

    @staticmethod
    def _force_enrollment_with_its_own_extensions_load_file():
        enrollment = force_enrollment()
        enrollment.configuration.options = {"extensions_autoload": "/var/osquery/extensions.load"}
        enrollment.configuration.save()
        enrollment.refresh_from_db()
        return enrollment

    def test_postinstall_leaves_the_extensions_to_the_extensions_load_file_of_the_configuration(self):
        enrollment = self._force_enrollment_with_its_own_extensions_load_file()
        self.assertIn('if [[ "0" == "1" ]]\nthen\n' + EXTENSIONS_STATE_SCRIPT,
                      self._build_scripts(enrollment)["postinstall"])

    def test_flagfile_keeps_the_extensions_load_file_of_the_configuration(self):
        enrollment = self._force_enrollment_with_its_own_extensions_load_file()
        flagfile = self._build_flagfile(enrollment)
        self.assertEqual(
            [flag for flag in flagfile if flag.startswith("--extensions_autoload=")],
            ["--extensions_autoload=/var/osquery/extensions.load"]
        )

    def test_no_release_no_product_archive_and_no_extra_package(self):
        builder = OsqueryZentralEnrollPkgBuilder(force_enrollment())
        self.addCleanup(builder._clean)
        self.assertIsNone(builder.get_product_archive_title())
        self.assertEqual(builder.get_extra_packages(), [])

    def test_release_product_archive_with_the_release_package(self):
        enrollment = force_enrollment()
        enrollment.osquery_release = "5.10.2"
        builder = OsqueryZentralEnrollPkgBuilder(enrollment)
        self.addCleanup(builder._clean)
        self.assertEqual(builder.get_product_archive_title(), builder.name)
        with patch("zentral.contrib.osquery.osx_package.builder.get_osquery_local_asset",
                   return_value="/fomo/osquery.pkg") as get_osquery_local_asset:
            self.assertEqual(builder.get_extra_packages(), ["/fomo/osquery.pkg"])
        get_osquery_local_asset.assert_called_once_with("5.10.2", ".pkg")

    def test_launch_daemon_constants_match_the_package(self):
        plist_path = os.path.join(OsqueryZentralEnrollPkgBuilder.build_tmpl_dir, "root",
                                  LAUNCH_DAEMON_PLIST.lstrip("/"))
        with open(plist_path, "rb") as f:
            self.assertEqual(plistlib.load(f)["Label"], LAUNCH_DAEMON_LABEL)

    # installcheck script

    def test_extra_installcheck_script(self):
        builder = OsqueryZentralEnrollPkgBuilder(force_enrollment())
        script = builder.get_extra_installcheck_script()
        self.assertIn('OSQUERYD_PATH="$($PLUTIL -extract osqueryd_path raw $ENROLLMENT_PLIST 2> /dev/null)"', script)
        self.assertIn(f'for CANDIDATE_PATH in {" ".join(chr(34) + p + chr(34) for p in OSQUERYD_PATHS)}', script)
        self.assertIn('[[ -n "$OSQUERYD_PATH" ]] && [[ "$CANDIDATE_PATH" != "$OSQUERYD_PATH" ]] && exit 0', script)
        self.assertIn(f'[[ ! -f "{LAUNCH_DAEMON_PLIST}" ]] && exit 0', script)
        self.assertIn(f'/bin/launchctl list {LAUNCH_DAEMON_LABEL} 2> /dev/null | grep -q \'"PID"\' || exit 0',
                      script)
        # the launch daemon tests only run with an osqueryd on the machine: without one the preinstall script
        # rejects the installation, and munki would report a failure on every run
        self.assertTrue(script.index('if [[ -x "$CANDIDATE_PATH" ]]') < script.index("/bin/launchctl list"))
        self.assertTrue(script.index("/bin/launchctl list") < script.index("break"))

    def test_extra_installcheck_script_extensions(self):
        builder = OsqueryZentralEnrollPkgBuilder(force_enrollment())
        script = builder.get_extra_installcheck_script()
        self.assertIn(
            EXTENSIONS_STATE_SCRIPT
            + 'INSTALLED_EXTENSIONS_STATE="$($PLUTIL -extract extensions raw $ENROLLMENT_PLIST 2> /dev/null)" '
            '|| INSTALLED_EXTENSIONS_STATE=""\n'
            '[[ "$EXTENSIONS_STATE" != "$INSTALLED_EXTENSIONS_STATE" ]] && exit 0\n'
            'break\n',
            script
        )
        self.assertTrue(script.index('if [[ -x "$CANDIDATE_PATH" ]]') < script.index("EXTENSIONS_STATE"))

    def test_extra_installcheck_script_extensions_after_the_build(self):
        builder = OsqueryZentralEnrollPkgBuilder(force_enrollment())
        # the build adds the extensions_autoload flag of the package to the flags of the builder
        builder.build()
        self.assertIn(EXTENSIONS_STATE_SCRIPT, builder.get_extra_installcheck_script())

    def test_extra_installcheck_script_without_extensions_for_the_extensions_load_file_of_the_configuration(self):
        builder = OsqueryZentralEnrollPkgBuilder(self._force_enrollment_with_its_own_extensions_load_file())
        script = builder.get_extra_installcheck_script()
        self.assertNotIn("EXTENSIONS_STATE", script)
        self.assertIn('|| exit 0\nbreak\n', script)

    def test_package_info_installcheck_script_includes_the_extra_script(self):
        enrollment = force_enrollment()
        builder = OsqueryZentralEnrollPkgBuilder(enrollment)
        package_info = make_package_info(builder, FakeManifestEnrollmentPackage(), b"1234")
        installcheck_script = package_info["installcheck_script"]
        # the extra script comes before the tests of the enrollment values, and after the variables it uses
        self.assertIn(
            'PLUTIL="/usr/bin/plutil"\n'
            + builder.get_extra_installcheck_script()
            + '[[ ! -f "$ENROLLMENT_PLIST" ]] && exit 0\n',
            installcheck_script
        )


class FakeManifestEnrollmentPackage:
    def get_name(self):
        return "test"

    def get_requires(self):
        return []
