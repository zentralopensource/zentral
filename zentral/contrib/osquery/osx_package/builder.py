import os
import plistlib
from zentral.utils.osx_package import EnrollmentPackageBuilder
from zentral.contrib.osquery.forms import EnrollmentForm
from zentral.contrib.osquery.releases import get_osquery_local_asset

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# tried in this order. the second path is the one the Fleet orbit agent uses, the last one is the symbolic
# link that the osquery package makes, for an installation in a different place.
OSQUERYD_PATHS = (
    "/opt/osquery/lib/osquery.app/Contents/MacOS/osqueryd",
    "/opt/orbit/bin/osqueryd/macos-app/stable/osquery.app/Contents/MacOS/osqueryd",
    "/usr/local/bin/osqueryd",
)

LAUNCH_DAEMON_LABEL = "pro.zentral.osqueryd"
LAUNCH_DAEMON_PLIST = f"/Library/LaunchDaemons/{LAUNCH_DAEMON_LABEL}.plist"

EXTENSIONS_DIR = "/opt/osquery-extensions"
EXTENSIONS_LOAD_FILE = "/usr/local/zentral/osquery/extensions.load"

# one line for each extension, with its checksum, its size and its path. the postinstall script and the
# installcheck script share these commands: with a difference between them, munki installs the package on
# each run. osqueryd starts an extension as root, and only verifies the owner and the world-writable bit of
# the file. the commands also refuse a file or a directory that a group can write.
EXTENSIONS_STATE_SCRIPT = (
    'EXTENSIONS_STATE=""\n'
    f'if [[ -n "$(/usr/bin/find "{EXTENSIONS_DIR}" -maxdepth 0 -type d -user 0 ! -perm +022 2> /dev/null)" ]]\n'
    'then\n'
    f'EXTENSIONS_STATE="$(/usr/bin/find "{EXTENSIONS_DIR}" -maxdepth 1 -type f -name "*.ext" -user 0 '
    '-perm -100 ! -perm +022 -exec /usr/bin/cksum {} + 2> /dev/null | /usr/bin/sort)"\n'
    'fi\n'
)


class OsqueryZentralEnrollPkgBuilder(EnrollmentPackageBuilder):
    name = "Zentral Osquery Enrollment"
    package_name = "zentral_osquery_enroll.pkg"
    base_package_identifier = "com.zentral.osquery_enroll"
    build_tmpl_dir = os.path.join(BASE_DIR, "build.tmpl")
    form = EnrollmentForm
    standalone = True
    local_subfolder = "osquery"

    def __init__(self, enrollment, version=None):
        serialized_flags = enrollment.configuration.get_serialized_flags()
        # a configuration that sets this flag has its own file, with its own list of extensions. the package
        # does not load the extensions then. the build adds the flag of the package to the list, so this is
        # not a test for the scripts to do later.
        self.loads_extensions = not any(flag.startswith("--extensions_autoload=") for flag in serialized_flags)
        super().__init__(enrollment, version,
                         release=enrollment.osquery_release,
                         serialized_flags=serialized_flags)

    def get_product_archive_title(self):
        if self.build_kwargs.get("release"):
            return self.name

    def get_extra_packages(self):
        extra_packages = []
        release = self.build_kwargs.get("release")
        if release:
            extra_packages.append(get_osquery_local_asset(release, ".pkg"))
        return extra_packages

    def get_extra_installcheck_script(self):
        extensions_test = ""
        if self.loads_extensions:
            extensions_test = (
                # the extensions are not the ones that the launch daemon loads. without the key in the plist,
                # plutil fails: the installed state is empty, as for a machine without an extension.
                f'{EXTENSIONS_STATE_SCRIPT}'
                'INSTALLED_EXTENSIONS_STATE="$($PLUTIL -extract extensions raw $ENROLLMENT_PLIST 2> /dev/null)" '
                '|| INSTALLED_EXTENSIONS_STATE=""\n'
                '[[ "$EXTENSIONS_STATE" != "$INSTALLED_EXTENSIONS_STATE" ]] && exit 0\n'
            )
        return (
            f'OSQUERYD_PATH="$($PLUTIL -extract osqueryd_path raw $ENROLLMENT_PLIST 2> /dev/null)"\n'
            f'for CANDIDATE_PATH in {self._get_serialized_osqueryd_paths()}\n'
            'do\n'
            # the tests below ask for an installation. they run only with an osqueryd on the machine, because the
            # preinstall script rejects an installation without one.
            'if [[ -x "$CANDIDATE_PATH" ]]\n'
            'then\n'
            # osqueryd moved, the launch daemon points at the old path
            '[[ -n "$OSQUERYD_PATH" ]] && [[ "$CANDIDATE_PATH" != "$OSQUERYD_PATH" ]] && exit 0\n'
            # the launch daemon is gone, or does not run
            f'[[ ! -f "{LAUNCH_DAEMON_PLIST}" ]] && exit 0\n'
            f'/bin/launchctl list {LAUNCH_DAEMON_LABEL} 2> /dev/null | grep -q \'"PID"\' || exit 0\n'
            f'{extensions_test}'
            'break\n'
            'fi\n'
            'done\n'
        )

    @staticmethod
    def _get_serialized_osqueryd_paths():
        return " ".join(f'"{p}"' for p in OSQUERYD_PATHS)

    def extra_build_steps(self):
        osqueryd_paths_replacement = ("%OSQUERYD_PATHS%", self._get_serialized_osqueryd_paths())

        tls_hostname = self.get_api_fqdn()
        tls_hostname_replacement = ("%TLS_HOSTNAME%", tls_hostname)

        # enroll secret secret, enrollment and osqueryd paths in preinstall
        self.replace_in_file(
            self.get_build_path("scripts", "preinstall"),
            (("%ENROLL_SECRET_SECRET%", self.build_kwargs["enrollment_secret_secret"]),
             ("%ENROLLMENT_ID%", str(self.enrollment.pk)),
             tls_hostname_replacement,
             # the package installs an osqueryd, so the machine does not need one already
             ("%OSQUERYD_INCLUDED%", "1" if self.build_kwargs.get("release") else "0"),
             osqueryd_paths_replacement)
        )

        # tls_hostname, osqueryd paths and extensions in postinstall
        self.replace_in_file(self.get_build_path("scripts", "postinstall"),
                             (tls_hostname_replacement,
                              osqueryd_paths_replacement,
                              ("%LOAD_EXTENSIONS%", "1" if self.loads_extensions else "0"),
                              ("%EXTENSIONS_STATE_SCRIPT%", EXTENSIONS_STATE_SCRIPT),
                              ("%EXTENSIONS_LOAD_FILE%", EXTENSIONS_LOAD_FILE)))

        # Extra flags
        extra_flags = self.build_kwargs["serialized_flags"]

        if self.loads_extensions:
            extra_flags.append(f"--extensions_autoload={EXTENSIONS_LOAD_FILE}")

        # include the certs and point to them in the ProgramArguments if necessary
        tls_server_certs_install_path = self.include_tls_server_certs()
        if tls_server_certs_install_path:
            extra_flags.append("--tls_server_certs={}".format(tls_server_certs_install_path))

        self.replace_in_file(self.get_root_path("usr/local/zentral/osquery/flagfile.txt"),
                             (("%EXTRA_FLAGS%", "\n".join(extra_flags)),))

        # add enrollment info plist
        with open(self.get_root_path(f"usr/local/zentral/{self.local_subfolder}/enrollment.plist"), "wb") as f:
            plistlib.dump({"enrollment": {"id": self.enrollment.pk,
                                          "version": self.enrollment.version},
                           "fqdn": tls_hostname}, f)
