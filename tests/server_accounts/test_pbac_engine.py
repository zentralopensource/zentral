from types import SimpleNamespace

from django.test import SimpleTestCase, TestCase

from pbac.engine import (
    ActionGroupBasename,
    ActionRegistrationConflict,
    DefaultPermissionGroupsError,
    Engine,
    EntityTypeConflict,
    engine,
    get_default_permission_groups,
    RegistrationStateError,
)
from pbac.types import (
    AppliesTo,
    AttrSpec,
    iter_entity_types,
    LEGACY_PERM_APPLIES_TO,
    RecordOf,
    ResourceType,
    ROLE,
    SERVICE_ACCOUNT,
    SetOf,
    SYSTEM,
    USER,
)


class PBACEngineTestCase(TestCase):
    def test_action_group_basename_from_group_id(self):
        # Both id forms the engine registers — namespace-scoped and global —
        # resolve back to the same basename.
        self.assertIs(ActionGroupBasename.from_group_id("AdminActions"), ActionGroupBasename.ADMIN)
        self.assertIs(ActionGroupBasename.from_group_id("GlobalAdminActions"), ActionGroupBasename.ADMIN)
        self.assertIs(ActionGroupBasename.from_group_id("UserActions"), ActionGroupBasename.USER)
        self.assertIs(ActionGroupBasename.from_group_id("GlobalUserActions"), ActionGroupBasename.USER)
        self.assertIs(ActionGroupBasename.from_group_id("ViewerActions"), ActionGroupBasename.VIEWER)
        self.assertIs(ActionGroupBasename.from_group_id("GlobalViewerActions"), ActionGroupBasename.VIEWER)

    def test_action_group_basename_from_group_id_unknown(self):
        self.assertIsNone(ActionGroupBasename.from_group_id("NOOP"))
        self.assertIsNone(ActionGroupBasename.from_group_id("Admin"))  # missing "Actions" suffix
        self.assertIsNone(ActionGroupBasename.from_group_id(""))

    def test_legacy_perm_actions(self):
        self.assertEqual(
            sorted(engine.legacy_perm_actions.keys()),
            [
                "accounts.add_apitoken",
                "accounts.add_oidcapitokenissuer",
                "accounts.add_user",
                "accounts.change_apitoken",
                "accounts.change_oidcapitokenissuer",
                "accounts.change_user",
                "accounts.delete_apitoken",
                "accounts.delete_oidcapitokenissuer",
                "accounts.delete_user",
                "accounts.view_apitoken",
                "accounts.view_oidcapitokenissuer",
                "accounts.view_policy",
                "accounts.view_user",
                "auth.add_group",
                "auth.change_group",
                "auth.delete_group",
                "auth.view_group",
                "compliance_checks.add_compliancecheck",
                "compliance_checks.add_machinestatus",
                "compliance_checks.change_compliancecheck",
                "compliance_checks.change_machinestatus",
                "compliance_checks.delete_compliancecheck",
                "compliance_checks.delete_machinestatus",
                "compliance_checks.view_compliancecheck",
                "compliance_checks.view_machinestatus",
                "google_workspace.add_connection",
                "google_workspace.add_grouptagmapping",
                "google_workspace.change_connection",
                "google_workspace.change_grouptagmapping",
                "google_workspace.delete_connection",
                "google_workspace.delete_grouptagmapping",
                "google_workspace.view_connection",
                "google_workspace.view_grouptagmapping",
                "incidents.add_incident",
                "incidents.add_machineincident",
                "incidents.change_incident",
                "incidents.change_machineincident",
                "incidents.delete_incident",
                "incidents.delete_machineincident",
                "incidents.view_incident",
                "incidents.view_machineincident",
                "intune.add_tenant",
                "intune.change_tenant",
                "intune.delete_tenant",
                "intune.view_tenant",
                "inventory.add_androidapp",
                "inventory.add_businessunit",
                "inventory.add_debpackage",
                "inventory.add_file",
                "inventory.add_iosapp",
                "inventory.add_jmespathcheck",
                "inventory.add_link",
                "inventory.add_machinegroup",
                "inventory.add_machinesnapshot",
                "inventory.add_metabusinessunit",
                "inventory.add_osxapp",
                "inventory.add_osxappinstance",
                "inventory.add_program",
                "inventory.add_programinstance",
                "inventory.add_taxonomy",
                "inventory.change_androidapp",
                "inventory.change_businessunit",
                "inventory.change_debpackage",
                "inventory.change_file",
                "inventory.change_iosapp",
                "inventory.change_jmespathcheck",
                "inventory.change_link",
                "inventory.change_machinegroup",
                "inventory.change_machinesnapshot",
                # no inventory.change_machinetag!
                "inventory.change_metabusinessunit",
                "inventory.change_osxapp",
                "inventory.change_osxappinstance",
                "inventory.change_program",
                "inventory.change_programinstance",
                "inventory.change_taxonomy",
                "inventory.delete_androidapp",
                "inventory.delete_businessunit",
                "inventory.delete_debpackage",
                "inventory.delete_file",
                "inventory.delete_iosapp",
                "inventory.delete_jmespathcheck",
                "inventory.delete_link",
                "inventory.delete_machinegroup",
                "inventory.delete_machinesnapshot",
                "inventory.delete_metabusinessunit",
                "inventory.delete_osxapp",
                "inventory.delete_osxappinstance",
                "inventory.delete_program",
                "inventory.delete_programinstance",
                "inventory.delete_taxonomy",
                "inventory.view_androidapp",
                "inventory.view_businessunit",
                "inventory.view_debpackage",
                "inventory.view_file",
                "inventory.view_iosapp",
                "inventory.view_jmespathcheck",
                "inventory.view_link",
                "inventory.view_machinegroup",
                "inventory.view_machinesnapshot",
                "inventory.view_machinetag",
                "inventory.view_metabusinessunit",
                "inventory.view_osxapp",
                "inventory.view_osxappinstance",
                "inventory.view_program",
                "inventory.view_programinstance",
                "inventory.view_taxonomy",
                "jamf.add_jamfinstance",
                "jamf.add_tagconfig",
                "jamf.change_jamfinstance",
                "jamf.change_tagconfig",
                "jamf.delete_jamfinstance",
                "jamf.delete_tagconfig",
                "jamf.view_jamfinstance",
                "jamf.view_tagconfig",
                "mdm.add_acmeissuer",
                "mdm.add_artifact",
                "mdm.add_artifactversion",
                "mdm.add_asset",
                "mdm.add_blueprint",
                "mdm.add_blueprintartifact",
                "mdm.add_certasset",
                "mdm.add_dataasset",
                "mdm.add_declaration",
                "mdm.add_depdevice",
                "mdm.add_depenrollment",
                "mdm.add_depenrollmentcustomview",
                "mdm.add_depvirtualserver",
                "mdm.add_deviceartifact",
                "mdm.add_devicecommand",
                "mdm.add_enrolleddevice",
                "mdm.add_enrolleduser",
                "mdm.add_enrollmentcustomview",
                "mdm.add_enterpriseapp",
                "mdm.add_filevaultconfig",
                "mdm.add_location",
                "mdm.add_locationasset",
                "mdm.add_otaenrollment",
                "mdm.add_package",
                "mdm.add_packageref",
                "mdm.add_profile",
                "mdm.add_provisioningprofile",
                "mdm.add_pushcertificate",
                "mdm.add_realmgrouptagmapping",
                "mdm.add_recoverypasswordconfig",
                "mdm.add_scepissuer",
                "mdm.add_softwareupdate",
                "mdm.add_softwareupdateenforcement",
                "mdm.add_storeapp",
                "mdm.add_userartifact",
                "mdm.add_usercommand",
                "mdm.add_userenrollment",
                "mdm.change_acmeissuer",
                "mdm.change_artifact",
                "mdm.change_artifactversion",
                "mdm.change_asset",
                "mdm.change_blueprint",
                "mdm.change_blueprintartifact",
                "mdm.change_certasset",
                "mdm.change_dataasset",
                "mdm.change_declaration",
                "mdm.change_depdevice",
                "mdm.change_depenrollment",
                "mdm.change_depenrollmentcustomview",
                "mdm.change_depvirtualserver",
                "mdm.change_deviceartifact",
                "mdm.change_devicecommand",
                "mdm.change_enrolleddevice",
                "mdm.change_enrolleduser",
                "mdm.change_enrollmentcustomview",
                "mdm.change_enterpriseapp",
                "mdm.change_filevaultconfig",
                "mdm.change_location",
                "mdm.change_locationasset",
                "mdm.change_otaenrollment",
                "mdm.change_package",
                "mdm.change_packageref",
                "mdm.change_profile",
                "mdm.change_provisioningprofile",
                "mdm.change_pushcertificate",
                "mdm.change_realmgrouptagmapping",
                "mdm.change_recoverypasswordconfig",
                "mdm.change_scepissuer",
                "mdm.change_softwareupdate",
                "mdm.change_softwareupdateenforcement",
                "mdm.change_storeapp",
                "mdm.change_userartifact",
                "mdm.change_usercommand",
                "mdm.change_userenrollment",
                "mdm.delete_acmeissuer",
                "mdm.delete_artifact",
                "mdm.delete_artifactversion",
                "mdm.delete_asset",
                "mdm.delete_blueprint",
                "mdm.delete_blueprintartifact",
                "mdm.delete_certasset",
                "mdm.delete_dataasset",
                "mdm.delete_declaration",
                "mdm.delete_depdevice",
                "mdm.delete_depenrollment",
                "mdm.delete_depenrollmentcustomview",
                "mdm.delete_depvirtualserver",
                "mdm.delete_deviceartifact",
                "mdm.delete_devicecommand",
                "mdm.delete_enrolleddevice",
                "mdm.delete_enrolleduser",
                "mdm.delete_enrollmentcustomview",
                "mdm.delete_enterpriseapp",
                "mdm.delete_filevaultconfig",
                "mdm.delete_location",
                "mdm.delete_locationasset",
                "mdm.delete_otaenrollment",
                "mdm.delete_package",
                "mdm.delete_packageref",
                "mdm.delete_profile",
                "mdm.delete_provisioningprofile",
                "mdm.delete_pushcertificate",
                "mdm.delete_realmgrouptagmapping",
                "mdm.delete_recoverypasswordconfig",
                "mdm.delete_scepissuer",
                "mdm.delete_softwareupdate",
                "mdm.delete_softwareupdateenforcement",
                "mdm.delete_storeapp",
                "mdm.delete_userartifact",
                "mdm.delete_usercommand",
                "mdm.delete_userenrollment",
                "mdm.disown_depdevice",
                "mdm.view_acmeissuer",
                "mdm.view_admin_password",
                "mdm.view_artifact",
                "mdm.view_artifactversion",
                "mdm.view_asset",
                "mdm.view_blueprint",
                "mdm.view_blueprintartifact",
                "mdm.view_certasset",
                "mdm.view_dataasset",
                "mdm.view_declaration",
                "mdm.view_depdevice",
                "mdm.view_depenrollment",
                "mdm.view_depenrollmentcustomview",
                "mdm.view_depvirtualserver",
                "mdm.view_device_lock_pin",
                "mdm.view_deviceartifact",
                "mdm.view_devicecommand",
                "mdm.view_enrolleddevice",
                "mdm.view_enrolleduser",
                "mdm.view_enrollmentcustomview",
                "mdm.view_enterpriseapp",
                "mdm.view_filevault_prk",
                "mdm.view_filevaultconfig",
                "mdm.view_location",
                "mdm.view_locationasset",
                "mdm.view_otaenrollment",
                "mdm.view_package",
                "mdm.view_packageref",
                "mdm.view_profile",
                "mdm.view_provisioningprofile",
                "mdm.view_pushcertificate",
                "mdm.view_realmgrouptagmapping",
                "mdm.view_recovery_password",
                "mdm.view_recoverypasswordconfig",
                "mdm.view_scepissuer",
                "mdm.view_softwareupdate",
                "mdm.view_softwareupdateenforcement",
                "mdm.view_storeapp",
                "mdm.view_userartifact",
                "mdm.view_usercommand",
                "mdm.view_userenrollment",
                "monolith.add_cacheserver",
                "monolith.add_catalog",
                "monolith.add_condition",
                "monolith.add_enrollment",
                "monolith.add_manifest",
                "monolith.add_manifestcatalog",
                "monolith.add_manifestenrollmentpackage",
                "monolith.add_manifestsubmanifest",
                "monolith.add_pkginfo",
                "monolith.add_pkginfoname",
                "monolith.add_repository",
                "monolith.add_submanifest",
                "monolith.add_submanifestpkginfo",
                "monolith.change_cacheserver",
                "monolith.change_catalog",
                "monolith.change_condition",
                "monolith.change_enrollment",
                "monolith.change_manifest",
                "monolith.change_manifestcatalog",
                "monolith.change_manifestenrollmentpackage",
                "monolith.change_manifestsubmanifest",
                "monolith.change_pkginfo",
                "monolith.change_pkginfoname",
                "monolith.change_repository",
                "monolith.change_submanifest",
                "monolith.change_submanifestpkginfo",
                "monolith.delete_cacheserver",
                "monolith.delete_catalog",
                "monolith.delete_condition",
                "monolith.delete_enrollment",
                "monolith.delete_manifest",
                "monolith.delete_manifestcatalog",
                "monolith.delete_manifestenrollmentpackage",
                "monolith.delete_manifestsubmanifest",
                "monolith.delete_pkginfo",
                "monolith.delete_pkginfoname",
                "monolith.delete_repository",
                "monolith.delete_submanifest",
                "monolith.delete_submanifestpkginfo",
                "monolith.sync_repository",  # custom legacy perm
                "monolith.view_cacheserver",
                "monolith.view_catalog",
                "monolith.view_condition",
                "monolith.view_enrollment",
                "monolith.view_manifest",
                "monolith.view_manifestcatalog",
                "monolith.view_manifestenrollmentpackage",
                "monolith.view_manifestsubmanifest",
                "monolith.view_pkginfo",
                "monolith.view_pkginfoname",
                "monolith.view_repository",
                "monolith.view_submanifest",
                "monolith.view_submanifestpkginfo",
                "munki.add_configuration",
                "munki.add_enrollment",
                "munki.add_munkistate",
                "munki.add_scriptcheck",
                "munki.change_configuration",
                "munki.change_enrollment",
                "munki.change_munkistate",
                "munki.change_scriptcheck",
                "munki.delete_configuration",
                "munki.delete_enrollment",
                "munki.delete_munkistate",
                "munki.delete_scriptcheck",
                "munki.view_configuration",
                "munki.view_enrollment",
                "munki.view_munkistate",
                "munki.view_scriptcheck",
                "osquery.add_automatictableconstruction",
                "osquery.add_configuration",
                "osquery.add_configurationpack",
                "osquery.add_distributedquery",
                "osquery.add_distributedqueryresult",
                "osquery.add_enrollment",
                "osquery.add_filecarvingsession",
                "osquery.add_filecategory",
                "osquery.add_pack",
                "osquery.add_packquery",
                "osquery.add_query",
                "osquery.change_automatictableconstruction",
                "osquery.change_configuration",
                "osquery.change_configurationpack",
                "osquery.change_distributedquery",
                "osquery.change_distributedqueryresult",
                "osquery.change_enrollment",
                "osquery.change_filecarvingsession",
                "osquery.change_filecategory",
                "osquery.change_pack",
                "osquery.change_packquery",
                "osquery.change_query",
                "osquery.delete_automatictableconstruction",
                "osquery.delete_configuration",
                "osquery.delete_configurationpack",
                "osquery.delete_distributedquery",
                "osquery.delete_distributedqueryresult",
                "osquery.delete_enrollment",
                "osquery.delete_filecarvingsession",
                "osquery.delete_filecategory",
                "osquery.delete_pack",
                "osquery.delete_packquery",
                "osquery.delete_query",
                "osquery.view_automatictableconstruction",
                "osquery.view_configuration",
                "osquery.view_configurationpack",
                "osquery.view_distributedquery",
                "osquery.view_distributedqueryresult",
                "osquery.view_enrollment",
                "osquery.view_filecarvingsession",
                "osquery.view_filecategory",
                "osquery.view_pack",
                "osquery.view_packquery",
                "osquery.view_query",
                "probes.add_action",
                "probes.add_probesource",
                "probes.change_action",
                "probes.change_probesource",
                "probes.delete_action",
                "probes.delete_probesource",
                "probes.view_action",
                "probes.view_probesource",
                "puppet.add_instance",
                "puppet.change_instance",
                "puppet.delete_instance",
                "puppet.view_instance",
                "realms.add_realm",
                "realms.add_realmgroup",
                "realms.add_realmgroupmapping",
                "realms.add_realmuser",
                "realms.add_rolemapping",
                "realms.change_realm",
                "realms.change_realmgroup",
                "realms.change_realmgroupmapping",
                "realms.change_realmuser",
                "realms.change_rolemapping",
                "realms.delete_realm",
                "realms.delete_realmgroup",
                "realms.delete_realmgroupmapping",
                "realms.delete_realmuser",
                "realms.delete_rolemapping",
                "realms.view_realm",
                "realms.view_realmgroup",
                "realms.view_realmgroupmapping",
                "realms.view_realmuser",
                "realms.view_rolemapping",
                "santa.add_ballot",
                "santa.add_configuration",
                "santa.add_enrollment",
                "santa.add_rule",
                "santa.add_ruleset",
                "santa.add_target",
                "santa.add_votinggroup",
                "santa.change_ballot",
                "santa.change_configuration",
                "santa.change_enrollment",
                "santa.change_rule",
                "santa.change_ruleset",
                "santa.change_target",
                "santa.change_votinggroup",
                "santa.delete_ballot",
                "santa.delete_configuration",
                "santa.delete_enrollment",
                "santa.delete_rule",
                "santa.delete_ruleset",
                "santa.delete_target",
                "santa.delete_votinggroup",
                "santa.view_ballot",
                "santa.view_configuration",
                "santa.view_enrollment",
                "santa.view_rule",
                "santa.view_ruleset",
                "santa.view_target",
                "santa.view_votinggroup",
                "stores.add_store",
                "stores.change_store",
                "stores.delete_store",
                "stores.view_store",
                "terraform.add_state",
                "terraform.change_state",
                "terraform.delete_state",
                "terraform.view_state",
                "turbo.add_configuration",
                "turbo.add_enrolledmachine",
                "turbo.add_enrollment",
                "turbo.add_fileexport",
                "turbo.add_mscpcheck",
                "turbo.add_oslog",
                "turbo.add_script",
                "turbo.add_sysdiagnose",
                "turbo.change_configuration",
                "turbo.change_enrolledmachine",
                "turbo.change_enrollment",
                "turbo.change_fileexport",
                "turbo.change_mscpcheck",
                "turbo.change_oslog",
                "turbo.change_script",
                "turbo.change_sysdiagnose",
                "turbo.delete_configuration",
                "turbo.delete_enrolledmachine",
                "turbo.delete_enrollment",
                "turbo.delete_fileexport",
                "turbo.delete_mscpcheck",
                "turbo.delete_oslog",
                "turbo.delete_script",
                "turbo.delete_sysdiagnose",
                "turbo.view_configuration",
                "turbo.view_enrolledmachine",
                "turbo.view_enrollment",
                "turbo.view_fileexport",
                "turbo.view_mscpcheck",
                "turbo.view_oslog",
                "turbo.view_script",
                "turbo.view_sysdiagnose",
                "wsone.add_instance",
                "wsone.change_instance",
                "wsone.delete_instance",
                "wsone.view_instance",
            ],
        )

    def test_user_only_actions(self):
        # The actions a user role gets on top of a viewer role.
        user_only_action_keys = (
            ("createMachineTag", "Inventory"),
            ("deleteMachineTag", "Inventory"),
            ("blockEnrolledDevice", "MDM"),
            ("disownDEPDevice", "MDM"),
            ("forceInstallArtifact", "MDM"),
            ("unblockEnrolledDevice", "MDM"),
            ("viewAdminPassword", "MDM"),
            ("viewDEPEnrollmentSecret", "MDM"),
            ("viewDeviceLockPIN", "MDM"),
            ("viewFileVaultPRK", "MDM"),
            ("viewOTAEnrollmentSecret", "MDM"),
            ("viewRecoveryPassword", "MDM"),
            ("viewUserEnrollmentSecret", "MDM"),
            ("syncRepository", "Monolith"),
            ("viewEnrollmentSecret", "Monolith"),
            ("viewEnrollmentSecret", "Munki"),
            ("viewEnrollmentSecret", "Osquery"),
            ("forceCleanSync", "Santa"),
            ("viewEnrollmentSecret", "Santa"),
            ("downloadJobUpload", "Turbo"),
            ("viewEnrollmentSecret", "Turbo"),
            *(("viewEvent", module) for module in (
                "Accounts", "ComplianceChecks", "GoogleWorkspace", "Incidents", "Intune", "Inventory", "Jamf", "MDM",
                "Monolith", "Munki", "Osquery", "Probes", "Puppet", "Realms", "Santa", "Stores", "Turbo",
                "WorkspaceONE",
            )),
        )
        found_user_only_actions = 0
        global_user_action_group = engine.get_action_group(ActionGroupBasename.USER)
        global_viewer_action_group = engine.get_action_group(ActionGroupBasename.VIEWER)
        for (action_id, namespace_id), action in engine.actions.items():
            # NOOP is the module-level placeholder used by has_module_perms.
            # It belongs to admin/user/viewer in every namespace by design,
            # so it isn't part of this "which concrete actions are User?"
            # assertion.
            if action_id == "NOOP":
                continue
            user_action_group = engine.get_action_group(
                ActionGroupBasename.USER,
                engine.get_namespace(namespace_id)
            )
            if (action_id, namespace_id) in user_only_action_keys:
                self.assertIn(global_user_action_group, action.parents)
                self.assertIn(user_action_group, action.parents)
                # The MDM secret readers are named view* but show a secret. downloadJobUpload gives the data of the
                # person who uses the machine.
                self.assertNotIn(global_viewer_action_group, action.parents)
                found_user_only_actions += 1
            elif global_viewer_action_group not in action.parents:
                self.assertNotIn(global_user_action_group, action.parents)
                self.assertNotIn(user_action_group, action.parents)
        self.assertEqual(found_user_only_actions, len(user_only_action_keys))

    def test_action_groups_are_nested(self):
        # A viewer action is a user action, a user action an admin action.
        found_viewer_actions = found_user_actions = 0
        for (_, namespace_id), action in engine.actions.items():
            namespace = engine.get_namespace(namespace_id)
            in_viewer_group = engine.get_action_group(ActionGroupBasename.VIEWER, namespace) in action.parents
            if in_viewer_group:
                found_viewer_actions += 1
                self.assertIn(engine.get_action_group(ActionGroupBasename.VIEWER), action.parents)
            if in_viewer_group or engine.get_action_group(ActionGroupBasename.USER, namespace) in action.parents:
                found_user_actions += 1
                self.assertIn(engine.get_action_group(ActionGroupBasename.USER, namespace), action.parents)
                self.assertIn(engine.get_action_group(ActionGroupBasename.USER), action.parents)
                self.assertIn(engine.get_action_group(ActionGroupBasename.ADMIN, namespace), action.parents)
                self.assertIn(engine.get_action_group(ActionGroupBasename.ADMIN), action.parents)
        self.assertTrue(found_viewer_actions)
        self.assertGreater(found_user_actions, found_viewer_actions)

    def test_model_default_view_action_groups(self):
        # The model-default actions the engine auto-registers.
        namespace = engine.get_namespace("Inventory")
        for action_id, basenames in (
            ("viewTag", (ActionGroupBasename.ADMIN, ActionGroupBasename.USER, ActionGroupBasename.VIEWER)),
            ("createTag", (ActionGroupBasename.ADMIN,)),
            ("updateTag", (ActionGroupBasename.ADMIN,)),
            ("deleteTag", (ActionGroupBasename.ADMIN,)),
        ):
            action = engine.get_action(action_id, namespace)
            expected = []
            for basename in basenames:
                expected.extend((
                    engine.get_action_group(basename, namespace),
                    engine.get_action_group(basename),
                ))
            self.assertEqual(action.parents, expected)


class PBACEngineRegistrationTestCase(TestCase):
    # Uses an isolated Engine instance per test to avoid polluting the singleton.

    def setUp(self):
        self.engine = Engine()
        self.namespace = self.engine.get_namespace("Inventory")

    def test_register_action_creates(self):
        action = self.engine.register_action(
            "createMachineTag", self.namespace,
            [ActionGroupBasename.ADMIN, ActionGroupBasename.USER],
            applies_to=LEGACY_PERM_APPLIES_TO,
            legacy_perm="inventory.add_machinetag",
        )
        self.assertEqual(self.engine.get_action("createMachineTag", self.namespace), action)
        self.assertEqual(self.engine.legacy_perm_actions["inventory.add_machinetag"], action)
        self.assertEqual(
            action.parents,
            [
                self.engine.get_action_group(ActionGroupBasename.ADMIN, self.namespace),
                self.engine.get_action_group(ActionGroupBasename.ADMIN),
                self.engine.get_action_group(ActionGroupBasename.USER, self.namespace),
                self.engine.get_action_group(ActionGroupBasename.USER),
            ],
        )

    def test_register_action_idempotent(self):
        first = self.engine.register_action(
            "createMachineTag", self.namespace,
            [ActionGroupBasename.ADMIN],
            applies_to=LEGACY_PERM_APPLIES_TO,
            legacy_perm="inventory.add_machinetag",
        )
        second = self.engine.register_action(
            "createMachineTag", self.namespace,
            [ActionGroupBasename.ADMIN],
            applies_to=LEGACY_PERM_APPLIES_TO,
            legacy_perm="inventory.add_machinetag",
        )
        self.assertIs(first, second)

    def test_register_action_stores_help_text(self):
        action = self.engine.register_action(
            "createMachineTag", self.namespace,
            [ActionGroupBasename.ADMIN],
            applies_to=LEGACY_PERM_APPLIES_TO,
            help_text="Add a tag to a machine.",
        )
        self.assertEqual(action.help_text, "Add a tag to a machine.")

    def test_register_action_help_text_defaults_empty(self):
        action = self.engine.register_action(
            "createMachineTag", self.namespace,
            [ActionGroupBasename.ADMIN],
            applies_to=LEGACY_PERM_APPLIES_TO,
        )
        self.assertEqual(action.help_text, "")

    def test_register_action_re_register_with_different_help_text_conflicts(self):
        self.engine.register_action(
            "createMachineTag", self.namespace,
            [ActionGroupBasename.ADMIN],
            applies_to=LEGACY_PERM_APPLIES_TO,
            help_text="Add a tag to a machine.",
        )
        with self.assertRaises(ActionRegistrationConflict):
            self.engine.register_action(
                "createMachineTag", self.namespace,
                [ActionGroupBasename.ADMIN],
                applies_to=LEGACY_PERM_APPLIES_TO,
                help_text="Remove a tag from a machine.",
            )

    def test_register_action_conflicting_groups(self):
        self.engine.register_action(
            "createMachineTag", self.namespace,
            [ActionGroupBasename.ADMIN],
            applies_to=LEGACY_PERM_APPLIES_TO,
        )
        with self.assertRaises(ActionRegistrationConflict):
            self.engine.register_action(
                "createMachineTag", self.namespace,
                [ActionGroupBasename.ADMIN, ActionGroupBasename.USER],
                applies_to=LEGACY_PERM_APPLIES_TO,
            )

    def test_register_action_lookup_after_registration_does_not_mutate(self):
        # Calling register_action a second time with different group_basenames
        # must conflict — empty groups vs non-empty groups counts as different.
        self.engine.register_action(
            "createMachineTag", self.namespace,
            [ActionGroupBasename.ADMIN],
            applies_to=LEGACY_PERM_APPLIES_TO,
        )
        with self.assertRaises(ActionRegistrationConflict):
            self.engine.register_action(
                "createMachineTag", self.namespace,
                [],
                applies_to=LEGACY_PERM_APPLIES_TO,
            )

    def test_register_action_legacy_perm_remap_conflict(self):
        self.engine.register_action(
            "createMachineTag", self.namespace,
            [ActionGroupBasename.ADMIN],
            applies_to=LEGACY_PERM_APPLIES_TO,
            legacy_perm="inventory.add_machinetag",
        )
        with self.assertRaises(ActionRegistrationConflict):
            self.engine.register_action(
                "deleteMachineTag", self.namespace,
                [ActionGroupBasename.ADMIN],
                applies_to=LEGACY_PERM_APPLIES_TO,
                legacy_perm="inventory.add_machinetag",  # same legacy perm, different action
            )

    def test_get_action_missing_raises(self):
        with self.assertRaises(LookupError):
            self.engine.get_action("createMachineTag", self.namespace)

    def test_register_action_legacy_perm_on_rows(self):
        # a legacy perm is a decision on System::"any", which a policy scoped to rows never matches
        with self.assertRaises(ValueError) as cm:
            self.engine.register_action(
                "viewMachine", self.namespace,
                [ActionGroupBasename.ADMIN],
                applies_to=AppliesTo(principals=(USER,), resources=(ResourceType("Machine", self.namespace),)),
                legacy_perm="inventory.view_machine",
            )
        self.assertEqual(cm.exception.args[0],
                         "Action 'viewMachine' takes another resource than System: it cannot have a legacy perm")
        self.assertNotIn(("viewMachine", "Inventory"), self.engine.actions)
        self.assertNotIn("inventory.view_machine", self.engine.legacy_perm_actions)

    def test_register_action_legacy_perm_on_rows_and_system(self):
        # a forbid on the rows would not apply to has_perm()
        with self.assertRaises(ValueError) as cm:
            self.engine.register_action(
                "createMachineTag", self.namespace,
                [ActionGroupBasename.ADMIN],
                applies_to=AppliesTo(principals=(USER,),
                                     resources=(ResourceType("Machine", self.namespace), SYSTEM)),
                legacy_perm="inventory.add_machinetag",
            )
        self.assertEqual(cm.exception.args[0],
                         "Action 'createMachineTag' takes another resource than System: it cannot have a legacy perm")
        self.assertNotIn(("createMachineTag", "Inventory"), self.engine.actions)
        self.assertNotIn("inventory.add_machinetag", self.engine.legacy_perm_actions)

    def test_get_action_returns_registered(self):
        action = self.engine.register_action(
            "createMachineTag", self.namespace,
            [ActionGroupBasename.ADMIN],
            applies_to=LEGACY_PERM_APPLIES_TO,
        )
        self.assertIs(self.engine.get_action("createMachineTag", self.namespace), action)


class PBACEngineEntityTypeRegistryTestCase(TestCase):
    # Isolated Engine() per test — keeps assertions independent of the singleton.

    def setUp(self):
        self.engine = Engine()

    # built-ins

    def test_builtins_registered_on_construction(self):
        # ROLE, USER, SERVICE_ACCOUNT, SYSTEM all get registered when Engine() is
        # constructed. They live at the global (None) namespace.
        for et in (ROLE, USER, SERVICE_ACCOUNT, SYSTEM):
            self.assertIs(self.engine.entity_types[(et.name, None)], et)

    # register_entity_type

    def test_register_entity_type_registers_an_entity_typed_attr(self):
        # a type the schema does not declare makes Cedar refuse the whole schema
        job = ResourceType("Job")
        one_time_job = ResourceType("OneTimeJob", attrs={"job": AttrSpec(job)})
        self.engine.register_entity_type(one_time_job)
        self.assertIs(self.engine.entity_types[("Job", None)], job)

    def test_register_action_registers_an_entity_typed_context_attr(self):
        # a type named only in a context is missing from the schema just the same
        widget = ResourceType("Widget")
        self.engine.register_action(
            "useWidget", self.engine.get_namespace("Inventory"), [ActionGroupBasename.ADMIN],
            AppliesTo(principals=(USER,), resources=(SYSTEM,),
                      context={"widget": AttrSpec(widget)}),
        )
        self.assertIs(self.engine.entity_types[("Widget", None)], widget)

    def test_register_action_registers_through_a_context_set(self):
        widget = ResourceType("Widget")
        self.engine.register_action(
            "useWidgets", self.engine.get_namespace("Inventory"), [ActionGroupBasename.ADMIN],
            AppliesTo(principals=(USER,), resources=(SYSTEM,),
                      context={"widgets": AttrSpec(SetOf(widget))}),
        )
        self.assertIs(self.engine.entity_types[("Widget", None)], widget)

    def test_register_action_with_no_context_registers_nothing_extra(self):
        before = set(self.engine.entity_types)
        self.engine.register_action(
            "plainAction", self.engine.get_namespace("Inventory"), [ActionGroupBasename.ADMIN],
            AppliesTo(principals=(USER,), resources=(SYSTEM,)),
        )
        self.assertIsNone(
            self.engine.actions[("plainAction", "Inventory")].applies_to.context)
        self.assertEqual(set(self.engine.entity_types) - before, set())

    def test_register_entity_type_registers_through_a_set(self):
        tag = ResourceType("Tag")
        machine = ResourceType("Machine", attrs={"tags": AttrSpec(SetOf(tag))})
        self.engine.register_entity_type(machine)
        self.assertIs(self.engine.entity_types[("Tag", None)], tag)

    def test_register_entity_type_registers_through_a_record(self):
        tag = ResourceType("Tag")
        machine = ResourceType(
            "Machine",
            attrs={"scope": AttrSpec(RecordOf({"tag": AttrSpec(tag), "name": AttrSpec(str)}))},
        )
        self.engine.register_entity_type(machine)
        self.assertIs(self.engine.entity_types[("Tag", None)], tag)

    def test_register_entity_type_registers_through_a_set_of_records(self):
        tag = ResourceType("Tag")
        machine = ResourceType(
            "Machine",
            attrs={"scopes": AttrSpec(SetOf(RecordOf({"tag": AttrSpec(tag)})))},
        )
        self.engine.register_entity_type(machine)
        self.assertIs(self.engine.entity_types[("Tag", None)], tag)

    def test_register_entity_type_survives_a_self_referential_attr(self):
        job = ResourceType("Job")
        job.attrs["parent"] = AttrSpec(job)
        self.engine.register_entity_type(job)
        self.assertIs(self.engine.entity_types[("Job", None)], job)

    def test_register_entity_type_ignores_a_primitive_attr(self):
        before = set(self.engine.entity_types)
        machine = ResourceType("Machine", attrs={"serial_number": AttrSpec(str)})
        self.engine.register_entity_type(machine)
        self.assertEqual(set(self.engine.entity_types) - before, {("Machine", None)})

    def test_iter_entity_types_refuses_a_type_it_does_not_know(self):
        with self.assertRaises(TypeError) as cm:
            list(iter_entity_types(object()))
        self.assertIn("Unsupported attribute type", cm.exception.args[0])

    def test_register_entity_type_idempotent(self):
        machine = ResourceType("Machine")
        first = self.engine.register_entity_type(machine)
        second = self.engine.register_entity_type(machine)
        self.assertIs(first, machine)
        self.assertIs(second, machine)

    def test_register_entity_type_recurses_on_parents(self):
        mbu = ResourceType("MetaBusinessUnit")
        machine = ResourceType("Machine", parents=(mbu,))
        self.engine.register_entity_type(machine)
        self.assertIs(self.engine.entity_types[("MetaBusinessUnit", None)], mbu)
        self.assertIs(self.engine.entity_types[("Machine", None)], machine)

    def test_register_entity_type_conflict(self):
        self.engine.register_entity_type(ResourceType("Machine"))
        with self.assertRaises(EntityTypeConflict):
            self.engine.register_entity_type(ResourceType("Machine"))

    # register_action(applies_to=...)

    def test_register_action_stores_applies_to(self):
        machine = ResourceType("Machine")
        applies_to = AppliesTo(
            principals=(USER, SERVICE_ACCOUNT),
            resources=(machine,),
            context={"tagName": AttrSpec(str)},
        )
        action = self.engine.register_action(
            "createMachineTag", self.engine.get_namespace("Inventory"),
            [ActionGroupBasename.ADMIN],
            applies_to=applies_to,
        )
        self.assertIs(action.applies_to, applies_to)

    def test_register_action_auto_registers_referenced_entity_types(self):
        mbu = ResourceType("MetaBusinessUnit")
        machine = ResourceType("Machine", parents=(mbu,))
        applies_to = AppliesTo(principals=(USER,), resources=(machine,))
        self.engine.register_action(
            "createMachineTag", self.engine.get_namespace("Inventory"),
            [ActionGroupBasename.ADMIN],
            applies_to=applies_to,
        )
        self.assertIs(self.engine.entity_types[("Machine", None)], machine)
        self.assertIs(self.engine.entity_types[("MetaBusinessUnit", None)], mbu)

    def test_register_action_re_register_with_different_applies_to_conflicts(self):
        machine = ResourceType("Machine")
        ns = self.engine.get_namespace("Inventory")
        self.engine.register_action(
            "createMachineTag", ns,
            [ActionGroupBasename.ADMIN],
            applies_to=AppliesTo(principals=(USER,), resources=(machine,)),
        )
        with self.assertRaises(ActionRegistrationConflict):
            self.engine.register_action(
                "createMachineTag", ns,
                [ActionGroupBasename.ADMIN],
                applies_to=AppliesTo(principals=(USER,), resources=(SYSTEM,)),
            )

    def test_register_action_re_register_with_none_applies_to_conflicts_with_existing(self):
        # Once an action has applies_to, re-registering without it must error —
        # silently dropping the metadata would defeat the schema generator.
        ns = self.engine.get_namespace("Inventory")
        self.engine.register_action(
            "createMachineTag", ns,
            [ActionGroupBasename.ADMIN],
            applies_to=LEGACY_PERM_APPLIES_TO,
        )
        with self.assertRaises(ActionRegistrationConflict):
            self.engine.register_action(
                "createMachineTag", ns,
                [ActionGroupBasename.ADMIN],
                applies_to=None,
            )

    def test_register_action_requires_applies_to(self):
        # applies_to is keyword-only and required; the schema generator needs
        # every action to declare its principals/resources/context.
        with self.assertRaises(TypeError):
            self.engine.register_action(
                "yoloAction", self.engine.get_namespace("Inventory"),
                [ActionGroupBasename.ADMIN],
            )


class PBACEngineDeferredRegistrationTestCase(SimpleTestCase):
    # Isolated Engine() per test: the registration of the singleton is closed.

    def setUp(self):
        self.engine = Engine()
        self.namespace = self.engine.get_namespace("Inventory")

    @staticmethod
    def applies_to_machine(engine):
        return AppliesTo(principals=(USER,), resources=(engine.entity_types[("Machine", "Inventory")],))

    def register_view_machine_deferred(self, **kwargs):
        kwargs.setdefault("applies_to", self.applies_to_machine)
        return self.engine.register_action_deferred(
            "viewMachine", self.namespace, [ActionGroupBasename.ADMIN], **kwargs
        )

    # register_action with a callable

    def test_register_action_resolves_a_callable_at_once(self):
        machine = self.engine.register_entity_type(ResourceType("Machine", self.namespace))
        resolved_with = []

        def applies_to(engine):
            resolved_with.append(engine)
            return self.applies_to_machine(engine)

        action = self.engine.register_action(
            "viewMachine", self.namespace, [ActionGroupBasename.ADMIN], applies_to=applies_to
        )
        self.assertEqual(resolved_with, [self.engine])
        self.assertEqual(action.applies_to, AppliesTo(principals=(USER,), resources=(machine,)))

    def test_register_action_re_register_with_the_same_callable(self):
        self.engine.register_entity_type(ResourceType("Machine", self.namespace))
        first, second = (
            self.engine.register_action(
                "viewMachine", self.namespace, [ActionGroupBasename.ADMIN], applies_to=self.applies_to_machine
            ) for _ in range(2)
        )
        self.assertIs(first, second)

    def test_register_action_legacy_perm_on_rows_from_a_callable(self):
        self.engine.register_entity_type(ResourceType("Machine", self.namespace))
        with self.assertRaises(ValueError) as cm:
            self.engine.register_action(
                "viewMachine", self.namespace, [ActionGroupBasename.ADMIN],
                applies_to=self.applies_to_machine, legacy_perm="inventory.view_machine",
            )
        self.assertEqual(cm.exception.args[0],
                         "Action 'viewMachine' takes another resource than System: it cannot have a legacy perm")

    # register_action_deferred

    def test_deferred_action_on_a_type_registered_later(self):
        self.assertIsNone(self.register_view_machine_deferred(help_text="View a machine."))
        with self.assertRaises(LookupError):
            self.engine.get_action("viewMachine", self.namespace)
        machine = self.engine.register_entity_type(ResourceType("Machine", self.namespace))
        self.engine.close_registration()
        action = self.engine.get_action("viewMachine", self.namespace)
        self.assertEqual(action.applies_to.resources, (machine,))
        self.assertEqual(action.help_text, "View a machine.")
        self.assertEqual(
            action.parents,
            [self.engine.get_action_group(ActionGroupBasename.ADMIN, self.namespace),
             self.engine.get_action_group(ActionGroupBasename.ADMIN)]
        )
        schema_action = self.engine.cedar_schema_json["Inventory"]["actions"]["viewMachine"]
        self.assertEqual(schema_action["appliesTo"]["resourceTypes"], ["Inventory::Machine"])

    def test_deferred_action_without_callable(self):
        self.engine.register_action_deferred(
            "createMachineTag", self.namespace, [ActionGroupBasename.ADMIN],
            LEGACY_PERM_APPLIES_TO, legacy_perm="inventory.add_machinetag",
        )
        self.assertEqual(self.engine.legacy_perm_actions, {})
        self.engine.close_registration()
        self.assertEqual(self.engine.legacy_perm_actions,
                         {"inventory.add_machinetag": self.engine.get_action("createMachineTag", self.namespace)})

    def test_deferred_action_re_register_with_the_same_callable(self):
        self.register_view_machine_deferred()
        self.register_view_machine_deferred()
        self.engine.register_entity_type(ResourceType("Machine", self.namespace))
        self.engine.close_registration()
        self.assertEqual(list(self.engine.actions), [("viewMachine", "Inventory")])

    def test_deferred_action_conflict_is_raised_at_close(self):
        self.register_view_machine_deferred(help_text="View a machine.")
        self.register_view_machine_deferred(help_text="Another text.")
        self.engine.register_entity_type(ResourceType("Machine", self.namespace))
        with self.assertRaises(ActionRegistrationConflict):
            self.engine.close_registration()
        self.assertFalse(self.engine.registration_closed)

    def test_callable_that_defers_another_action(self):
        def applies_to(engine):
            self.register_view_machine_deferred()
            return LEGACY_PERM_APPLIES_TO

        self.engine.register_entity_type(ResourceType("Machine", self.namespace))
        self.engine.register_action_deferred("yolo", self.namespace, [ActionGroupBasename.ADMIN], applies_to)
        self.engine.close_registration()
        self.assertEqual(list(self.engine.actions), [("yolo", "Inventory"), ("viewMachine", "Inventory")])

    # close_registration

    def test_register_action_after_close(self):
        self.engine.close_registration()
        with self.assertRaises(RegistrationStateError) as cm:
            self.engine.register_action(
                "createMachineTag", self.namespace, [ActionGroupBasename.ADMIN], LEGACY_PERM_APPLIES_TO
            )
        self.assertEqual(
            cm.exception.args[0],
            "Cannot register action 'createMachineTag' in namespace 'Inventory': the PBAC registration is closed. "
            "Register it in the pbac module of its app."
        )
        self.assertEqual(self.engine.actions, {})
        self.assertEqual(self.engine.action_groups, {})

    def test_register_action_deferred_after_close(self):
        self.engine.close_registration()
        with self.assertRaises(RegistrationStateError):
            self.register_view_machine_deferred()

    def test_register_entity_type_after_close(self):
        machine = self.engine.register_entity_type(ResourceType("Machine", self.namespace))
        self.engine.close_registration()
        self.assertIs(self.engine.register_entity_type(machine), machine)
        with self.assertRaises(RegistrationStateError) as cm:
            self.engine.register_entity_type(ResourceType("Tag", self.namespace))
        self.assertEqual(
            cm.exception.args[0],
            "Cannot register entity type 'Inventory::Tag': the PBAC registration is closed. "
            "Register it in the pbac module of its app."
        )
        self.assertNotIn(("Tag", "Inventory"), self.engine.entity_types)

    def test_close_registration_twice(self):
        self.engine.register_entity_type(ResourceType("Machine", self.namespace))
        self.register_view_machine_deferred()
        self.engine.close_registration()
        action = self.engine.get_action("viewMachine", self.namespace)
        self.engine.close_registration()
        self.assertIs(self.engine.get_action("viewMachine", self.namespace), action)

    def test_cedar_schema_json_before_close(self):
        with self.assertRaises(RegistrationStateError) as cm:
            self.engine.cedar_schema_json
        self.assertEqual(cm.exception.args[0],
                         "Cannot build the Cedar schema: the PBAC registration is not closed.")
        self.engine.register_entity_type(ResourceType("Machine", self.namespace))
        self.engine.close_registration()
        self.assertIn("Machine", self.engine.cedar_schema_json["Inventory"]["entityTypes"])


class PBACEngineSingletonAppliesToTestCase(TestCase):
    # Smoke-tests on the real `engine` singleton: every registered action
    # carries applies_to (PR B onwards, applies_to is required at
    # registration time).

    def test_every_action_has_applies_to(self):
        for (action_id, ns_id), action in engine.actions.items():
            self.assertIsNotNone(
                action.applies_to,
                f"{ns_id}::Action::\"{action_id}\" missing applies_to",
            )

    def test_every_module_legacy_perm_action_has_applies_to(self):
        # Module-level NOOP actions are always auto-registered.
        for app_label, action in engine.module_legacy_perm_actions.items():
            self.assertEqual(
                action.applies_to, LEGACY_PERM_APPLIES_TO,
                f"{app_label!r} -> {action!r} missing LEGACY_PERM_APPLIES_TO",
            )

    def test_every_module_legacy_perm_action_has_help_text(self):
        # The NOOP actions are the only ones an operator cannot guess from
        # their id, so they must carry the prose.
        for app_label, action in engine.module_legacy_perm_actions.items():
            self.assertTrue(action.help_text, f"{app_label!r} -> {action!r} missing help_text")

    def test_every_typed_action_has_help_text(self):
        # an action built from LEGACY_PERM_APPLIES_TO has nothing to document. Any other action
        # is typed on purpose, and a policy author reads its context in the schema browser.
        for action in engine.actions.values():
            if action.applies_to is LEGACY_PERM_APPLIES_TO:
                continue
            self.assertTrue(action.help_text, f"{action!r} missing help_text")
            for name, spec in (action.applies_to.context or {}).items():
                self.assertTrue(spec.help_text, f"{action!r} context.{name} missing help_text")

    def test_noop_action_belongs_to_admin_user_and_viewer_groups(self):
        # has_module_perms only grants when the user matches the NOOP
        # action, so NOOP has to be in every action group: an admin-only
        # policy that grants ``Action::"GlobalAdminActions"`` must still
        # let the user see the module's navigation entries.
        for app_label, action in engine.module_legacy_perm_actions.items():
            parent_ids = {p.id for p in action.parents}
            for expected in (
                "AdminActions", "UserActions", "ViewerActions",
                "GlobalAdminActions", "GlobalUserActions", "GlobalViewerActions",
            ):
                self.assertIn(
                    expected, parent_ids,
                    f"{app_label!r} NOOP missing {expected!r} in parents={parent_ids!r}",
                )

    def test_system_entity_type_registered(self):
        self.assertIs(engine.entity_types[("System", None)], SYSTEM)

    def test_user_entity_type_registered(self):
        self.assertIs(engine.entity_types[("User", None)], USER)

    def test_service_account_entity_type_registered(self):
        self.assertIs(engine.entity_types[("ServiceAccount", None)], SERVICE_ACCOUNT)

    def test_container_entity_types_registered(self):
        # no action takes these types: their apps register them for the types of the other apps
        for namespace_id, name, parents in (
            ("Incidents", "Incident", []),
            ("Inventory", "JMESPathCheck", []),
            ("Monolith", "PkgInfoName", []),
            ("Munki", "Configuration", []),
            ("Munki", "ScriptCheck", []),
            ("Osquery", "Query", []),
            ("Probes", "ProbeSource", []),
            ("Puppet", "Instance", ["Inventory::MetaBusinessUnit"]),
            ("WorkspaceONE", "Instance", ["Inventory::MetaBusinessUnit"]),
        ):
            with self.subTest(namespace_id=namespace_id, name=name):
                et = engine.entity_types[(name, namespace_id)]
                self.assertEqual([parent.qualified_name for parent in et.parents], parents)
                self.assertEqual(et.attrs, {})

    def test_role_entity_type_registered(self):
        self.assertIs(engine.entity_types[("Role", None)], ROLE)

    def test_inventory_entity_types_registered_from_contrib_pbac(self):
        # inventory/pbac.py declares MACHINE_RESOURCE_TYPE in [MetaBusinessUnit]
        # and the create/delete actions reference both, so registering those
        # actions auto-registers the two entity types.
        self.assertEqual(engine.entity_types[("Machine", "Inventory")].name, "Machine")
        self.assertEqual(engine.entity_types[("MetaBusinessUnit", "Inventory")].name, "MetaBusinessUnit")

    def test_machine_tag_write_actions_take_the_machine_only(self):
        # no legacy perm: a decision on System::"any" would skip a forbid on a meta business unit
        namespace = engine.get_namespace("Inventory")
        for action_id, legacy_perm in (("createMachineTag", "inventory.add_machinetag"),
                                       ("deleteMachineTag", "inventory.delete_machinetag")):
            action = engine.get_action(action_id, namespace)
            self.assertEqual({r.name for r in action.applies_to.resources}, {"Machine"})
            self.assertNotIn(legacy_perm, engine.legacy_perm_actions)

    def test_tag_any_machine_action(self):
        # the mass tagging API needs Admin-only createTag and createTaxonomy, so the reach stays the same
        namespace = engine.get_namespace("Inventory")
        action = engine.get_action("tagAnyMachine", namespace)
        self.assertEqual(action.parents, [engine.get_action_group(ActionGroupBasename.ADMIN, namespace),
                                          engine.get_action_group(ActionGroupBasename.ADMIN)])
        self.assertEqual([r.name for r in action.applies_to.resources], ["Tag"])
        self.assertIsNone(action.applies_to.context)
        self.assertNotIn(action, engine.legacy_perm_actions.values())
        tag_type = engine.entity_types[("Tag", "Inventory")]
        taxonomy_type = engine.entity_types[("Taxonomy", "Inventory")]
        self.assertEqual(tag_type.parents, (taxonomy_type,))
        self.assertEqual(taxonomy_type.parents, ())
        for entity_type in (tag_type, taxonomy_type):
            self.assertEqual(list(entity_type.attrs), ["name"])
            self.assertTrue(entity_type.attrs["name"].required)

    def test_view_machine_tag_action_belongs_to_admin_user_and_viewer_groups(self):
        # viewMachineTag is read-only, so — like every model-default view*
        # action the engine auto-registers — it must sit in the Viewer group,
        # at both the namespace-scoped and global level. A viewer-only policy
        # has to grant it.
        action = engine.legacy_perm_actions["inventory.view_machinetag"]
        namespace = engine.get_namespace("Inventory")
        for basename in (ActionGroupBasename.ADMIN, ActionGroupBasename.USER, ActionGroupBasename.VIEWER):
            self.assertIn(engine.get_action_group(basename, namespace), action.parents)
            self.assertIn(engine.get_action_group(basename), action.parents)

    def test_view_policy_action_belongs_to_admin_groups_only(self):
        action = engine.legacy_perm_actions["accounts.view_policy"]
        namespace = engine.get_namespace("Accounts")
        self.assertEqual(
            set(action.parents),
            {engine.get_action_group(ActionGroupBasename.ADMIN, namespace),
             engine.get_action_group(ActionGroupBasename.ADMIN)},
        )

    def test_mutating_machine_tag_actions_excluded_from_viewer_group(self):
        # The flip side of the fix: create/deleteMachineTag mutate, so a viewer
        # must never reach them. Guards against someone copy-pasting the viewer
        # basename onto the wrong action.
        namespace = engine.get_namespace("Inventory")
        viewer_groups = (
            engine.get_action_group(ActionGroupBasename.VIEWER, namespace),
            engine.get_action_group(ActionGroupBasename.VIEWER),
        )
        for action_id in ("createMachineTag", "deleteMachineTag"):
            action = engine.get_action(action_id, namespace)
            for group in viewer_groups:
                self.assertNotIn(group, action.parents)


class PBACDefaultPermissionGroupsTestCase(TestCase):
    @staticmethod
    def _model(default_permissions=("add", "change", "delete", "view"), **attrs):
        return type("Thing", (), {
            "_meta": SimpleNamespace(label="tests.Thing", default_permissions=default_permissions),
            **attrs,
        })

    def test_defaults(self):
        self.assertEqual(
            get_default_permission_groups(self._model()),
            {"add": (ActionGroupBasename.ADMIN,),
             "change": (ActionGroupBasename.ADMIN,),
             "delete": (ActionGroupBasename.ADMIN,),
             "view": (ActionGroupBasename.ADMIN, ActionGroupBasename.USER, ActionGroupBasename.VIEWER)},
        )

    def test_overrides(self):
        model = self._model(pbac_default_permission_groups={"add": None, "view": (ActionGroupBasename.ADMIN,)})
        groups = get_default_permission_groups(model)
        self.assertIsNone(groups["add"])
        self.assertEqual(groups["change"], (ActionGroupBasename.ADMIN,))
        self.assertEqual(groups["view"], (ActionGroupBasename.ADMIN,))

    def test_operation_without_default_permission(self):
        model = self._model(default_permissions=("add", "change", "delete"),
                            pbac_default_permission_groups={"view": (ActionGroupBasename.ADMIN,)})
        with self.assertRaisesMessage(DefaultPermissionGroupsError, "tests.Thing: no 'view' default permission"):
            get_default_permission_groups(model)

    def test_unknown_default_permission(self):
        with self.assertRaisesMessage(DefaultPermissionGroupsError,
                                      "tests.Thing: unknown default permission 'publish'"):
            get_default_permission_groups(self._model(default_permissions=("publish",)))

    def test_invalid_groups(self):
        for group_basenames in ((), ("Admin",), [None]):
            model = self._model(pbac_default_permission_groups={"view": group_basenames})
            with self.subTest(group_basenames=group_basenames), \
                 self.assertRaisesMessage(DefaultPermissionGroupsError,
                                          "tests.Thing: 'view' needs None or ActionGroupBasename members"):
                get_default_permission_groups(model)

    def test_every_model_setting_is_valid(self):
        from django.apps import apps
        for model in apps.get_models():
            get_default_permission_groups(model)

    def test_policy_writes_have_no_action(self):
        for operation in ("add", "change", "delete"):
            self.assertNotIn(f"accounts.{operation}_policy", engine.legacy_perm_actions)
