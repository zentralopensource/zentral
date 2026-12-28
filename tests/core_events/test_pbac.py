from unittest.mock import patch
import uuid

from django.apps import apps
from django.contrib.auth.models import Group
from django.core.exceptions import ValidationError
from django.test import SimpleTestCase, TestCase
from django.utils.crypto import get_random_string

from accounts.models import Policy, User
from pbac.engine import ActionGroupBasename, Engine, engine
from pbac.entities import Principal, Request, Resource
from pbac.types import SERVICE_ACCOUNT, USER, PrimitiveType, SetOf
from zentral.core.events.pbac import (get_event_app_configs, get_event_container_types, get_restricted_models,
                                      get_shared_event_container_types, register_event_actions)
from zentral.core.incidents.pbac import INCIDENT_RESOURCE_TYPE
from zentral.core.probes.pbac import PROBE_SOURCE_RESOURCE_TYPE


MODULES = (
    "Accounts", "ComplianceChecks", "GoogleWorkspace", "Incidents", "Intune", "Inventory", "Jamf", "MDM", "Monolith",
    "Munki", "Osquery", "Probes", "Puppet", "Realms", "Santa", "Stores", "Turbo", "WorkspaceONE",
)
RESTRICTED_MODELS = {
    "Accounts": ["accounts.oidcapitokenissuer", "accounts.policy"],
    "Monolith": ["monolith.pkginfo"],
}
EVENT_ACTION_IDS = ("viewEvent", "viewRestrictedEvent")
SHARED_CONTAINERS = ("Inventory::Machine", "Inventory::MetaBusinessUnit")
CONTAINERS = {
    "Incidents": ("Incidents::Incident",),
    "Inventory": ("Inventory::JMESPathCheck",),
    "Monolith": ("Monolith::Repository", "Monolith::PkgInfoName"),
    "Munki": ("Munki::Configuration", "Munki::ScriptCheck"),
    "Osquery": ("Osquery::Query",),
    "Probes": ("Probes::ProbeSource",),
    "Puppet": ("Puppet::Instance",),
    "Santa": ("Santa::Configuration",),
    "WorkspaceONE": ("WorkspaceONE::Instance",),
}


class EventsPBACRegistrationTestCase(SimpleTestCase):
    def test_one_action_for_each_module_and_root(self):
        self.assertEqual({namespace_id for action_id, namespace_id in engine.actions if action_id == "viewEvent"},
                         set(MODULES + ("Root",)))

    def test_module_action_groups(self):
        for module in MODULES:
            with self.subTest(module=module):
                action = engine.get_action("viewEvent", engine.get_namespace(module))
                self.assertEqual([str(group) for group in action.parents],
                                 [f'{module}::Action::"AdminActions"', 'Action::"GlobalAdminActions"',
                                  f'{module}::Action::"UserActions"', 'Action::"GlobalUserActions"'])

    def test_restricted_action_groups(self):
        self.assertEqual({namespace_id for action_id, namespace_id in engine.actions
                          if action_id == "viewRestrictedEvent"},
                         set(RESTRICTED_MODELS))
        for module in RESTRICTED_MODELS:
            with self.subTest(module=module):
                action = engine.get_action("viewRestrictedEvent", engine.get_namespace(module))
                self.assertEqual([str(group) for group in action.parents],
                                 [f'{module}::Action::"AdminActions"', 'Action::"GlobalAdminActions"'])

    def test_restricted_models(self):
        for app_config in get_event_app_configs():
            module = engine.get_app_config_namespace(app_config).id
            with self.subTest(module=module):
                restricted_models = RESTRICTED_MODELS.get(module, [])
                self.assertEqual(get_restricted_models(app_config), restricted_models)
                view_event = engine.get_action("viewEvent", engine.get_namespace(module))
                if not restricted_models:
                    self.assertEqual(view_event.help_text, "Read the events of the module.")
                    continue
                view_restricted_event = engine.get_action("viewRestrictedEvent", engine.get_namespace(module))
                for model in restricted_models:
                    self.assertIn(model, view_event.help_text)
                    self.assertIn(model, view_restricted_event.help_text)

    def test_audit_events_of_the_models_that_only_the_admin_groups_view(self):
        models = [model for model in apps.get_models()
                  if hasattr(model, "serialize_for_event")
                  and getattr(model, "pbac_default_permission_groups", {}).get("view") == (ActionGroupBasename.ADMIN,)]
        self.assertIn(Policy, models)
        for model in models:
            with self.subTest(model=model._meta.label_lower):
                self.assertTrue(getattr(model, "restricted_audit_events", False))

    def test_root_action_groups(self):
        action = engine.get_action("viewEvent", engine.get_namespace("Root"))
        self.assertEqual([str(group) for group in action.parents],
                         ['Root::Action::"AdminActions"', 'Action::"GlobalAdminActions"'])

    def test_actions_take_the_events_of_their_module_only(self):
        event_types = {namespace_id: event_type for (name, namespace_id), event_type in engine.entity_types.items()
                       if name == "Event"}
        self.assertEqual(set(event_types), set(MODULES + ("Root",)))
        for (action_id, namespace_id), action in engine.actions.items():
            if action_id in EVENT_ACTION_IDS:
                self.assertEqual(action.applies_to.principals, (USER, SERVICE_ACCOUNT))
                self.assertEqual(action.applies_to.resources, (event_types[namespace_id],))
                self.assertEqual(action.applies_to.context, {})
            else:
                self.assertTrue(set(event_types.values()).isdisjoint(action.applies_to.resources))

    def test_no_legacy_perm(self):
        self.assertEqual([perm for perm, action in engine.legacy_perm_actions.items()
                          if action.id in EVENT_ACTION_IDS], [])

    def test_event_resource_types(self):
        for module in MODULES + ("Root",):
            with self.subTest(module=module):
                event_type = engine.entity_types[("Event", module)]
                self.assertEqual(tuple(parent.qualified_name for parent in event_type.parents),
                                 SHARED_CONTAINERS + CONTAINERS.get(module, ()))
                self.assertEqual({name: attr.type for name, attr in event_type.attrs.items()},
                                 {"type": PrimitiveType.STRING,
                                  "tags": SetOf(PrimitiveType.STRING),
                                  "probes": SetOf(PROBE_SOURCE_RESOURCE_TYPE),
                                  "incidents": SetOf(INCIDENT_RESOURCE_TYPE)})
                for name, attr in event_type.attrs.items():
                    self.assertTrue(attr.required, name)
                    self.assertTrue(attr.help_text, name)

    def test_an_app_declares_its_own_containers_only(self):
        for app_config in apps.get_app_configs():
            for container_type in get_event_container_types(app_config):
                with self.subTest(app=app_config.label, container=container_type.qualified_name):
                    self.assertEqual(container_type.namespace, engine.get_app_config_namespace(app_config))

    def test_containers_of_an_app_without_declaration(self):
        # an app without a pbac module, and an app with one
        for label in ("contenttypes", "turbo"):
            with self.subTest(label=label):
                self.assertEqual(get_event_container_types(apps.get_app_config(label)), ())

    @patch("zentral.core.events.pbac.apps.get_app_configs")
    def test_shared_containers_of_the_installed_apps_only(self, get_app_configs):
        get_app_configs.return_value = [apps.get_app_config(label) for label in ("contenttypes", "santa")]
        self.assertEqual(get_shared_event_container_types(), ())

    @patch("zentral.core.events.pbac.get_event_app_configs")
    def test_register_event_actions_installed_apps_only(self, get_event_app_configs):
        get_event_app_configs.return_value = [apps.get_app_config("santa")]
        test_engine = Engine()
        register_event_actions(test_engine)
        test_engine.close_registration()
        self.assertEqual(sorted(test_engine.actions), [("viewEvent", "Root"), ("viewEvent", "Santa")])
        self.assertEqual(sorted(entity_type.qualified_name for entity_type in test_engine.entity_types.values()
                                if entity_type.namespace),
                         ["Incidents::Incident", "Inventory::Machine", "Inventory::MetaBusinessUnit",
                          "Probes::ProbeSource", "Root::Event", "Santa::Configuration", "Santa::Event"])
        # Cedar accepts the schema
        self.assertIn("Event", test_engine.cedar_schema_json["Santa"]["entityTypes"])

    @patch("zentral.core.events.pbac.event_types", {})
    def test_modules_with_audit_events_only(self):
        labels = [app_config.label for app_config in get_event_app_configs()]
        self.assertIn("stores", labels)
        # no model with audit events, only event types
        self.assertNotIn("jamf", labels)

    def test_event_type_out_of_the_apps(self):
        class YoloEvent:
            pass

        YoloEvent.__module__ = "yolo.fomo"
        with patch("zentral.core.events.pbac.event_types", {}):
            expected_app_configs = get_event_app_configs()
        with patch("zentral.core.events.pbac.event_types", {"yolo": YoloEvent}):
            self.assertEqual(get_event_app_configs(), expected_app_configs)


class EventsPBACPolicyTestCase(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.user = User.objects.create_user(get_random_string(12), "godzilla@zentral.io", get_random_string(12))
        cls.group = Group.objects.create(name=get_random_string(12))
        cls.user.groups.set([cls.group])

    def _policy(self, action, resource="resource", condition=""):
        policy = Policy(
            name=get_random_string(12),
            source=f'permit (principal in Role::"{self.group.pk}", {action}, {resource}) {condition};',
        )
        policy.full_clean()
        policy.save()

    def _can_view(self, module, containers=(), event_type="yolo", tags=(), probes=(), incidents=(),
                  action_id="viewEvent"):
        parents = []
        for qualified_name, pk in containers:
            namespace_id, name = qualified_name.split("::")
            parents.append(Resource(name, pk, engine.get_namespace(namespace_id)))
        event = Resource("Event", f"{uuid.uuid4()}|0", engine.get_namespace(module), parents,
                         {"type": event_type, "tags": list(tags),
                          "probes": [Resource("ProbeSource", pk, engine.get_namespace("Probes")) for pk in probes],
                          "incidents": [Resource("Incident", pk, engine.get_namespace("Incidents"))
                                        for pk in incidents]})
        request = Request(Principal.from_user(self.user),
                          engine.get_action(action_id, engine.get_namespace(module)), event)
        engine.authorize_request(request)
        return request.is_authorized

    def _visible_modules(self):
        return {module for module in MODULES + ("Root",) if self._can_view(module)}

    def _visible_restricted_modules(self):
        return {module for module in RESTRICTED_MODELS if self._can_view(module, action_id="viewRestrictedEvent")}

    # groups

    def test_no_policy(self):
        self.assertEqual(self._visible_modules(), set())
        self.assertEqual(self._visible_restricted_modules(), set())

    def test_viewer_actions(self):
        self._policy('action in Action::"GlobalViewerActions"')
        self.assertEqual(self._visible_modules(), set())
        self.assertEqual(self._visible_restricted_modules(), set())

    def test_module_user_actions(self):
        self._policy('action in Santa::Action::"UserActions"')
        self.assertEqual(self._visible_modules(), {"Santa"})

    def test_module_with_restricted_events_user_actions(self):
        self._policy('action in Monolith::Action::"UserActions"')
        self.assertEqual(self._visible_modules(), {"Monolith"})
        self.assertEqual(self._visible_restricted_modules(), set())

    def test_module_with_restricted_events_admin_actions(self):
        self._policy('action in Monolith::Action::"AdminActions"')
        self.assertEqual(self._visible_modules(), {"Monolith"})
        self.assertEqual(self._visible_restricted_modules(), {"Monolith"})

    def test_restricted_action_does_not_give_the_other_events(self):
        self._policy('action == Accounts::Action::"viewRestrictedEvent"')
        self.assertEqual(self._visible_modules(), set())
        self.assertEqual(self._visible_restricted_modules(), {"Accounts"})

    def test_global_user_actions(self):
        self._policy('action in Action::"GlobalUserActions"')
        self.assertEqual(self._visible_modules(), set(MODULES))
        self.assertEqual(self._visible_restricted_modules(), set())

    def test_global_admin_actions(self):
        self._policy('action in Action::"GlobalAdminActions"')
        self.assertEqual(self._visible_modules(), set(MODULES + ("Root",)))
        self.assertEqual(self._visible_restricted_modules(), set(RESTRICTED_MODELS))

    def test_root_admin_actions(self):
        self._policy('action in Root::Action::"AdminActions"')
        self.assertEqual(self._visible_modules(), {"Root"})
        self.assertEqual(self._visible_restricted_modules(), set())

    # scopes

    def _test_containers(self, module, containers, action_id="viewEvent"):
        for container in containers:
            with self.subTest(module=module, container=container):
                Policy.objects.all().delete()
                self._policy(f'action == {module}::Action::"{action_id}"', f'resource in {container}::"3"')
                self.assertTrue(self._can_view(module, [(container, "3")], action_id=action_id))
                self.assertFalse(self._can_view(module, [(container, "4")], action_id=action_id))
                self.assertFalse(self._can_view(module, action_id=action_id))

    def test_containers(self):
        for module, containers in CONTAINERS.items():
            self._test_containers(module, containers)

    def test_shared_containers(self):
        for module in ("Jamf", "Santa", "Root"):
            self._test_containers(module, SHARED_CONTAINERS)

    def test_restricted_events_containers(self):
        self._test_containers("Monolith", SHARED_CONTAINERS + CONTAINERS["Monolith"], "viewRestrictedEvent")

    def test_user_actions_on_a_container_give_its_events(self):
        self._policy('action in Santa::Action::"UserActions"', 'resource in Santa::Configuration::"3"')
        self.assertTrue(self._can_view("Santa", [("Santa::Configuration", "3")]))
        self.assertFalse(self._can_view("Santa", [("Santa::Configuration", "4")]))

    def test_events_of_every_module_in_a_meta_business_unit(self):
        self._policy('action in Action::"GlobalUserActions"', 'resource in Inventory::MetaBusinessUnit::"3"',
                     'when {resource has tags && resource.tags.contains("fomo")}')
        for module in MODULES:
            with self.subTest(module=module):
                self.assertTrue(self._can_view(module, [("Inventory::MetaBusinessUnit", "3")], tags=["fomo"]))
                self.assertFalse(self._can_view(module, [("Inventory::MetaBusinessUnit", "4")], tags=["fomo"]))
                self.assertFalse(self._can_view(module, [("Inventory::MetaBusinessUnit", "3")]))
        # only the events have tags
        self.assertFalse(self.user.has_perm("santa.view_configuration"))

    def test_type(self):
        self._policy('action == Santa::Action::"viewEvent"', condition='when {resource.type == "santa_event"}')
        self.assertTrue(self._can_view("Santa", event_type="santa_event"))
        self.assertFalse(self._can_view("Santa", event_type="santa_preflight"))

    def test_tags(self):
        self._policy('action == Santa::Action::"viewEvent"', condition='when {resource.tags.contains("yolo")}')
        self.assertTrue(self._can_view("Santa", tags=["yolo", "fomo"]))
        self.assertFalse(self._can_view("Santa", tags=["fomo"]))

    def test_matched_probe(self):
        self._policy('action == Santa::Action::"viewEvent"',
                     condition='when {resource.probes.contains(Probes::ProbeSource::"3")}')
        self.assertTrue(self._can_view("Santa", probes=["3", "4"]))
        self.assertFalse(self._can_view("Santa", probes=["4"]))

    def test_matched_probe_is_not_about_the_probe(self):
        self._policy('action == Probes::Action::"viewEvent"', 'resource in Probes::ProbeSource::"3"')
        self.assertTrue(self._can_view("Probes", containers=[("Probes::ProbeSource", "3")]))
        self.assertFalse(self._can_view("Probes", probes=["3"]))

    def test_opened_incident(self):
        self._policy('action == Santa::Action::"viewEvent"',
                     condition='when {resource.incidents.contains(Incidents::Incident::"3")}')
        self.assertTrue(self._can_view("Santa", incidents=["3", "4"]))
        self.assertFalse(self._can_view("Santa", incidents=["4"]))

    def test_opened_incident_is_not_about_the_incident(self):
        self._policy('action == Incidents::Action::"viewEvent"', 'resource in Incidents::Incident::"3"')
        self.assertTrue(self._can_view("Incidents", containers=[("Incidents::Incident", "3")]))
        self.assertFalse(self._can_view("Incidents", incidents=["3"]))

    # what a policy cannot say

    def test_refused_policies(self):
        for resource, condition in (
            # not a container of the events of the module
            ('resource in Turbo::Configuration::"3"', ""),
            ('resource in Osquery::Query::"3"', ""),
            ('resource in Incidents::Incident::"3"', ""),
            ('resource in Probes::ProbeSource::"3"', ""),
            ("resource", 'when {resource.payload == "yolo"}'),
            ("resource", 'when {context.yolo == "fomo"}'),
        ):
            with self.subTest(resource=resource, condition=condition), self.assertRaises(ValidationError):
                self._policy('action == Santa::Action::"viewEvent"', resource, condition)
