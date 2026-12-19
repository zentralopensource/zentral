from django.test import SimpleTestCase
from realms.scim import SCIMException
from realms.scim_patch import apply_patch_request, item_key, matches_filter, parse_value_filter


PATCH_OP = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
ENTERPRISE = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"


def patch_request(*operations):
    return {"schemas": [PATCH_OP], "Operations": list(operations)}


class SCIMPatchTestCase(SimpleTestCase):
    def assertSCIMError(self, scim_type, resource, data):
        with self.assertRaises(SCIMException) as cm:
            apply_patch_request(resource, data)
        self.assertEqual(cm.exception.scim_type, scim_type)

    def user(self):
        return {"userName": "un",
                "active": True,
                "name": {"givenName": "Un", "familyName": "Deux"},
                "emails": [{"primary": True, "type": "work", "value": "un@example.com"}]}

    # request

    def test_request_not_an_object(self):
        self.assertSCIMError("invalidSyntax", {}, [])

    def test_request_no_schemas(self):
        self.assertSCIMError("invalidSyntax", {}, {"Operations": [{"op": "add", "path": "a", "value": 1}]})

    def test_request_wrong_schema(self):
        self.assertSCIMError("invalidSyntax", {}, {"schemas": ["yolo"],
                                                   "Operations": [{"op": "add", "path": "a", "value": 1}]})

    def test_request_no_operations(self):
        self.assertSCIMError("invalidSyntax", {}, {"schemas": [PATCH_OP]})

    def test_request_empty_operations(self):
        self.assertSCIMError("invalidSyntax", {}, patch_request())

    def test_request_operation_not_an_object(self):
        self.assertSCIMError("invalidSyntax", {}, patch_request("add"))

    def test_request_unknown_op(self):
        self.assertSCIMError("invalidSyntax", {}, patch_request({"op": "move", "path": "a", "value": 1}))

    def test_request_op_not_a_string(self):
        self.assertSCIMError("invalidSyntax", {}, patch_request({"op": 1, "path": "a", "value": 1}))

    def test_request_path_not_a_string(self):
        self.assertSCIMError("invalidPath", {}, patch_request({"op": "add", "path": 1, "value": 1}))

    def test_request_add_without_value(self):
        self.assertSCIMError("invalidValue", self.user(), patch_request({"op": "add", "path": "title"}))

    def test_request_replace_without_value(self):
        self.assertSCIMError("invalidValue", self.user(), patch_request({"op": "Replace", "path": "emails"}))

    def test_request_replace_with_null_value(self):
        resource = apply_patch_request(self.user(), patch_request({"op": "Replace", "path": "emails", "value": None}))
        self.assertIsNone(resource["emails"])

    def test_request_lowercase_operations_key(self):
        self.assertEqual(
            apply_patch_request({}, {"schemas": [PATCH_OP], "operations": [{"op": "add", "path": "a", "value": 1}]}),
            {"a": 1}
        )

    # operation without a path

    def test_no_path_remove(self):
        self.assertSCIMError("noTarget", self.user(), patch_request({"op": "remove"}))

    def test_blank_path_remove(self):
        self.assertSCIMError("noTarget", self.user(), patch_request({"op": "remove", "path": "  "}))

    def test_no_path_value_not_an_object(self):
        self.assertSCIMError("invalidValue", self.user(), patch_request({"op": "replace", "value": False}))

    def test_no_path_okta_deactivation(self):
        resource = apply_patch_request(self.user(), patch_request({"op": "replace", "value": {"active": False}}))
        self.assertFalse(resource["active"])

    def test_no_path_okta_group_rename_skips_the_id(self):
        resource = apply_patch_request(
            {"displayName": "un", "members": []},
            patch_request({"op": "replace", "value": {"id": "yolo", "displayName": "deux"}})
        )
        self.assertEqual(resource, {"displayName": "deux", "members": []})

    def test_no_path_entra_multiple_attributes(self):
        resource = apply_patch_request(
            self.user(),
            patch_request({"op": "replace",
                           "value": {"displayName": "Trois Quatre",
                                     "name.givenName": "Trois",
                                     "name.familyName": "Quatre",
                                     f"{ENTERPRISE}:employeeNumber": "1234"}})
        )
        self.assertEqual(resource["displayName"], "Trois Quatre")
        self.assertEqual(resource["name"], {"givenName": "Trois", "familyName": "Quatre"})
        self.assertEqual(resource[ENTERPRISE], {"employeeNumber": "1234"})

    def test_no_path_enterprise_schema(self):
        resource = self.user()
        resource[ENTERPRISE] = {"employeeNumber": "1"}
        resource = apply_patch_request(
            resource,
            patch_request({"op": "add", "value": {ENTERPRISE: {"department": "IT"}}})
        )
        self.assertEqual(resource[ENTERPRISE], {"employeeNumber": "1", "department": "IT"})

    # paths

    def test_core_schema_path(self):
        resource = apply_patch_request(
            self.user(),
            patch_request({"op": "Replace", "path": "urn:ietf:params:scim:schemas:core:2.0:User:userName",
                           "value": "deux"})
        )
        self.assertEqual(resource["userName"], "deux")

    def test_attribute_names_are_case_insensitive(self):
        resource = apply_patch_request(self.user(), patch_request({"op": "Replace", "path": "USERNAME", "value": "x"}))
        self.assertEqual(resource["userName"], "x")
        self.assertNotIn("USERNAME", resource)

    def test_unknown_attribute_keeps_its_case(self):
        resource = apply_patch_request({}, patch_request({"op": "Add", "path": "nickName", "value": "Babs"}))
        self.assertEqual(resource, {"nickName": "Babs"})

    def test_canonical_attribute_case(self):
        resource = apply_patch_request({}, patch_request({"op": "Add", "path": "displayname", "value": "Un"}))
        self.assertEqual(resource, {"displayName": "Un"})

    def test_unknown_schema_path(self):
        self.assertSCIMError("invalidPath", self.user(),
                             patch_request({"op": "Replace", "path": "urn:yolo:fomo:attr", "value": 1}))

    def test_invalid_path(self):
        self.assertSCIMError("invalidPath", self.user(),
                             patch_request({"op": "Replace", "path": "emails[", "value": 1}))

    def test_read_only_path(self):
        self.assertSCIMError("mutability", self.user(), patch_request({"op": "Replace", "path": "id", "value": 1}))

    def test_enterprise_path(self):
        resource = apply_patch_request(
            self.user(),
            patch_request({"op": "Replace", "path": f"{ENTERPRISE}:department", "value": "IT"},
                          {"op": "Add", "path": f"{ENTERPRISE}:employeeNumber", "value": "1"})
        )
        self.assertEqual(resource[ENTERPRISE], {"department": "IT", "employeeNumber": "1"})

    def test_enterprise_schema_path(self):
        resource = self.user()
        resource[ENTERPRISE] = {"employeeNumber": "1", "department": "HR"}
        resource = apply_patch_request(
            resource,
            patch_request({"op": "Replace", "path": ENTERPRISE.upper(), "value": {"department": "IT"}})
        )
        self.assertEqual(resource[ENTERPRISE], {"employeeNumber": "1", "department": "IT"})

    def test_enterprise_schema_path_without_extension(self):
        resource = apply_patch_request(
            self.user(),
            patch_request({"op": "Add", "path": ENTERPRISE, "value": {"department": "IT"}})
        )
        self.assertEqual(resource[ENTERPRISE], {"department": "IT"})

    def test_enterprise_schema_path_remove(self):
        resource = self.user()
        resource[ENTERPRISE] = {"department": "IT"}
        resource = apply_patch_request(resource, patch_request({"op": "Remove", "path": ENTERPRISE}))
        self.assertEqual(resource, self.user())

    def test_enterprise_path_remove_without_extension(self):
        resource = apply_patch_request(self.user(),
                                       patch_request({"op": "Remove", "path": f"{ENTERPRISE}:department"}))
        self.assertEqual(resource, self.user())

    def test_enterprise_path_replaces_invalid_extension(self):
        resource = self.user()
        resource[ENTERPRISE] = "yolo"
        resource = apply_patch_request(resource,
                                       patch_request({"op": "Add", "path": f"{ENTERPRISE}:department", "value": "IT"}))
        self.assertEqual(resource[ENTERPRISE], {"department": "IT"})

    # filters

    def test_parse_value_filter(self):
        self.assertEqual(
            parse_value_filter(' type EQ "wo\\"rk"  AND primary eq TRUE and display eq null and x eq false '),
            {"type": 'wo"rk', "primary": True, "display": None, "x": False}
        )

    def test_parse_value_filter_unsupported_operator(self):
        with self.assertRaises(SCIMException) as cm:
            parse_value_filter('type co "work"')
        self.assertEqual(cm.exception.scim_type, "invalidFilter")

    def test_parse_value_filter_unsupported_logical_operator(self):
        with self.assertRaises(SCIMException) as cm:
            parse_value_filter('type eq "work" or primary eq true')
        self.assertEqual(cm.exception.scim_type, "invalidFilter")

    def test_parse_value_filter_invalid_string(self):
        with self.assertRaises(SCIMException) as cm:
            parse_value_filter('type eq "\\q"')
        self.assertEqual(cm.exception.scim_type, "invalidFilter")

    def test_matches_filter(self):
        self.assertFalse(matches_filter("work", {"type": "work"}))
        self.assertFalse(matches_filter({"value": "un"}, {"type": "work"}))
        self.assertFalse(matches_filter({"type": "home"}, {"type": "work"}))
        self.assertTrue(matches_filter({"Type": "work", "value": "un"}, {"type": "work"}))
        self.assertTrue(matches_filter({"type": "work", "primary": True}, {"Type": "Work", "primary": True}))
        self.assertFalse(matches_filter({"type": "work", "primary": "true"}, {"type": "work", "primary": True}))

    def test_item_key(self):
        self.assertEqual(item_key({"Value": "un", "$ref": None}), ("value", '"un"'))
        self.assertEqual(item_key({"value": {"b": 1, "a": [2]}}), ("value", '{"a": [2], "b": 1}'))
        self.assertEqual(item_key({"b": 1, "a": 2}), ("item", '{"a": 2, "b": 1}'))
        self.assertEqual(item_key("un"), ("item", '"un"'))

    # attributes

    def test_replace_single_value(self):
        resource = apply_patch_request(self.user(),
                                       patch_request({"op": "Replace", "path": "active", "value": "False"}))
        self.assertEqual(resource["active"], "False")

    def test_replace_multi_valued(self):
        emails = [{"type": "home", "value": "deux@example.com"}]
        resource = apply_patch_request(self.user(),
                                       patch_request({"op": "replace", "path": "emails", "value": emails}))
        self.assertEqual(resource["emails"], emails)

    def test_replace_complex_merges(self):
        resource = apply_patch_request(
            self.user(),
            patch_request({"op": "replace", "path": "name", "value": {"givenname": "Trois", "formatted": "T"}})
        )
        self.assertEqual(resource["name"], {"givenName": "Trois", "familyName": "Deux", "formatted": "T"})

    def test_merge_nested_objects(self):
        resource = apply_patch_request(
            {"a": {"b": {"c": 1, "d": 2}}},
            patch_request({"op": "add", "value": {"a": {"b": {"c": 3}}}})
        )
        self.assertEqual(resource, {"a": {"b": {"c": 3, "d": 2}}})

    def test_add_members_dedup(self):
        resource = apply_patch_request(
            {"members": [{"value": "un"}]},
            patch_request({"op": "Add", "path": "members", "value": [{"$ref": None, "value": "un"},
                                                                     {"$ref": None, "value": "deux"},
                                                                     {"value": "deux"}]})
        )
        self.assertEqual(resource["members"], [{"value": "un"}, {"$ref": None, "value": "deux"}])

    def test_add_members_unhashable_values(self):
        resource = apply_patch_request(
            {"members": [{"value": "un"}, {"value": {"a": 1}}]},
            patch_request({"op": "Add", "path": "members", "value": [{"value": {"a": 1}},
                                                                     {"value": ["deux"]}]})
        )
        self.assertEqual(resource["members"], [{"value": "un"}, {"value": {"a": 1}}, {"value": ["deux"]}])

    def test_remove_members_unhashable_values(self):
        resource = apply_patch_request(
            {"members": [{"value": "un"}, {"value": ["deux"]}]},
            patch_request({"op": "Remove", "path": "members", "value": [{"value": ["deux"]}, {"value": {"a": 1}}]})
        )
        self.assertEqual(resource["members"], [{"value": "un"}])

    def test_add_members_to_missing_attribute(self):
        resource = apply_patch_request(
            {}, patch_request({"op": "Add", "path": "members", "value": [{"value": "un"}]})
        )
        self.assertEqual(resource, {"members": [{"value": "un"}]})

    def test_add_single_item_to_multi_valued(self):
        resource = apply_patch_request(
            {"members": []}, patch_request({"op": "Add", "path": "members", "value": {"value": "un"}})
        )
        self.assertEqual(resource, {"members": [{"value": "un"}]})

    def test_remove_members_with_value(self):
        resource = apply_patch_request(
            {"members": [{"value": "un"}, {"value": "deux"}, {"value": "trois"}]},
            patch_request({"op": "Remove", "path": "members", "value": [{"$ref": None, "value": "deux"}]},
                          {"op": "Remove", "path": "members", "value": {"value": "trois"}})
        )
        self.assertEqual(resource["members"], [{"value": "un"}])

    def test_remove_attribute(self):
        resource = apply_patch_request(self.user(), patch_request({"op": "Remove", "path": "emails"},
                                                                  {"op": "Remove", "path": "nickName"}))
        self.assertNotIn("emails", resource)

    # sub-attributes

    def test_replace_sub_attribute(self):
        resource = apply_patch_request(self.user(),
                                       patch_request({"op": "Replace", "path": "name.familyName", "value": "Trois"}))
        self.assertEqual(resource["name"], {"givenName": "Un", "familyName": "Trois"})

    def test_add_sub_attribute_to_missing_attribute(self):
        resource = apply_patch_request({}, patch_request({"op": "Add", "path": "name.givenName", "value": "Un"}))
        self.assertEqual(resource, {"name": {"givenName": "Un"}})

    def test_remove_sub_attribute(self):
        resource = apply_patch_request(self.user(), patch_request({"op": "Remove", "path": "name.givenName"}))
        self.assertEqual(resource["name"], {"familyName": "Deux"})

    def test_remove_sub_attribute_of_missing_attribute(self):
        resource = apply_patch_request({}, patch_request({"op": "Remove", "path": "name.givenName"}))
        self.assertEqual(resource, {})

    def test_sub_attribute_of_simple_attribute(self):
        self.assertSCIMError("invalidPath", self.user(),
                             patch_request({"op": "Replace", "path": "userName.yolo", "value": 1}))

    # filtered values

    def test_replace_filtered_value(self):
        resource = apply_patch_request(
            self.user(),
            patch_request({"op": "Replace", "path": 'emails[type eq "work"].value', "value": "deux@example.com"})
        )
        self.assertEqual(resource["emails"], [{"primary": True, "type": "work", "value": "deux@example.com"}])

    def test_replace_filtered_value_case_insensitive(self):
        resource = apply_patch_request(
            self.user(),
            patch_request({"op": "Replace", "path": 'emails[Type eq "Work"].value', "value": "deux@example.com"})
        )
        self.assertEqual(resource["emails"], [{"primary": True, "type": "work", "value": "deux@example.com"}])

    def test_replace_filtered_value_no_match(self):
        resource = apply_patch_request(
            self.user(),
            patch_request({"op": "Add", "path": 'emails[type eq "home"].value', "value": "deux@example.com"})
        )
        self.assertEqual(resource["emails"], [{"primary": True, "type": "work", "value": "un@example.com"},
                                              {"type": "home", "value": "deux@example.com"}])

    def test_add_filtered_value_missing_attribute(self):
        resource = apply_patch_request(
            {}, patch_request({"op": "Add", "path": 'emails[type eq "work"].value', "value": "un@example.com"})
        )
        self.assertEqual(resource, {"emails": [{"type": "work", "value": "un@example.com"}]})

    def test_merge_filtered_value(self):
        resource = apply_patch_request(
            self.user(),
            patch_request({"op": "Replace", "path": 'emails[type eq "work"]', "value": {"primary": False}})
        )
        self.assertEqual(resource["emails"], [{"primary": False, "type": "work", "value": "un@example.com"}])

    def test_filtered_value_not_an_object(self):
        self.assertSCIMError("invalidValue", self.user(),
                             patch_request({"op": "Replace", "path": 'emails[type eq "work"]', "value": "un"}))

    def test_filtered_simple_attribute(self):
        self.assertSCIMError("invalidPath", self.user(),
                             patch_request({"op": "Replace", "path": 'userName[type eq "work"]', "value": "un"}))

    def test_remove_filtered_member(self):
        resource = apply_patch_request(
            {"members": [{"value": "un"}, {"value": "deux"}]},
            patch_request({"op": "remove", "path": 'members[value eq "deux"]'})
        )
        self.assertEqual(resource["members"], [{"value": "un"}])

    def test_remove_filtered_sub_attribute(self):
        resource = apply_patch_request(self.user(),
                                       patch_request({"op": "remove", "path": 'emails[type eq "work"].primary'}))
        self.assertEqual(resource["emails"], [{"type": "work", "value": "un@example.com"}])

    def test_remove_filtered_value_removes_the_element(self):
        resource = self.user()
        resource["emails"].append({"type": "home", "value": "deux@example.com"})
        resource = apply_patch_request(resource,
                                       patch_request({"op": "Remove", "path": 'emails[type eq "work"].Value'}))
        self.assertEqual(resource["emails"], [{"type": "home", "value": "deux@example.com"}])

    def test_remove_filtered_missing_attribute(self):
        resource = apply_patch_request({}, patch_request({"op": "remove", "path": 'members[value eq "deux"]'}))
        self.assertEqual(resource, {})
