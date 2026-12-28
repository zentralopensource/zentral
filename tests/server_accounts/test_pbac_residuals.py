from django.test import SimpleTestCase

from pbac.entities import Namespace
from pbac.residuals import Target, Unsupported, read_policies
from pbac.types import AttrSpec, PrimitiveType, ResourceType, SetOf


NAMESPACE = Namespace("Tests")
BUILDING = ResourceType("Building", NAMESPACE)
ROOM = ResourceType("Room", NAMESPACE, parents=(BUILDING,))
CAR = ResourceType("Car", NAMESPACE)
PLANE = ResourceType("Plane", NAMESPACE, attrs={"name": AttrSpec(str), "labels": AttrSpec(SetOf(str)),
                                                "gate": AttrSpec(str, required=False)})
TRAIN = ResourceType("Train", NAMESPACE, attrs={"name": AttrSpec(str), "platform": AttrSpec(str)})

RESOURCE = {"unknown": [{"Value": "resource"}]}


class Predicate:
    """A predicate that is not a Django Q."""

    def __init__(self, text):
        self.text = text

    def __and__(self, other):
        return Predicate(f"({self.text} and {other.text})")

    def __or__(self, other):
        return Predicate(f"({self.text} or {other.text})")

    def __invert__(self):
        return Predicate(f"not {self.text}")


class ContainerTarget(Target):
    def in_entities(self, entity_type, entity_ids):
        return Predicate(f"{entity_type}[{','.join(entity_ids)}]")


class LabelsTarget(ContainerTarget):
    def attribute_contains(self, path, literal_type, value):
        if path != ("labels",):
            raise Unsupported
        return literal_type == PrimitiveType.STRING and Predicate(f"{value} in labels")


def attr(name):
    return {".": {"left": RESOURCE, "attr": name}}


def entity(name, entity_id):
    return {"Value": {"__entity": {"type": f"Tests::{name}", "id": entity_id}}}


def resource_in(name, entity_id):
    return {"in": {"left": RESOURCE, "right": entity(name, entity_id)}}


def resource_equal(name, entity_id):
    return {"==": {"left": RESOURCE, "right": entity(name, entity_id)}}


def resource_is(name):
    return {"is": {"left": RESOURCE, "entity_type": f"Tests::{name}"}}


def both(left, right):
    return {"&&": {"left": left, "right": right}}


def policy(effect, body):
    scope = {"op": "All"}
    return {"effect": effect, "principal": scope, "action": scope, "resource": scope,
            "conditions": [{"kind": "when", "body": body}]}


class PBACResidualsTestCase(SimpleTestCase):
    """The expressions are tested with the Django target, in test_pbac_scoping."""

    def read(self, *policies, target=None):
        return read_policies({f"pk{i}": [p] for i, p in enumerate(policies)}, target or ContainerTarget(ROOM))

    def test_a_target_without_django(self):
        predicate = self.read(policy("permit", resource_in("Building", "1")),
                              policy("permit", {"!": {"arg": resource_equal("Room", "2")}}),
                              policy("forbid", resource_in("Building", "3")))
        self.assertEqual(predicate.text,
                         "((Tests::Building[1] or not Tests::Room[2]) and not Tests::Building[3])")

    def test_constants(self):
        self.assertIs(self.read(policy("permit", {"Value": True})), True)
        self.assertIs(self.read(policy("permit", {"Value": False})), False)
        self.assertIs(self.read(), False)

    # the questions that a target does not answer

    def test_a_target_that_answers_nothing(self):
        kind_is_lab = {"==": {"left": attr("kind"), "right": {"Value": "lab"}}}
        labels_contain_a = {"contains": {"left": attr("labels"), "right": {"Value": "a"}}}
        for body in (resource_in("Building", "1"), resource_equal("Room", "1"), kind_is_lab, labels_contain_a):
            with self.subTest(body=body), self.assertRaises(Unsupported):
                self.read(policy("permit", body), target=Target(ROOM))

    def test_types_that_are_not_an_ancestor_need_no_answer(self):
        for body in (resource_in("Car", "1"), resource_equal("Building", "1"), resource_is("Building")):
            with self.subTest(body=body):
                self.assertIs(self.read(policy("permit", body), target=Target(ROOM)), False)

    # has

    def test_has(self):
        for target, name, answer in ((Target(PLANE), "name", True),
                                     (Target(PLANE), "yolo", False),
                                     (Target(PLANE, TRAIN), "name", True),
                                     (Target(PLANE, TRAIN), "yolo", False)):
            with self.subTest(types=target.resource_types, name=name):
                body = {"has": {"left": RESOURCE, "attr": name}}
                self.assertIs(self.read(policy("permit", body), target=target), answer)

    def test_has_an_attribute_that_some_resources_do_not_have(self):
        for target, name in ((Target(PLANE), "gate"), (Target(PLANE, TRAIN), "gate"),
                             (Target(PLANE, TRAIN), "platform")):
            with self.subTest(types=target.resource_types, name=name), self.assertRaises(Unsupported):
                self.read(policy("permit", {"has": {"left": RESOURCE, "attr": name}}), target=target)

    # contains on a set attribute

    def test_contains(self):
        a_and_b = {"Set": [{"Value": "a"}, {"Value": "b"}]}
        for op, right, text in (("contains", {"Value": "a"}, "a in labels"),
                                ("containsAny", a_and_b, "(a in labels or b in labels)"),
                                ("containsAll", a_and_b, "(a in labels and b in labels)")):
            with self.subTest(op=op):
                body = {op: {"left": attr("labels"), "right": right}}
                self.assertEqual(self.read(policy("permit", body), target=LabelsTarget(PLANE)).text, text)

    def test_contains_a_value_of_another_type(self):
        a_and_1 = {"Set": [{"Value": "a"}, {"Value": 1}]}
        for op, right, text in (("contains", {"Value": 1}, None),
                                ("containsAny", a_and_1, "a in labels"),
                                ("containsAll", a_and_1, None)):
            with self.subTest(op=op):
                body = {op: {"left": attr("labels"), "right": right}}
                predicate = self.read(policy("permit", body), target=LabelsTarget(PLANE))
                self.assertEqual(predicate if text is None else predicate.text, text or False)

    def test_unsupported_contains(self):
        a = {"Set": [{"Value": "a"}]}
        for op, left, right in (("containsAll", attr("labels"), {"Set": []}),
                                ("containsAny", attr("labels"), {"Set": []}),
                                ("containsAll", attr("labels"), {"Value": "a"}),
                                ("containsAll", attr("labels"), attr("labels")),
                                ("containsAll", a, attr("labels")),
                                ("contains", attr("labels"), attr("name")),
                                ("contains", attr("name"), {"Value": "a"}),
                                ("contains", RESOURCE, {"Value": "a"})):
            with self.subTest(op=op, left=left, right=right), self.assertRaises(Unsupported):
                self.read(policy("permit", {op: {"left": left, "right": right}}), target=LabelsTarget(PLANE))

    # several resource types

    def test_several_resource_types(self):
        target = ContainerTarget(ROOM, CAR)
        for body, text in ((resource_in("Building", "1"), "Tests::Building[1]"),
                           (resource_equal("Room", "1"), "Tests::Room[1]"),
                           (resource_equal("Car", "1"), "Tests::Car[1]")):
            with self.subTest(body=body):
                self.assertEqual(self.read(policy("permit", body), target=target).text, text)

    def test_equal_to_a_resource_type_that_contains_another_one(self):
        # in_entities() also gives the rooms of the building
        target = ContainerTarget(BUILDING, ROOM)
        with self.assertRaises(Unsupported):
            self.read(policy("permit", resource_equal("Building", "1")), target=target)
        self.assertEqual(self.read(policy("permit", resource_equal("Room", "1")), target=target).text,
                         "Tests::Room[1]")

    def test_is_one_of_several_resource_types(self):
        # not True: the resource can have another type
        with self.assertRaises(Unsupported):
            self.read(policy("permit", resource_is("Room")), target=ContainerTarget(ROOM, CAR))

    def test_is_none_of_several_resource_types(self):
        body = both(resource_is("Building"), {"like": {"left": attr("floors"), "pattern": ["Wildcard"]}})
        self.assertIs(self.read(policy("permit", body), target=ContainerTarget(ROOM, CAR)), False)

    # refusals

    def test_a_refusal_names_the_policy(self):
        permit = policy("permit", {"Value": True})
        for refused in (policy("forbid", {"like": {"left": attr("floors"), "pattern": ["Wildcard"]}}),
                        policy("yolo", {"Value": True}),
                        "yolo"):
            with self.subTest(refused=refused), self.assertRaises(Unsupported) as cm:
                self.read(permit, refused)
            self.assertEqual(cm.exception.args, ("pk1",))

    def test_a_refusal_of_the_second_statement_of_a_policy(self):
        statements = [policy("permit", {"Value": True}), policy("yolo", {"Value": True})]
        with self.assertRaises(Unsupported) as cm:
            read_policies({"pk0": statements}, ContainerTarget(ROOM))
        self.assertEqual(cm.exception.args, ("pk0",))

    def test_an_entity_that_the_request_does_not_carry(self):
        # Cedar gives an unknown for it too. It is not the resource.
        room = {"unknown": [{"Value": 'Tests::Room::"1"'}]}
        with self.assertRaises(Unsupported):
            self.read(policy("forbid", {"in": {"left": room, "right": entity("Building", "1")}}))

    def test_policies_that_are_not_a_dict(self):
        with self.assertRaises(Unsupported) as cm:
            read_policies([policy("permit", {"Value": True})], ContainerTarget(ROOM))
        self.assertEqual(cm.exception.args, ())
