from django.test import SimpleTestCase

from pbac.entities import Namespace
from pbac.residuals import Target, Unsupported, read_policies
from pbac.types import ResourceType


NAMESPACE = Namespace("Tests")
BUILDING = ResourceType("Building", NAMESPACE)
ROOM = ResourceType("Room", NAMESPACE, parents=(BUILDING,))
CAR = ResourceType("Car", NAMESPACE)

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
        return read_policies({f"policy{i}": p for i, p in enumerate(policies)}, target or ContainerTarget(ROOM))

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
        kind_is_lab = {"==": {"left": {".": {"left": RESOURCE, "attr": "kind"}}, "right": {"Value": "lab"}}}
        for body in (resource_in("Building", "1"), resource_equal("Room", "1"), kind_is_lab):
            with self.subTest(body=body), self.assertRaises(Unsupported):
                self.read(policy("permit", body), target=Target(ROOM))

    def test_types_that_are_not_an_ancestor_need_no_answer(self):
        for body in (resource_in("Car", "1"), resource_equal("Building", "1"), resource_is("Building")):
            with self.subTest(body=body):
                self.assertIs(self.read(policy("permit", body), target=Target(ROOM)), False)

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
        body = both(resource_is("Building"), {"has": {"left": RESOURCE, "attr": "floors"}})
        self.assertIs(self.read(policy("permit", body), target=ContainerTarget(ROOM, CAR)), False)

    # refusals

    def test_a_refusal_names_the_policy(self):
        permit = policy("permit", {"Value": True})
        for refused in (policy("forbid", {"has": {"left": RESOURCE, "attr": "floors"}}),
                        policy("yolo", {"Value": True}),
                        "yolo"):
            with self.subTest(refused=refused), self.assertRaises(Unsupported) as cm:
                self.read(permit, refused)
            self.assertEqual(cm.exception.args, ("policy1",))

    def test_an_entity_that_the_request_does_not_carry(self):
        # Cedar gives an unknown for it too. It is not the resource.
        room = {"unknown": [{"Value": 'Tests::Room::"1"'}]}
        with self.assertRaises(Unsupported):
            self.read(policy("forbid", {"in": {"left": room, "right": entity("Building", "1")}}))

    def test_policies_that_are_not_a_dict(self):
        with self.assertRaises(Unsupported) as cm:
            read_policies([policy("permit", {"Value": True})], ContainerTarget(ROOM))
        self.assertEqual(cm.exception.args, ())
