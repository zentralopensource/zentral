"""Read the policies that Cedar cannot decide without the resource.

Cedar evaluates the policies for a request without a resource, see engine.undecided_policies(). This module reads
the policies that it returns, and asks a Target about the resource. The target answers with predicates of its own:
pbac.scoping answers with a Django Q.

It reads only a small part of the policy language: the expressions that cannot error on the declared types. Cedar
skips a policy that errors, and the predicate must give the same answers. It refuses all the policies for any other
expression.
"""
from .types import _PY_TYPE_MAP, PrimitiveType


class Unsupported(Exception):
    pass


_UNKNOWN_RESOURCE = {"unknown": [{"Value": "resource"}]}
_ALL = {"op": "All"}
_POLICY_KEYS = {"effect", "principal", "action", "resource", "conditions", "annotations"}
# The deepest nesting of conditions that this module reads. It and Django recurse on the nesting, so a deeper
# policy is refused. A chain of one operator, such as a || b || c, is one level.
_MAX_DEPTH = 32
# An if-then-else puts its condition in the predicate two times, so a condition in a condition, and so on, doubles
# the predicate each time. A condition counts for this number of levels.
_CONDITION_DEPTH = 8


class Target:
    """The answers to the questions that a policy can ask about the resource.

    An answer is True, False, or a predicate: any object with &, | and ~. A question without an answer raises
    Unsupported. A subclass answers for the entities and for the attributes that it knows.
    """

    def __init__(self, *resource_types):
        self.resource_types = {resource_type.qualified_name for resource_type in resource_types}
        self.resource_attrs = [resource_type.attrs for resource_type in resource_types]
        self.container_types = set()
        types = [parent for resource_type in resource_types for parent in resource_type.parents]
        while types:
            entity_type = types.pop()
            if entity_type.qualified_name not in self.container_types:
                self.container_types.add(entity_type.qualified_name)
                types.extend(entity_type.parents)
        # the types of the entities that a resource is in: its own type too
        self.ancestor_types = self.resource_types | self.container_types

    def in_entities(self, entity_type, entity_ids):
        """The resources in one of the entities, for the resource types and their ancestor types."""
        raise Unsupported

    def attribute_equal(self, path, literal_type, value):
        raise Unsupported

    def attribute_contains(self, path, literal_type, value):
        """The resources with the value in a set attribute. Cedar errors on an attribute that is not a set."""
        raise Unsupported

    def has_attribute(self, name):
        specs = [attrs.get(name) for attrs in self.resource_attrs]
        if all(spec is None for spec in specs):
            return False
        if all(spec is not None and spec.required for spec in specs):
            return True
        raise Unsupported

    def resource_in(self, entity_type, entity_ids):
        if entity_type not in self.ancestor_types:
            return False
        return self.in_entities(entity_type, entity_ids)

    def resource_equal(self, literal_type, value):
        if literal_type not in self.resource_types:
            return False
        if literal_type in self.container_types:
            # in_entities() also gives the resources in this one
            raise Unsupported
        return self.in_entities(literal_type, [value])

    def resource_is(self, entity_type):
        if entity_type not in self.resource_types:
            return False
        if len(self.resource_types) > 1:
            raise Unsupported
        return True


# The JSON policy format of Cedar. An expression is a dict with one key, the operator.


def _node(expr):
    if isinstance(expr, dict) and len(expr) == 1:
        return next(iter(expr.items()))
    raise Unsupported


def _operands(arg, *names):
    try:
        return [arg[name] for name in names]
    except (KeyError, TypeError):
        raise Unsupported


def _literal(expr):
    """The type and the value of a literal. For an entity: its type name and its id."""
    op, value = _node(expr)
    if op == "Value":
        literal_type = _PY_TYPE_MAP.get(type(value))
        if literal_type is not None:
            return literal_type, value
        if isinstance(value, dict) and set(value) == {"__entity"}:
            entity_type, entity_id = _operands(value["__entity"], "type", "id")
            if isinstance(entity_type, str) and isinstance(entity_id, str):
                return entity_type, entity_id
    raise Unsupported


def _path(expr):
    """The attribute names of resource.a.b, an empty tuple for the resource, None for other expressions."""
    names = []
    while expr != _UNKNOWN_RESOURCE:
        op, arg = _node(expr)
        if op != ".":
            return None
        expr, name = _operands(arg, "left", "attr")
        if not isinstance(name, str):
            raise Unsupported
        names.insert(0, name)
    return tuple(names)


def _and(left, right):
    if left is False or right is False:
        return False
    if left is True:
        return right
    if right is True:
        return left
    return left & right


def _or(left, right):
    if left is True or right is True:
        return True
    if left is False:
        return right
    if right is False:
        return left
    return left | right


def _not(value):
    if isinstance(value, bool):
        return not value
    return ~value


def _equal(left, right, target):
    path = _path(left)
    if path is None:
        left, right = right, left
        path = _path(left)
        if path is None:
            raise Unsupported
    literal_type, value = _literal(right)
    if path:
        return target.attribute_equal(path, literal_type, value)
    return target.resource_equal(literal_type, value)


def _elements(expr):
    op, elements = _node(expr)
    # an empty set asks nothing about the attribute it is compared with, and Cedar errors if this one is not there
    if op != "Set" or not isinstance(elements, list) or not elements:
        raise Unsupported
    return elements


def _contains(op, left, right, target):
    if op == "contains" and _node(left)[0] == "Set":
        value = False
        for element in _elements(left):
            value = _or(value, _equal(element, right, target))
        return value
    path = _path(left)
    if not path:
        raise Unsupported
    combine, value = (_and, True) if op == "containsAll" else (_or, False)
    for element in [right] if op == "contains" else _elements(right):
        value = combine(value, target.attribute_contains(path, *_literal(element)))
    return value


def _chain(op, expr):
    """The operands of a || b || c, in order, without recursion: Cedar nests a chain as deep as it is long."""
    operands = []
    pending = [expr]
    while pending:
        expr = pending.pop()
        node_op, arg = _node(expr)
        if node_op == op:
            pending.extend(reversed(_operands(arg, "left", "right")))
        else:
            operands.append(expr)
    return operands


def _resource_in(elements, target):
    # one Q for each entity type: a set of meta business units is one EXISTS, not one EXISTS for each unit
    entity_ids = {}
    for element in elements:
        literal_type, value = _literal(element)
        # Cedar errors on in with a value that is not an entity
        if isinstance(literal_type, PrimitiveType):
            raise Unsupported
        entity_ids.setdefault(literal_type, []).append(value)
    result = False
    for entity_type, ids in entity_ids.items():
        result = _or(result, target.resource_in(entity_type, ids))
    return result


def _boolean(expr, target, depth=0):
    if depth > _MAX_DEPTH:
        raise Unsupported
    op, arg = _node(expr)
    if op == "Value":
        if isinstance(arg, bool):
            return arg
    elif op in ("&&", "||"):
        # Cedar reads a chain from the left and stops at the first operand that decides it, so the operands after
        # it can be outside the subset, for example `resource is <another type> && resource.<its attribute>`.
        # Not the operands before it: Cedar evaluates them, and they can error.
        combine, value, decided = (_and, True, False) if op == "&&" else (_or, False, True)
        for operand in _chain(op, expr):
            value = combine(value, _boolean(operand, target, depth + 1))
            if value is decided:
                break
        return value
    elif op == "!":
        return _not(_boolean(_operands(arg, "arg")[0], target, depth + 1))
    elif op in ("==", "!="):
        equal = _equal(*_operands(arg, "left", "right"), target)
        return equal if op == "==" else _not(equal)
    elif op == "in":
        left, right = _operands(arg, "left", "right")
        if left == _UNKNOWN_RESOURCE:
            set_op, elements = _node(right)
            if set_op != "Set":
                return _resource_in([right], target)
            if isinstance(elements, list):
                return _resource_in(elements, target)
    elif op in ("contains", "containsAny", "containsAll"):
        return _contains(op, *_operands(arg, "left", "right"), target)
    elif op == "has":
        if isinstance(arg, dict) and set(arg) == {"left", "attr"} and arg["left"] == _UNKNOWN_RESOURCE:
            name = arg["attr"]
            if isinstance(name, str):
                return target.has_attribute(name)
    elif op == "if-then-else":
        condition, then, otherwise = _operands(arg, "if", "then", "else")
        condition = _boolean(condition, target, depth + _CONDITION_DEPTH)
        # Cedar evaluates one branch, so the other one can be outside the subset when the condition is decided
        if isinstance(condition, bool):
            return _boolean(then if condition else otherwise, target, depth + 1)
        return _or(_and(condition, _boolean(then, target, depth + 1)),
                   _and(_not(condition), _boolean(otherwise, target, depth + 1)))
    elif op == "is":
        # Cedar gives `is … in …` as an is and an in. An in in the is would be lost.
        if isinstance(arg, dict) and set(arg) == {"left", "entity_type"} and arg["left"] == _UNKNOWN_RESOURCE:
            entity_type = arg["entity_type"]
            if isinstance(entity_type, str):
                return target.resource_is(entity_type)
    raise Unsupported


def _statement(statement, target):
    if not isinstance(statement, dict) or not set(statement) <= _POLICY_KEYS:
        raise Unsupported
    # the request has the principal and the action, so Cedar decides their scopes
    if any(statement.get(scope) != _ALL for scope in ("principal", "action", "resource")):
        raise Unsupported
    effect, conditions = _operands(statement, "effect", "conditions")
    if not isinstance(conditions, list):
        raise Unsupported
    value = True
    for condition in conditions:
        kind, body = _operands(condition, "kind", "body")
        if kind == "when":
            value = _and(value, _boolean(body, target))
        elif kind == "unless":
            value = _and(value, _not(_boolean(body, target)))
        else:
            raise Unsupported
    if effect not in ("permit", "forbid"):
        raise Unsupported
    return effect, value


def read_policies(policies, target):
    """The predicate for the resources that the policies allow, True for all of them, False for none.

    The policies are those of engine.undecided_policies(). Raise Unsupported, with the primary key of the Policy when
    there is one, if a statement cannot be read.
    """
    if not isinstance(policies, dict):
        raise Unsupported
    permits = forbids = False
    for policy_pk, statements in policies.items():
        for statement in statements:
            try:
                effect, value = _statement(statement, target)
            except Unsupported as error:
                raise Unsupported(policy_pk) from error
            if effect == "permit":
                permits = _or(permits, value)
            else:
                forbids = _or(forbids, value)
    return _and(permits, _not(forbids))
