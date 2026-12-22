"""Scope a list with one SQL filter, not with one decision for each row.

Cedar evaluates the policies for a request without a resource. It returns the policies that it cannot decide
without the resource. pbac.residuals reads them, and this module writes them as a Django Q.

It returns None for a policy that pbac.residuals refuses, or that asks for something that has no column. The
caller then makes one decision for each row.
"""
from collections import Counter

from django.core.exceptions import ValidationError
from django.db.models import Count, Q

from .engine import engine
from .entities import Principal, Request
from .residuals import Target, Unsupported, read_policies
from .types import EntityType, PrimitiveType


def values_q(lookup, values):
    """A Q for the rows with one of the values, or False when no value is left."""
    # no text column has a NUL, and psycopg2 refuses one in a parameter
    values = list(dict.fromkeys(value for value in values if not (isinstance(value, str) and "\x00" in value)))
    if not values:
        return False
    if len(values) == 1:
        return Q(**{lookup: values[0]})
    return Q(**{f"{lookup}__in": values})


def id_value(field, entity_id):
    """The value of the field for an entity id, or None when no row can have this id."""
    try:
        value = field.to_python(entity_id)
    except ValidationError:
        return None
    # Cedar compares the ids as strings: "01" is not "1"
    if str(value) != entity_id:
        return None
    return value


class SQLMap(Target):
    """The columns of a list, for the questions that a policy can ask about its resource type.

    entities: for the resource type and its ancestor types, the lookup of the primary key of the entity, or a
    function that gives a Q, True or False for a list of entity ids: the rows in one of these entities. An id
    that is not the string of a primary key, for example the URL-safe serial number of a machine, needs a
    function.

    attributes: for each attribute path, for example "job.kind", the lookup of its column. For an entity
    attribute, the lookup of the primary key of the entity.
    """

    def __init__(self, model, resource_type, entities, attributes):
        super().__init__(resource_type)
        self.model = model
        self.resource_type = resource_type
        self.id_fields = {}
        self.entities = {}
        for entity_type, lookup in entities.items():
            if entity_type.qualified_name not in self.ancestor_types:
                raise ValueError(f"{entity_type.qualified_name} is not an ancestor type "
                                 f"of {resource_type.qualified_name}")
            if not callable(lookup):
                self.id_fields[lookup] = self._id_field(lookup)
            self.entities[entity_type.qualified_name] = lookup
        self.attributes = {}
        for path, lookup in attributes.items():
            attribute_type = self._attribute_type(path)
            if isinstance(attribute_type, EntityType):
                self.id_fields[lookup] = self._id_field(lookup)
            self.attributes[tuple(path.split("."))] = (lookup, attribute_type)

    def _attribute_type(self, path):
        attribute_type = self.resource_type
        for name in path.split("."):
            spec = attribute_type.attrs.get(name) if isinstance(attribute_type, EntityType) else None
            # Cedar errors on an optional attribute that is not there
            if spec is None or not spec.required:
                raise ValueError(f"{path} is not a path of required attributes "
                                 f"of {self.resource_type.qualified_name}")
            attribute_type = spec.type
        if not isinstance(attribute_type, (EntityType, PrimitiveType)):
            raise ValueError(f"{path} is not an entity or a primitive")
        return attribute_type

    def _id_field(self, lookup):
        field = None
        model = self.model
        for name in lookup.split("__"):
            if field is not None:
                model = field.related_model
            field = model._meta.pk if name == "pk" else model._meta.get_field(name)
        if field.is_relation:
            field = field.target_field
        # the builders give an entity the string of its primary key as id, and _id_q compares with that string
        if not field.primary_key:
            raise ValueError(f"{lookup} is not the primary key of an entity")
        return field

    def _id_q(self, lookup, entity_ids):
        field = self.id_fields[lookup]
        values = (id_value(field, entity_id) for entity_id in entity_ids)
        return values_q(lookup, (value for value in values if value is not None))

    def in_entities(self, entity_type, entity_ids):
        try:
            lookup = self.entities[entity_type]
        except KeyError:
            raise Unsupported
        if callable(lookup):
            return lookup(entity_ids)
        return self._id_q(lookup, entity_ids)

    def attribute_equal(self, path, literal_type, value):
        try:
            lookup, attribute_type = self.attributes[path]
        except KeyError:
            raise Unsupported
        if isinstance(attribute_type, EntityType):
            if literal_type != attribute_type.qualified_name:
                return False
            return self._id_q(lookup, [value])
        if literal_type != attribute_type:
            return False
        return values_q(lookup, [value])


def compile_policies(policies, sql_map):
    """A Q for the rows that the policies allow, True for all the rows, False for no row, or None."""
    try:
        return read_policies(policies, sql_map)
    except Unsupported:
        return None


def _has_context(action):
    # Cedar evaluates the list with an empty context, so a forbid that reads the context of a row would not apply
    return action.applies_to is not None and bool(action.applies_to.context)


def scope_queryset(user_obj, action, queryset, sql_map):
    """The rows of the queryset that the user can see with the action, with one SQL filter.

    Return None when a policy has an expression that this module cannot write as SQL. The caller then makes
    one decision for each row.
    """
    if _has_context(action):
        raise ValueError("An action with a context needs one decision for each row")
    policies = engine.undecided_policies(Request(Principal.from_user(user_obj), action, None))
    if not isinstance(policies, bool):
        policies = compile_policies(policies, sql_map)
    if policies is None:
        return None
    if policies is True:
        return queryset
    if policies is False:
        return queryset.none()
    return queryset.filter(policies)


def _scoped_queryset(user_obj, request_class, queryset):
    action = request_class.pbac_action
    if _has_context(action):
        return None
    return scope_queryset(user_obj, action, queryset, request_class.sql_map)


def _decided_rows(user_obj, request_class, queryset):
    # all the rows, before the page: a page cut first drops rows that the user can see
    rows = list(queryset.select_related(*request_class.row_relations).prefetch_related(None))
    requests = request_class.requests_for_rows(user_obj, rows)
    engine.authorize_requests(requests)
    return [row for row, request in zip(rows, requests) if request.is_authorized]


def visible_rows(user_obj, request_class, queryset):
    """The rows of the queryset that the user can see with request_class.pbac_action, as a queryset.

    One SQL filter with request_class.sql_map when the action has no context and the policies allow it. Else
    one decision for each row: request_class.requests_for_rows(user_obj, rows) gives the requests, with the
    context of each row, and request_class.row_relations names the relations that the requests read.
    """
    scoped_queryset = _scoped_queryset(user_obj, request_class, queryset)
    if scoped_queryset is not None:
        return scoped_queryset
    return queryset.filter(pk__in=[row.pk for row in _decided_rows(user_obj, request_class, queryset)])


def visible_row_counts(user_obj, request_class, queryset, field_name):
    """The number of rows of visible_rows for each value of the field."""
    scoped_queryset = _scoped_queryset(user_obj, request_class, queryset)
    if scoped_queryset is not None:
        return dict(scoped_queryset.values_list(field_name).annotate(Count("pk")).order_by())
    # the decisions load the rows, so they are counted here, not with a second query on all their keys
    attname = queryset.model._meta.get_field(field_name).attname
    return Counter(getattr(row, attname) for row in _decided_rows(user_obj, request_class, queryset))
