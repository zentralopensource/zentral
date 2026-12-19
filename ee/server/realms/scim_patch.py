import json
import re
from rest_framework import serializers
from .scim import (CORE_GROUP_SCHEMA, CORE_USER_SCHEMA, ENTERPRISE_USER_SCHEMA, PATCH_OP_SCHEMA,
                   SCIMException, SCIMGroup, SCIMUser)


def field_names(fields):
    for name, field in fields.items():
        yield name
        if isinstance(field, serializers.ListSerializer):
            field = field.child
        if isinstance(field, serializers.Serializer):
            yield from field_names(field.fields)


# the attribute names are case insensitive. The serializers read them with the case of their fields
CANONICAL_ATTRIBUTES = {
    name.lower(): name
    for serializer in (SCIMGroup, SCIMUser)
    for name in field_names(serializer(realm=None, request=None).fields)
}
READ_ONLY_ATTRIBUTES = {"id", "meta", "schemas"}

ATTRIBUTE_PATH_RE = re.compile(
    r'^(?P<attr>[A-Za-z][\w$-]*)(?:\[(?P<filter>.+)\])?(?:\.(?P<sub>[A-Za-z][\w$-]*))?$'
)
FILTER_TERM_RE = re.compile(r'\s*(?P<attr>[A-Za-z][\w$-]*)\s+eq\s+(?P<value>"(?:[^"\\]|\\.)*"|true|false|null)',
                            re.IGNORECASE)
FILTER_AND_RE = re.compile(r'\s+and\s+', re.IGNORECASE)


def find_key(container, attr):
    attr = attr.lower()
    for key in container:
        if key.lower() == attr:
            return key


def resolve_key(container, attr):
    return find_key(container, attr) or CANONICAL_ATTRIBUTES.get(attr.lower(), attr)


def parse_literal(value):
    try:
        return json.loads(value if value.startswith('"') else value.lower())
    except ValueError:
        raise SCIMException(detail="Invalid filter value.", scim_type="invalidFilter")


def parse_value_filter(filter_exp):
    filter_exp = filter_exp.strip()
    terms = {}
    pos = 0
    while True:
        match = FILTER_TERM_RE.match(filter_exp, pos)
        if not match:
            raise SCIMException(detail="This filter is not supported.", scim_type="invalidFilter")
        terms[match.group("attr")] = parse_literal(match.group("value"))
        pos = match.end()
        if pos == len(filter_exp):
            return terms
        match = FILTER_AND_RE.match(filter_exp, pos)
        if not match:
            raise SCIMException(detail="This filter is not supported.", scim_type="invalidFilter")
        pos = match.end()


def filter_value_matches(value, filter_value):
    if isinstance(value, str) and isinstance(filter_value, str):
        # RFC 7643: the string sub-attributes of the core multi-valued attributes are not caseExact
        return value.casefold() == filter_value.casefold()
    return value == filter_value


def matches_filter(element, terms):
    if not isinstance(element, dict):
        return False
    for attr, value in terms.items():
        key = find_key(element, attr)
        if key is None or not filter_value_matches(element[key], value):
            return False
    return True


def item_key(item):
    if isinstance(item, dict):
        key = find_key(item, "value")
        if key:
            # a value can be an object or an array, which cannot be hashed
            return ("value", json.dumps(item[key], sort_keys=True))
    return ("item", json.dumps(item, sort_keys=True))


def merge(target, value):
    for attr, sub_value in value.items():
        key = resolve_key(target, attr)
        if isinstance(target.get(key), dict) and isinstance(sub_value, dict):
            merge(target[key], sub_value)
        else:
            target[key] = sub_value


def split_path(resource, path, create):
    # a path can be, or start with, the URN of a schema: the core schemas are the resource itself,
    # and the enterprise extension is an attribute of the resource
    if path.lower() == ENTERPRISE_USER_SCHEMA.lower():
        return resource, resolve_key(resource, ENTERPRISE_USER_SCHEMA), None, None
    container = resource
    if path.lower().startswith("urn:"):
        for schema in (CORE_USER_SCHEMA, CORE_GROUP_SCHEMA, ENTERPRISE_USER_SCHEMA):
            if path.lower().startswith(f"{schema.lower()}:"):
                path = path[len(schema) + 1:]
                if schema == ENTERPRISE_USER_SCHEMA:
                    key = resolve_key(resource, schema)
                    container = resource.get(key)
                    if not isinstance(container, dict):
                        container = {}
                        if create:
                            resource[key] = container
                break
        else:
            raise SCIMException(detail="Unsupported schema in path.", scim_type="invalidPath")
    match = ATTRIBUTE_PATH_RE.match(path)
    if not match:
        raise SCIMException(detail="Invalid path.", scim_type="invalidPath")
    attr = match.group("attr")
    if attr.lower() in READ_ONLY_ATTRIBUTES:
        raise SCIMException(detail=f"Attribute {attr} is read-only.", scim_type="mutability")
    filter_exp = match.group("filter")
    terms = parse_value_filter(filter_exp) if filter_exp else None
    return container, resolve_key(container, attr), terms, match.group("sub")


def add_items(current, value):
    items = value if isinstance(value, list) else [value]
    existing_keys = {item_key(item) for item in current}
    for item in items:
        key = item_key(item)
        if key not in existing_keys:
            current.append(item)
            existing_keys.add(key)


def apply_to_attribute(container, key, op, value):
    current = container.get(key)
    if op == "remove":
        if value is not None and isinstance(current, list):
            # not in the RFC, but sent by Entra ID to remove group members
            keys = {item_key(item) for item in (value if isinstance(value, list) else [value])}
            container[key] = [item for item in current if item_key(item) not in keys]
        else:
            container.pop(key, None)
    elif isinstance(current, dict) and isinstance(value, dict):
        merge(current, value)
    elif op == "add" and (isinstance(current, list) or (current is None and isinstance(value, list))):
        if current is None:
            current = container[key] = []
        add_items(current, value)
    else:
        container[key] = value


def apply_to_sub_attribute(container, key, sub, op, value):
    current = container.get(key)
    if current is None:
        if op == "remove":
            return
        current = container[key] = {}
    if not isinstance(current, dict):
        raise SCIMException(detail=f"Attribute {key} has no sub-attributes.", scim_type="invalidPath")
    sub_key = resolve_key(current, sub)
    if op == "remove":
        current.pop(sub_key, None)
    else:
        current[sub_key] = value


def apply_to_filtered_values(container, key, terms, sub, op, value):
    current = container.get(key)
    if current is None:
        if op == "remove":
            return
        current = container[key] = []
    if not isinstance(current, list):
        raise SCIMException(detail=f"Attribute {key} is not multi-valued.", scim_type="invalidPath")
    matched = [element for element in current if matches_filter(element, terms)]
    if op == "remove":
        # RFC 7643 §2.4: the value is the significant sub-attribute of an element, which goes with it
        if sub is None or sub.lower() == "value":
            matched_ids = {id(element) for element in matched}
            container[key] = [element for element in current if id(element) not in matched_ids]
        else:
            for element in matched:
                element.pop(resolve_key(element, sub), None)
        return
    if not matched:
        # Entra ID sets emails[type eq "work"].value on a user that has no work email
        element = {resolve_key({}, attr): term_value for attr, term_value in terms.items()}
        current.append(element)
        matched = [element]
    for element in matched:
        if sub is not None:
            element[resolve_key(element, sub)] = value
        elif isinstance(value, dict):
            merge(element, value)
        else:
            raise SCIMException(detail="The value of a filtered path must be an object.", scim_type="invalidValue")


def apply_operation(resource, op, path, value):
    if path is None:
        if op == "remove":
            raise SCIMException(detail="A remove operation requires a path.", scim_type="noTarget")
        if not isinstance(value, dict):
            raise SCIMException(detail="An operation without a path requires an object value.",
                                scim_type="invalidValue")
        for attr, attr_value in value.items():
            # Okta sends the id of the group with its new displayName
            if attr.lower() in READ_ONLY_ATTRIBUTES:
                continue
            apply_operation(resource, op, attr, attr_value)
        return
    container, key, terms, sub = split_path(resource, path, create=op != "remove")
    if terms is not None:
        apply_to_filtered_values(container, key, terms, sub, op, value)
    elif sub is not None:
        apply_to_sub_attribute(container, key, sub, op, value)
    else:
        apply_to_attribute(container, key, op, value)


def apply_patch_request(resource, data):
    if not isinstance(data, dict):
        raise SCIMException(detail="Invalid PATCH request.", scim_type="invalidSyntax")
    schemas = data.get("schemas")
    if not isinstance(schemas, list) or PATCH_OP_SCHEMA not in schemas:
        raise SCIMException(detail="Missing PatchOp schema.", scim_type="invalidSyntax")
    operations_key = find_key(data, "Operations")
    operations = data[operations_key] if operations_key else None
    if not isinstance(operations, list) or not operations:
        raise SCIMException(detail="Missing operations.", scim_type="invalidSyntax")
    for operation in operations:
        if not isinstance(operation, dict):
            raise SCIMException(detail="Invalid operation.", scim_type="invalidSyntax")
        op = operation.get("op")
        # Entra ID sends Add, Replace and Remove
        op = op.lower() if isinstance(op, str) else None
        if op not in ("add", "replace", "remove"):
            raise SCIMException(detail="Invalid operation.", scim_type="invalidSyntax")
        if op != "remove" and "value" not in operation:
            raise SCIMException(detail="An add or replace operation requires a value.", scim_type="invalidValue")
        path = operation.get("path")
        if path is not None:
            if not isinstance(path, str):
                raise SCIMException(detail="Invalid path.", scim_type="invalidPath")
            path = path.strip() or None
        apply_operation(resource, op, path, operation.get("value"))
    return resource
