import logging
import threading
import time
import weakref

from cedarpy import Decision, is_authorized, is_authorized_batch, is_authorized_partial, PolicySet

from base.notifier import notifier
from .entities import Entity, Request
from .schema import ActionIR, AppliesToIR, EntityTypeIR, SchemaIR
from .types import AttrSpec, EntityType, ExtensionType, PrimitiveType, RecordOf, SetOf, format_type


logger = logging.getLogger("zentral.pbac.cedar")


class PoliciesCache:
    # Fallback for missed notifier notifications
    max_age_seconds = 300

    def __init__(self, with_sync=False):
        self._policy_set = None
        self._policy_pks = None
        self._last_refresh_ts = None
        self._lock = threading.Lock()
        self.with_sync = with_sync  # if False, every read will hit the DB
        self._sync_started = False

    def clear(self, *args, **kwargs):
        with self._lock:
            self._policy_set = None
            self._policy_pks = None
            self._last_refresh_ts = None
            logger.debug("Policies cache sync cleared")

    def _start_sync(self):
        if self.with_sync:
            if not self._sync_started:
                # Currently, a weakref doesn't buy us much since this class is only use as a module level singleton,
                # but it might be used differently in the future.
                notifier.add_callback("policies.change", weakref.WeakMethod(self.clear))
                logger.debug("Policies cache sync started")
                self._sync_started = True

    def _refresh(self):
        self._start_sync()
        if (
            self.with_sync
            and self._policy_set is not None
            and self._last_refresh_ts is not None
            and time.monotonic() - self._last_refresh_ts <= self.max_age_seconds
        ):
            logger.debug("Policies cache up to date")
            return
        logger.debug("Refresh policies cache")
        from accounts.models import Policy  # TODO reorganize to fix circular import?
        sources = []
        policy_pks = []
        # Policies stored in the DB are known-good so the parsing should never raise an error
        for policy in Policy.objects.filter(type=Policy.Type.CEDAR, is_active=True):
            source = policy.source.strip()
            sources.append(source)
            # Cedar names a statement after its position in the text, and it counts the templates
            statements = PolicySet.from_str(source)
            policy_pks.extend([str(policy.pk)] * (len(statements) + len(statements.templates())))
        self._policy_set = PolicySet.from_str("\n".join(sources))
        self._policy_pks = policy_pks
        self._last_refresh_ts = time.monotonic()

    @property
    def policy_set(self):
        with self._lock:
            # It might trigger a DB request, but we are OK because the DB query is cheap.
            # Also, the lock is not shared across the application.
            self._refresh()
            return self._policy_set

    @property
    def policy_set_and_pks(self):
        """The policy set, and the primary key of the Policy of each statement: policy0 is the first one."""
        with self._lock:
            self._refresh()
            return self._policy_set, self._policy_pks


policies_cache = PoliciesCache(with_sync=True)


# Cedar rejects the whole request for a value type it does not know, and it has no float, no date
_CEDAR_VALUE_TYPES = (bool, int, str)


def _serialize_value(value, collected_entities: dict):
    """Render a value, and add every entity it names to collected_entities.

    Cedar looks an entity up by id. If we do not send the entity too, a policy that reads it
    errors, and Cedar skips that policy. A forbid we skip is a request we allow.
    """
    if isinstance(value, Entity):
        _serialize_entity(value, collected_entities)
        return {"__entity": {"type": value.full_type, "id": value.id}}
    if isinstance(value, dict):
        return {k: _serialize_value(v, collected_entities) for k, v in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [_serialize_value(v, collected_entities) for v in value]
    if not isinstance(value, _CEDAR_VALUE_TYPES):
        raise TypeError(f"Unsupported value type {type(value).__name__}")
    return value


def _serialize_entity(entity: Entity, collected_entities: dict) -> None:
    """Add an entity once per id.

    Two Entity objects with the same id are not merged, the first one wins. Use one object per
    id, or cache it on the model object like the builders do.
    """
    key = (entity.full_type, entity.id)
    if key not in collected_entities:
        serialized_entity = {
            "uid": {"type": entity.full_type, "id": entity.id},
            "attrs": {},
            "parents": []
        }
        # added before the attributes are walked, so that a loop between two entities stops
        collected_entities[key] = serialized_entity
        serialized_entity["attrs"] = _serialize_value(entity.attrs, collected_entities)
        for parent in entity.parents:
            _serialize_entity(parent, collected_entities)
            serialized_entity["parents"].append({"type": parent.full_type, "id": parent.id})


def _serialize_requests(requests: list[Request], with_correlation_ids: bool = False) -> tuple[list, list]:
    """Render the requests, and collect the entities they need, in one pass."""
    collected_entities = {}
    serialized_requests = []
    for request in requests:
        for entity in (request.principal, request.action, request.resource):
            if entity is not None:
                _serialize_entity(entity, collected_entities)
        data = {
            "principal": str(request.principal),
            "action": str(request.action),
            "resource": None if request.unknown_resource else str(request.resource),
            # None means "not known yet"; an empty context means "known and empty", and a
            # policy that reads a key from that one errors
            "context": None if request.unknown_context else _serialize_value(request.context,
                                                                             collected_entities),
        }
        if with_correlation_ids:
            data["correlation_id"] = request.correlation_id
        serialized_requests.append(data)
    return serialized_requests, list(collected_entities.values())


def _log_cedar_errors(request: Request, cedar_result) -> None:
    # Cedar skips a policy that errors and answers with the others, so nothing else shows this
    errors = cedar_result.diagnostics.errors
    if errors:
        logger.error("Cedar errors for %s: %s", request, "; ".join(errors))


def authorize_request(request: Request) -> None:
    if request.unknown_context:
        raise ValueError("A request with an unknown context needs authorize_request_preview")
    if request.unknown_resource:
        raise ValueError("A request with an unknown resource needs undecided_policies")
    # Note: we deliberately do not pass the engine schema here. Schema
    # validation happens once at policy-write time (Policy.clean calls
    # cedarpy.validate_policies against engine.cedar_schema_json) so the
    # policies stored in the DB are known-good. Re-validating per request
    # would add ~16ms / call (cedarpy re-parses the ~120KB schema on every
    # is_authorized call), which dominates view rendering when there are
    # multiple has_perm / has_module_perms checks. For the same reason the
    # policies are pre-parsed into a PolicySet by policies_cache, so
    # is_authorized doesn't re-parse them on every call either.
    serialized_requests, entities = _serialize_requests([request])
    cedar_result = is_authorized(serialized_requests[0], policies_cache.policy_set, entities)
    _log_cedar_errors(request, cedar_result)
    request.is_authorized = cedar_result.allowed


def authorize_request_preview(request: Request) -> None:
    """Answer "could this be allowed", for a request whose context is not known yet.

    This is not a decision and must not gate anything. The decision comes later, from a request
    that carries the context.

    Cedar answers NoDecision in two cases: a policy needs the missing context, or Cedar could not
    read the request at all. Only the first one can be allowed. In the second one, no policy is
    left. The errors do not tell them apart: Cedar skips a policy that errors and answers with the
    others, as for a full request.
    """
    if request.unknown_resource:
        raise ValueError("A request with an unknown resource needs undecided_policies")
    serialized_requests, entities = _serialize_requests([request])
    cedar_result = is_authorized_partial(serialized_requests[0], policies_cache.policy_set, entities)
    _log_cedar_errors(request, cedar_result)
    request.is_authorized = cedar_result.decision == Decision.Allow or (
        cedar_result.decision == Decision.NoDecision and bool(cedar_result.residuals)
    )


def authorize_requests(requests: list[Request]) -> None:
    if not requests:
        return
    if any(r.unknown_context for r in requests):
        raise ValueError("A request with an unknown context needs authorize_request_preview")
    if any(r.unknown_resource for r in requests):
        raise ValueError("A request with an unknown resource needs undecided_policies")
    req_dict = {r.correlation_id: r for r in requests}
    serialized_requests, entities = _serialize_requests(requests, with_correlation_ids=True)
    for cedar_result in is_authorized_batch(serialized_requests, policies_cache.policy_set, entities):
        request = req_dict[cedar_result.correlation_id]
        _log_cedar_errors(request, cedar_result)
        request.is_authorized = cedar_result.allowed


def undecided_policies(request: Request):
    """Answer a request without a resource.

    Return True or False when the answer is the same for all the resources. Else return the statements that
    Cedar cannot decide without the resource, in the JSON policy format of Cedar: a list for each Policy, by
    primary key.

    This format is not in the semver guarantee of Cedar, and a patch release can change it. The tests have
    examples of it, so that a cedarpy update that changes it fails.
    """
    serialized_requests, entities = _serialize_requests([request])
    policy_set, policy_pks = policies_cache.policy_set_and_pks
    cedar_result = is_authorized_partial(serialized_requests[0], policy_set, entities)
    _log_cedar_errors(request, cedar_result)
    if cedar_result.decision == Decision.Allow:
        return True
    # NoDecision without a policy is also the answer when Cedar cannot read the request
    if cedar_result.decision == Decision.Deny or not cedar_result.residuals:
        return False
    statements = {int(cedar_id.removeprefix("policy")): statement
                  for cedar_id, statement in cedar_result.residuals.items()}
    policies = {}
    for position, statement in sorted(statements.items()):
        policies.setdefault(policy_pks[position], []).append(statement)
    return policies


# Cedar schema rendering
#
# Two renderers, both pure functions over a SchemaIR:
#
#   render_schema_json(ir) -> dict
#       The JSON-schema form cedarpy expects via the ``schema=`` argument
#       to ``is_authorized`` and ``validate_policies``. Uses Cedar's JSON
#       spelling: "Boolean"/"Long"/"String", "principalTypes"/"resourceTypes",
#       and the empty string "" for the global namespace.
#
#   render_schema_human(ir) -> str
#       The human-readable schema form Cedar accepts. Mainly for the
#       pbac_dump_schema management command and ad-hoc debugging — uses
#       Cedar's policy-syntax spelling: "Bool"/"Long"/"String",
#       "principal"/"resource", explicit "namespace X { ... }" blocks.


# The JSON form is the only place Cedar's spelling of the primitives
# differs from the IR's own; everything else goes through
# pbac.types.format_type.

_JSON_PRIMITIVES = {
    PrimitiveType.BOOL: "Boolean",
    PrimitiveType.LONG: "Long",
    PrimitiveType.STRING: "String",
}


def _attr_to_json(attr: AttrSpec) -> dict:
    t = attr.type
    if isinstance(t, PrimitiveType):
        out = {"type": _JSON_PRIMITIVES[t]}
    elif isinstance(t, ExtensionType):
        out = {"type": "Extension", "name": t.value}
    elif isinstance(t, EntityType):
        out = {"type": "Entity", "name": t.qualified_name}
    elif isinstance(t, SetOf):
        # Cedar's Set element is itself an attr-shaped object.
        out = {"type": "Set", "element": _attr_to_json(AttrSpec(t.inner))}
    elif isinstance(t, RecordOf):
        out = {
            "type": "Record",
            "attributes": {n: _attr_to_json(a) for n, a in t.fields.items()},
        }
    else:
        raise TypeError(f"Unsupported attribute type {t!r}")
    if not attr.required:
        out["required"] = False
    return out


def _entity_type_to_json(et: EntityTypeIR) -> dict:
    entry: dict = {}
    if et.parents:
        entry["memberOfTypes"] = list(et.parents)
    if et.attrs:
        entry["shape"] = {
            "type": "Record",
            "attributes": {n: _attr_to_json(a) for n, a in et.attrs.items()},
        }
    return entry


def _action_to_json(action: ActionIR) -> dict:
    entry: dict = {}
    if action.member_of:
        # Reference action groups by id alone. cedarpy resolves
        # `{"id": "AdminActions"}` inside namespace block ``Inventory`` to
        # ``Inventory::Action::"AdminActions"``, and a top-level
        # ``{"id": "GlobalAdminActions"}`` to ``Action::"GlobalAdminActions"``.
        entry["memberOf"] = [{"id": ag_id} for ag_id, _ in action.member_of]
    if action.applies_to is not None:
        applies_to: AppliesToIR = action.applies_to
        appt: dict = {
            "principalTypes": list(applies_to.principals),
            "resourceTypes": list(applies_to.resources),
        }
        if applies_to.context is not None:
            appt["context"] = {
                "type": "Record",
                "attributes": {n: _attr_to_json(a) for n, a in applies_to.context.items()},
            }
        entry["appliesTo"] = appt
    return entry


def render_schema_json(ir: SchemaIR) -> dict:
    """Render a SchemaIR into the Cedar JSON schema format.

    Every emitted namespace contains both ``entityTypes`` and ``actions``
    keys, even when one is empty — cedarpy treats a missing key as a parse
    error.
    """
    out = {}
    for ns_id, ns in ir.namespaces.items():
        if not ns.entity_types and not ns.actions:
            continue
        # Cedar uses "" as the key for the global namespace.
        ns_key = ns_id if ns_id is not None else ""
        out[ns_key] = {
            "entityTypes": {n: _entity_type_to_json(et) for n, et in ns.entity_types.items()},
            "actions": {i: _action_to_json(a) for i, a in ns.actions.items()},
        }
    return out


# Human-readable rendering.

def _optional_marker(attr: AttrSpec) -> str:
    return "" if attr.required else "?"


def _format_attr_record(record: dict, indent: str) -> str:
    """Format a {name: AttrSpec} dict as a Cedar record body."""
    if not record:
        return "{}"
    lines = []
    for name, attr in record.items():
        lines.append(f'{indent}  {name}{_optional_marker(attr)}: {format_type(attr.type)}')
    return "{\n" + ",\n".join(lines) + f"\n{indent}}}"


def _entity_type_to_human(et: EntityTypeIR, indent: str) -> str:
    head = f"{indent}entity {et.name}"
    if et.parents:
        head += " in [" + ", ".join(et.parents) + "]"
    if et.attrs:
        head += " = " + _format_attr_record(et.attrs, indent)
    return head + ";"


def _action_group_ref_human(action_ns_id, ag_id, ag_ns_id) -> str:
    if ag_ns_id == action_ns_id:
        # Same namespace as the referrer — bare form.
        return f'"{ag_id}"'
    if ag_ns_id is None:
        # Cross-namespace global reference.
        return f'Action::"{ag_id}"'
    # Different non-global namespace.
    return f'{ag_ns_id}::Action::"{ag_id}"'


def _action_to_human(action: ActionIR, indent: str) -> str:
    head = f"{indent}action {action.id!r}".replace("'", '"')
    if action.member_of:
        head += " in [" + ", ".join(
            _action_group_ref_human(action.namespace_id, ag_id, ag_ns)
            for ag_id, ag_ns in action.member_of
        ) + "]"
    if action.applies_to is None:
        return head + ";"
    appt: AppliesToIR = action.applies_to
    parts = [
        f"{indent}  principal: [" + ", ".join(appt.principals) + "]",
        f"{indent}  resource: [" + ", ".join(appt.resources) + "]",
    ]
    if appt.context is not None:
        parts.append(f"{indent}  context: " + _format_attr_record(appt.context, indent + "  "))
    body = ",\n".join(parts)
    return head + " appliesTo {\n" + body + f"\n{indent}}};"


def render_schema_human(ir: SchemaIR) -> str:
    """Render a SchemaIR into Cedar's human-readable schema syntax.

    Primarily for ops/debugging via the pbac_dump_schema management
    command. The JSON form is what we feed to cedarpy.
    """
    blocks = []
    # Global namespace first (no wrapping `namespace { ... }`).
    global_ns = ir.namespaces.get(None)
    if global_ns is not None and (global_ns.entity_types or global_ns.actions):
        for et in global_ns.entity_types.values():
            blocks.append(_entity_type_to_human(et, ""))
        for action in global_ns.actions.values():
            blocks.append(_action_to_human(action, ""))
    # Namespaced blocks.
    for ns_id, ns in ir.namespaces.items():
        if ns_id is None:
            continue
        if not ns.entity_types and not ns.actions:
            continue
        inner = []
        for et in ns.entity_types.values():
            inner.append(_entity_type_to_human(et, "  "))
        for action in ns.actions.values():
            inner.append(_action_to_human(action, "  "))
        blocks.append(f"namespace {ns_id} {{\n" + "\n".join(inner) + "\n}")
    return "\n\n".join(blocks) + ("\n" if blocks else "")
