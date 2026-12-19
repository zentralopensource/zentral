import datetime
import logging
import re
from django.core.exceptions import BadRequest, RequestDataTooBig, SuspiciousOperation
from django.http import HttpResponse
from django.http.multipartparser import MultiPartParserError
from django.urls import reverse
from rest_framework import status
from rest_framework.exceptions import APIException, NotFound
from rest_framework.parsers import JSONParser
from rest_framework.permissions import BasePermission
from rest_framework.renderers import JSONRenderer
from rest_framework.response import Response
from rest_framework.utils.encoders import JSONEncoder
from rest_framework.views import APIView, exception_handler
from accounts.api_authentication import APITokenAuthentication
from pbac.utils import check_request
from realms.models import Realm, RealmGroup, RealmUser
from realms.pbac import ProvisionRealmRequest
from zentral.conf import api_base_url
from .models import realm_group_members_updated
from .scim import (CORE_GROUP_SCHEMA, CORE_USER_SCHEMA, ERROR_SCHEMA, LIST_RESPONSE_SCHEMA, RESOURCE_TYPE_SCHEMA,
                   SERVICE_PROVIDER_CONFIG_SCHEMA, SCIMUser, SCIMException, SCIMGroup)
from .scim_patch import apply_patch_request


logger = logging.getLogger("zentral.realms.scim_views")


EQ_FILTER_RE = re.compile(r'^(?P<attr>[A-Za-z][\w$-]*)\s+eq\s+(?P<value>"(?:[^"\\]|\\.)*")$', re.IGNORECASE)
FILTER_ESCAPE_RE = re.compile(r'\\(["\\])')


class SCIMAuthentication(APITokenAuthentication):
    keyword = "Bearer"


class SCIMParser(JSONParser):
    media_type = 'application/scim+json'


class SCIMEncoder(JSONEncoder):
    def default(self, obj):
        if isinstance(obj, datetime.datetime):
            dt = obj.isoformat(timespec="milliseconds")
            return f"{dt}Z"
        else:
            return super().default(obj)


class SCIMRenderer(JSONRenderer):
    media_type = 'application/scim+json'
    encoder_class = SCIMEncoder


class SCIMPermissions(BasePermission):
    def has_permission(self, request, view):
        user = request.user
        if not user or not user.is_authenticated:
            return False
        # Cedar gets no schema at decision time, and a superuser skips it: refuse the users first
        if not user.is_service_account:
            logger.warning("Permission denied: SCIM caller %s is not a service account", user.pk,
                           extra={"request": request})
            return False
        view.get_realm()
        check_request(request, ProvisionRealmRequest(user, view.realm))
        return True


class SCIMBadRequest(APIException):
    status_code = status.HTTP_400_BAD_REQUEST
    default_detail = "Invalid request."


class SCIMRequestTooLarge(APIException):
    status_code = status.HTTP_413_REQUEST_ENTITY_TOO_LARGE
    default_detail = "Request body too large."


def scim_exception_handler(exc, context):
    if isinstance(exc, (BadRequest, MultiPartParserError, SuspiciousOperation)):
        # Django would answer these with its own 400 page.
        # The detail is fixed: a SuspiciousOperation message can contain the request
        logger.warning("Invalid SCIM request: %s: %s", exc.__class__.__name__, exc,
                       extra={"request": context.get("request")})
        exc = SCIMRequestTooLarge() if isinstance(exc, RequestDataTooBig) else SCIMBadRequest()
    response = exception_handler(exc, context)
    if response is not None:
        response.data.update({
            "schemas": [ERROR_SCHEMA],
            "status": response.status_code
        })
        if isinstance(exc, SCIMException):
            response.data["scimType"] = exc.scim_type
    return response


class SCIMView(APIView):
    authentication_classes = [SCIMAuthentication]
    parser_classes = [SCIMParser]
    permission_classes = [SCIMPermissions]
    renderer_classes = [SCIMRenderer]
    model_class = None

    def get_exception_handler(self):
        return scim_exception_handler

    def get_realm(self):
        try:
            self.realm = Realm.objects.get(pk=self.kwargs["realm_pk"])
        except Realm.DoesNotExist:
            raise NotFound("Unknown Realm.")
        if not self.realm.scim_enabled:
            raise NotFound("SCIM not enabled on this Realm.")

    def get_resource_type(self):
        if self.model_class == RealmUser:
            return "User"
        elif self.model_class == RealmGroup:
            return "Group"

    def get_queryset(self):
        return self.model_class.objects.filter(realm=self.realm).order_by("created_at")

    def get_path(self, url_name, *args):
        full_url_name = f"realms_public:{url_name}"
        all_args = (self.realm.pk,) + args
        return reverse(full_url_name, args=all_args)

    def get_location(self, url_name, *args):
        return f"{api_base_url()}{self.get_path(url_name, *args)}"

    def get_excluded_attributes(self):
        return {attr.strip().lower() for attr in self.request.GET.get("excludedAttributes", "").split(",")}

    @staticmethod
    def build_response(data, status):
        return Response(data, status=status, content_type="application/scim+json")


class SingleResourceSCIMView(SCIMView):
    serializer = None
    patch_response_body = True

    def initial(self, request, *args, **kwargs):
        super().initial(request, *args, **kwargs)
        queryset = self.get_queryset()
        if request.method != "GET":
            # a PUT or a PATCH saves the whole resource: without the lock, it could undo a concurrent PATCH or DELETE
            queryset = queryset.select_for_update(of=("self",))
        try:
            self.resource = queryset.get(pk=self.kwargs["pk"])
        except self.model_class.DoesNotExist:
            raise NotFound(detail=f"{self.get_resource_type()} not found.")

    def get(self, request, *args, **kwargs):
        return self.build_response(self.serialize_resource(self.resource), status=200)

    def update_resource(self, data, scim_type, patch=False):
        serializer = self.serializer(realm=self.realm, resource=self.resource, data=data, request=self.request,
                                     patch=patch)
        if serializer.is_valid():
            return serializer.update()
        logger.error("Invalid input for %s update: %s", self.model_class.__name__, serializer.errors)
        raise SCIMException(detail="Invalid input.", scim_type=scim_type)

    def put(self, request, *args, **kwargs):
        resource = self.update_resource(request.data, "invalidSyntax")
        return self.build_response(self.serialize_resource(resource), status=200)

    def patch(self, request, *args, **kwargs):
        # an implementation choice, not RFC 7644: the operations change get_patch_data(),
        # and the serializer of the PUT validates and saves the result
        data = apply_patch_request(self.serializer.get_patch_data(self.resource), request.data)
        resource = self.update_resource(data, "invalidValue", patch=True)
        if self.patch_response_body:
            return self.build_response(self.serialize_resource(resource), status=200)
        return HttpResponse(status=204)


class MultipleResourcesSCIMView(SCIMView):
    MAX_COUNT = 500
    DEFAULT_COUNT = 100
    serializer = None

    # lowercase SCIM attribute → model field
    filter_fields = {}

    def get_pagination_params(self):
        try:
            start_index = max(1, int(self.request.GET["startIndex"]))
        except (KeyError, ValueError):
            start_index = 1
        try:
            count = max(0, min(self.MAX_COUNT, int(self.request.GET["count"])))
        except (KeyError, ValueError):
            count = self.DEFAULT_COUNT
        return start_index, count

    def filter_queryset(self, queryset, filter_exp):
        match = EQ_FILTER_RE.match(filter_exp)
        if match:
            field = self.filter_fields.get(match.group("attr").lower())
            if field:
                # only \" and \\ are unescaped: some clients send CORP\tom without escaping its backslash
                value = FILTER_ESCAPE_RE.sub(r"\1", match.group("value")[1:-1])
                return queryset.filter(**{field: value})
        raise SCIMException(detail="This filter is not supported.", scim_type="invalidFilter")

    def get_resources(self):
        queryset = self.get_queryset()
        filter_exp = self.request.GET.get("filter")
        if filter_exp:
            filter_exp = filter_exp.strip()
            if filter_exp:
                queryset = self.filter_queryset(queryset, filter_exp)
        self.queryset = queryset
        self.queryset_count = self.queryset.count()
        self.start_index, self.count = self.get_pagination_params()
        self.resources = list(self.queryset[self.start_index - 1:self.start_index + self.count - 1])

    def get(self, request, *args, **kwargs):
        self.get_resources()
        data = {
            "schemas": [LIST_RESPONSE_SCHEMA],
            "totalResults": self.queryset_count,
            "startIndex": self.start_index,
            "itemsPerPage": len(self.resources),
            "Resources": []
        }
        for resource in self.resources:
            data["Resources"].append(self.serialize_resource(resource))
        return self.build_response(data, status=200)

    def post(self, request, *args, **kwargs):
        serializer = self.serializer(realm=self.realm, data=request.data, request=request)
        if serializer.is_valid():
            resource = serializer.save()
            return self.build_response(self.serialize_resource(resource), status=201)
        else:
            logger.error("Invalid input for %s creation: %s", self.model_class.__name__, serializer.errors)
        raise SCIMException(detail="Invalid input.", scim_type="invalidSyntax")


# Resource Types


RESOURCE_TYPE_SCHEMAS = {"User": CORE_USER_SCHEMA, "Group": CORE_GROUP_SCHEMA}


class ResourceTypeMixin:
    def serialize_resource(self, resource_type):
        return {
            "schemas": [RESOURCE_TYPE_SCHEMA],
            "id": resource_type,
            "name": resource_type,
            "description": resource_type,
            "endpoint": self.get_path(f"scim_{resource_type.lower()}s"),
            "schema": RESOURCE_TYPE_SCHEMAS[resource_type],
            "meta": {
                "location": self.get_location("scim_resource_type", resource_type),
                "resourceType": "ResourceType",
            }
        }


class ResourceTypesView(ResourceTypeMixin, SCIMView):
    def get(self, request, *args, **kwargs):
        return self.build_response([
            self.serialize_resource(resource_type)
            for resource_type in RESOURCE_TYPE_SCHEMAS
        ], status=200)


class ResourceTypeView(ResourceTypeMixin, SCIMView):
    def get(self, request, *args, **kwargs):
        resource_type = kwargs["resource_type"]
        if resource_type not in RESOURCE_TYPE_SCHEMAS:
            raise NotFound(detail="Unknown resource type.")
        return self.build_response(
            self.serialize_resource(resource_type),
            status=200
        )


# Schemas


class SchemasView(SCIMView):
    def get(self, request, *args, **kwargs):
        return self.build_response({}, status=200)


# Service provider config


class ServiceProviderConfigView(SCIMView):
    def get(self, request, *args, **kwargs):
        return self.build_response({
            "schemas": [SERVICE_PROVIDER_CONFIG_SCHEMA],
            "patch": {
                "supported": True,
            },
            "bulk": {
                "supported": False,
                "maxOperations": 0,
                "maxPayloadSize": 0,
            },
            "filter": {
                "supported": True,
                "maxResults": MultipleResourcesSCIMView.MAX_COUNT,
            },
            "changePassword": {
                "supported": False,
            },
            "sort": {
                "supported": False,
            },
            "etag": {
                "supported": False,
            },
            "authenticationSchemes": [{
                "type": "oauthbearertoken",
                "name": "OAuth Bearer Token",
                "description": "Authentication scheme using the OAuth2 Bearer Token Standard",
            }],
            "meta": {
                "resourceType": "ServiceProviderConfig",
                "location": self.get_location("scim_sp_config")
            },
        }, status=200)


# Users


class UserMixin:
    model_class = RealmUser
    serializer = SCIMUser

    def get_queryset(self):
        queryset = super().get_queryset().not_deleted().select_related("realm")
        if self.request.method == "GET":
            queryset = queryset.prefetch_related("realmemail_set", "groups")
        return queryset

    def serialize_resource(self, resource, **opts):
        data = {
            "schemas": [CORE_USER_SCHEMA],
            "id": resource.pk,
            "externalId": resource.scim_external_id,
            "userName": resource.username,
            "displayName": resource.get_full_name(),
            "active": resource.scim_active,
            "emails": [],
            "groups": [],
            "meta": {
                "resourceType": "User",
                "created": resource.created_at,
                "last_modified": resource.updated_at,
                "location": self.get_location("scim_user", resource.pk),
            }
        }
        # name
        name = {}
        for scim_attr, rsrc_attr in (("givenName", "first_name"),
                                     ("familyName", "last_name"),
                                     ("formatted", "get_full_name")):
            val = getattr(resource, rsrc_attr)
            if callable(val):
                val = val()
            if val:
                name[scim_attr] = val
        if name:
            data["name"] = name
        # emails
        for email in resource.realmemail_set.all():
            data["emails"].append({
                "primary": email.primary,
                "type": email.type,
                "value": email.email
            })
        # groups
        for group in resource.iter_raw_groups():
            group["$ref"] = self.get_location("scim_group", group["value"])
            data["groups"].append(group)
        return data


class UsersView(UserMixin, MultipleResourcesSCIMView):
    filter_fields = {"username": "username",
                     "externalid": "scim_external_id"}


class UserView(UserMixin, SingleResourceSCIMView):
    def delete(self, request, *args, **kwargs):
        self.serializer(realm=self.realm, resource=self.resource, request=request).delete()
        return HttpResponse(status=204)


# Groups


class GroupMixin:
    model_class = RealmGroup
    serializer = SCIMGroup

    def serialize_resource(self, resource):
        data = {
            "schemas": [CORE_GROUP_SCHEMA],
            "id": resource.pk,
            "externalId": resource.scim_external_id,
            "displayName": resource.display_name,
            "members": [],
            "meta": {
                "resourceType": "Group",
                "created": resource.created_at,
                "last_modified": resource.updated_at,
                "location": self.get_location("scim_group", resource.pk),
            }
        }
        if "members" in self.get_excluded_attributes():
            del data["members"]
            return data
        for group in resource.realmgroup_set.all():
            data["members"].append({
                "value": str(group.pk),
                "type": "Group",
                "$ref": self.get_location("scim_group", group.pk),
            })
        for user in resource.realmuser_set.all():
            data["members"].append({
                "value": str(user.pk),
                "type": "User",
                "$ref": self.get_location("scim_user", user.pk),
            })
        return data


class GroupsView(GroupMixin, MultipleResourcesSCIMView):
    filter_fields = {"displayname": "display_name",
                     "externalid": "scim_external_id"}


class GroupView(GroupMixin, SingleResourceSCIMView):
    # Entra ID expects a 204
    patch_response_body = False

    def delete(self, request, *args, **kwargs):
        self.serializer(realm=self.realm, resource=self.resource, request=request).delete()
        realm_group_members_updated.send_robust(self.__class__, realm=self.realm, request=request)
        return HttpResponse(status=204)
