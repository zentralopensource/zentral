import base64
import logging
import zlib

import defusedxml
import defusedxml.ElementTree
from django.conf import settings
from django.core.exceptions import PermissionDenied
from django.http import HttpResponse, HttpResponseRedirect
from django.shortcuts import get_object_or_404
from django.urls import reverse
from django.utils.decorators import method_decorator
from django.views.decorators.csrf import csrf_exempt
from django.views.generic import View
from realms.backends.views import finalize_session, ras_finalization_error
from realms.exceptions import RealmUserError
from realms.models import Realm, RealmAuthenticationSession
from saml2 import BINDING_HTTP_POST
from saml2.metadata import entity_descriptor
from saml2.response import AuthnResponse, VerificationError
from saml2.sigver import SignatureError
from saml2.validate import ResponseLifetimeExceed

from zentral.utils.time import naive_utcfromtimestamp, parse_naive_datetime

# adapted from https://github.com/jpf/okta-pysaml2-example/blob/master/app.py


logger = logging.getLogger("zentral.realms.backends.saml.views")


class BaseSPView(View):
    @method_decorator(csrf_exempt)
    def dispatch(self, request, *args, **kwargs):
        uuid = kwargs.pop("uuid")
        self.realm = get_object_or_404(Realm, uuid=uuid, backend="saml")
        self.backend_instance = self.realm.backend_instance
        return super().dispatch(request, *args, **kwargs)


class SAMLResponseTooLarge(Exception):
    pass


class AssertionConsumerServiceView(BaseSPView):
    @staticmethod
    def inflate(data):
        # decode_base64_and_inflate has no size limit, and a small deflated value can expand to many times its size.
        # As zlib.decompress in pysaml2: a truncated stream is a zlib.error, data after the stream is ignored.
        max_size = settings.DATA_UPLOAD_MAX_MEMORY_SIZE
        decompressor = zlib.decompressobj(-zlib.MAX_WBITS)
        xml = decompressor.decompress(data, 0 if max_size is None else max_size + 1)
        if max_size is not None and len(xml) > max_size:
            raise SAMLResponseTooLarge
        if not decompressor.eof:
            raise zlib.error("Incomplete or truncated stream")
        return xml

    def check_saml_response(self, saml_response):
        # xmlsec1 verifies the signature with libxml2, which applies the DTD, for example an ATTLIST that
        # declares an ID attribute. pysaml2 reads the assertion with a parser that allows a DTD and ignores it.
        # The two parsers could then disagree on the signed element. An IdP never sends a DTD.
        # The bytes are decoded as pysaml2 decodes them for the HTTP-POST binding, to check the same document.
        if not saml_response:
            logger.warning("Missing SAML response")
            raise PermissionDenied("Missing SAML response")
        try:
            data = base64.b64decode(saml_response)
            try:
                xml = self.inflate(data)
            except zlib.error:
                xml = data
            defusedxml.ElementTree.fromstring(xml, forbid_dtd=True)
        except SAMLResponseTooLarge:
            logger.warning("SAML response too large")
            raise PermissionDenied("SAML response too large")
        except defusedxml.DTDForbidden:
            logger.warning("SAML response with a DOCTYPE")
            raise PermissionDenied("DOCTYPE not allowed in SAML response")
        except Exception:
            logger.warning("Malformed SAML response", exc_info=True)
            raise PermissionDenied("Malformed SAML response")

    def post(self, request, *args, **kwargs):
        saml_response = request.POST.get("SAMLResponse")
        self.check_saml_response(saml_response)
        saml2_client = self.backend_instance.get_saml2_client()
        try:
            authn_response = saml2_client.parse_authn_request_response(saml_response, BINDING_HTTP_POST)
        except ResponseLifetimeExceed:
            raise PermissionDenied("Response lifetime exceed")
        except SignatureError:
            raise PermissionDenied("Bad SAML signature")
        except VerificationError:
            raise PermissionDenied("VerificationError")
        except Exception:
            message = "Could not parse authn response"
            logger.exception(message)
            raise PermissionDenied(message)
        if not isinstance(authn_response, AuthnResponse):
            logger.error("Excepted AuthnResponse, got %s", type(authn_response).__name__)
            raise PermissionDenied("Invalid SAML response - 1/2")
        try:
            session_info = authn_response.session_info()
        except AttributeError:
            logger.error("Excepted Assertion, got %s", type(authn_response.assertion).__name__)
            raise PermissionDenied("Invalid SAML response - 2/2")

        # get the InResponseTo data
        in_response_to = None
        for assertion in authn_response.assertions:
            for subject_confirmation in assertion.subject.subject_confirmation:
                in_response_to = subject_confirmation.subject_confirmation_data.in_response_to
                break

        # find realm auth session
        relay_state = request.POST.get("RelayState")
        if not relay_state:
            raise PermissionDenied("Missing relay state")

        ras = None
        if relay_state != self.backend_instance.default_relay_state:
            if not in_response_to:
                raise PermissionDenied("Missing InResponseTo")
            try:
                ras = RealmAuthenticationSession.objects.select_for_update().get(realm=self.realm, pk=relay_state)
            except RealmAuthenticationSession.DoesNotExist:
                raise PermissionDenied("Unknown relay state")
            if ras.user:
                raise PermissionDenied("Realm authorization session already used")
            request_id = None
            if ras.backend_state:
                request_id = ras.backend_state.get("request_id")
            if not request_id:
                raise PermissionDenied("Missing request ID in auth session")
            if request_id != in_response_to:
                logger.error("SAML request ID %s != InResponseTo %s", request_id, in_response_to)
                raise PermissionDenied("Unsolicited response")
            else:
                logger.debug("SAML request ID = InResponseTo = {}".format(request_id))
            logger.info("Allow SAML response on realm '{}' {}".format(
                self.realm, self.realm.pk
            ))
        else:
            if self.backend_instance.allow_idp_initiated_login:
                logger.info("Allow unsolicited SAML response on realm '{}' {} for login".format(
                    self.realm, self.realm.pk
                ))
                # IdP-initiated login
                # create an on the fly auth session
                ras = RealmAuthenticationSession.objects.create(
                    realm=self.realm,
                    callback="realms.utils.login_callback"
                )
            else:
                logger.info("Unsolicited SAML response on realm '{}' {} redirected to SP initiated login".format(
                    self.realm, self.realm.pk
                ))
                # redirect to SP-initiated login
                redirect_url = "{}?realm={}".format(reverse("login"), self.realm.pk)
                return HttpResponseRedirect(redirect_url)

        try:
            realm_user = self.backend_instance.update_or_create_realm_user(session_info)
        except RealmUserError as e:
            logger.exception("Could not update or create realm user")
            return ras_finalization_error(request, ras, exception=e)

        # session NotOnOrAfter
        expires_at = None
        nooa = session_info.get("not_on_or_after")
        if nooa:
            if isinstance(nooa, int):
                try:
                    expires_at = naive_utcfromtimestamp(nooa)
                except OverflowError:
                    pass
            else:
                try:
                    expires_at = parse_naive_datetime(nooa)
                except Exception:
                    pass

        # finalize the authentication session
        return finalize_session(ras, request, realm_user, expires_at)


class MetadataView(BaseSPView):
    def get(self, request, *args, **kwargs):
        saml2_config = self.backend_instance.get_saml2_config(missing_idp_metadata_ok=True)
        metadata = entity_descriptor(saml2_config)
        return HttpResponse(str(metadata).encode("utf-8"),
                            content_type="text/xml; charset=utf8")
