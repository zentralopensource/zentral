import base64
import copy
import json
import logging
import plistlib
from urllib.parse import unquote

from cryptography import x509
from cryptography.x509.oid import NameOID
from django.core.exceptions import SuspiciousOperation
from django.http import (
    FileResponse,
    Http404,
    HttpResponse,
    HttpResponseRedirect,
    JsonResponse,
)
from django.urls import reverse
from django.utils.functional import cached_property
from django.views.generic import View

from zentral.conf import api_base_url
from zentral.contrib.inventory.models import MetaBusinessUnit
from zentral.contrib.inventory.utils import add_machine_tags
from zentral.contrib.mdm.apps_books import ensure_target_asset_assignments
from zentral.contrib.mdm.artifacts import Target
from zentral.contrib.mdm.cert_issuer_backends import (
    get_cached_cert_issuer_backend,
    test_acme_payload,
)
from zentral.contrib.mdm.commands.base import get_command
from zentral.contrib.mdm.commands.install_profile import build_payload
from zentral.contrib.mdm.commands.scheduling import get_next_command_response
from zentral.contrib.mdm.crypto import (
    build_enrolled_device_cert_defaults,
    verify_signed_payload,
    verify_zentral_scep_ca_issuer,
)
from zentral.contrib.mdm.declarations import (
    DeclarationError,
    build_declaration_response,
    dump_package_file_token,
    load_cert_asset_token,
    load_data_asset_token,
    load_legacy_profile_token,
    load_package_file_token,
    load_package_manifest_token,
)
from zentral.contrib.mdm.declarations.exceptions import (
    TokenError,
    TokenSignatureError,
)
from zentral.contrib.mdm.events import MDMRequestEvent
from zentral.contrib.mdm.events.downloads import (
    post_mdm_download_error_event,
    post_mdm_download_event,
)
from zentral.contrib.mdm.exceptions import EnrollmentSessionStatusError
from zentral.contrib.mdm.inventory import (
    ms_tree_from_payload,
    update_realm_user_machine_tags,
)
from zentral.contrib.mdm.models import (
    Channel,
    DEPEnrollmentSession,
    DeviceCommand,
    EnrolledDevice,
    EnrolledUser,
    OTAEnrollmentSession,
    Platform,
    PushCertificate,
    ReEnrollmentSession,
    RequestStatus,
    UserEnrollment,
    UserEnrollmentSession,
)
from zentral.contrib.mdm.payloads import substitute_variables
from zentral.utils.certificates import parse_dn
from zentral.utils.json import remove_null_character
from zentral.utils.storage import file_storage_has_signed_urls, select_dist_storage

from .base import PostEventMixin

logger = logging.getLogger('zentral.contrib.mdm.public_views.mdm')


class MDMView(PostEventMixin, View):
    event_class = MDMRequestEvent
    certificate = None
    push_certificate = None
    enrollment_session = None

    def post_event(self, *args, **kwargs):
        view_name = self.request.resolver_match.view_name
        if view_name:
            kwargs["view_name"] = view_name.split(":")[-1]
        if self.enrollment_session:
            kwargs.update(self.enrollment_session.serialize_for_event())
        super().post_event(*args, **kwargs)

    def dispatch(self, request, *args, **kwargs):
        # PostEventMixin
        self.setup_with_request(request)

        header_signature = request.META.get("HTTP_MDM_SIGNATURE")
        if header_signature:
            try:
                certs, raw_payload = verify_signed_payload(request.body, base64.b64decode(header_signature))
            except Exception:
                self.abort("Invalid header signature")
            certificate_i, certificate_bytes, self.certificate = certs[0]
            if not verify_zentral_scep_ca_issuer(certificate_bytes):
                self.abort(f"Unknown header signature certificate issuer: {certificate_i}")
            try:
                self.payload = plistlib.loads(raw_payload)
            except plistlib.InvalidFileException:
                self.payload = {}
            subject = self.certificate.subject
            cert_cn = subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
            cert_o = subject.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)[0].value
            self.serial_number = subject.get_attributes_for_oid(NameOID.SERIAL_NUMBER)[0].value
        else:
            # mTLS with certificate subject in header
            # DN => serial_number + meta_business_unit
            dn = request.META.get("HTTP_X_SSL_CLIENT_S_DN")
            if not dn:
                self.abort("missing DN in request headers")
            try:
                self.payload = plistlib.loads(request.body)
            except plistlib.InvalidFileException:
                self.payload = {}
            dn_d = parse_dn(dn)
            cert_cn = dn_d.get("CN")
            cert_o = dn_d.get("O")
            self.serial_number = dn_d.get("serialNumber")

        # CN info
        try:
            cn_prefix, enrollment_type, enrollment_secret_secret = cert_cn.split("$")
        except (AttributeError, ValueError):
            self.abort("missing or bad CN in client certificate DN")

        # verify prefix
        if cn_prefix != "MDM":
            self.abort("bad CN prefix in client certificate")

        # verify enrollment
        if enrollment_type == "OTA":
            try:
                self.enrollment_session = (
                    OTAEnrollmentSession.objects
                    .select_related("ota_enrollment")
                    .get(enrollment_secret__secret=enrollment_secret_secret)
                )
            except OTAEnrollmentSession.DoesNotExist:
                self.abort("Bad OTA enrollment session secret in client certificate CN")
        elif enrollment_type == "DEP":
            try:
                self.enrollment_session = (
                    DEPEnrollmentSession.objects
                    .select_related("dep_enrollment")
                    .get(enrollment_secret__secret=enrollment_secret_secret)
                )
            except DEPEnrollmentSession.DoesNotExist:
                self.abort("Bad DEP enrollment session secret in client certificate CN")
        elif enrollment_type == "RE":
            try:
                self.enrollment_session = (
                    ReEnrollmentSession.objects
                    .select_related("dep_enrollment", "ota_enrollment", "user_enrollment")
                    .get(enrollment_secret__secret=enrollment_secret_secret)
                )
            except ReEnrollmentSession.DoesNotExist:
                self.abort("Bad re-enrollment session secret in client certificate CN")
        elif enrollment_type == "USER":
            try:
                self.enrollment_session = (
                    UserEnrollmentSession.objects
                    .select_related("user_enrollment")
                    .get(enrollment_secret__secret=enrollment_secret_secret)
                )
            except UserEnrollmentSession.DoesNotExist:
                self.abort("Bad user enrollment session secret in client certificate CN")
        else:
            self.abort("unknown MDM enrollment type {}".format(enrollment_type))

        # verify serial number
        if not self.serial_number and enrollment_type != "USER":
            self.abort("empty serial number in client certificate CN")

        # verify meta business unit
        if not cert_o or not cert_o.startswith("MBU$"):
            self.abort("missing or bad O in client certificate DN")
        else:
            try:
                mbu_pk = int(cert_o[4:])
                self.meta_business_unit = MetaBusinessUnit.objects.get(pk=mbu_pk)
            except (MetaBusinessUnit.DoesNotExist, ValueError):
                self.abort("unknown meta business unit in client certificate DN")

        # the device is authenticated, so its requests are heartbeats, also when they are refused later
        self.event_tags = ["heartbeat"]
        return super().dispatch(request, *args, **kwargs)

    def put(self, request, *args, **kwargs):
        # IDs
        self.enrollment_id = self.payload.get("EnrollmentID")
        self.enrollment_user_id = self.payload.get("EnrollmentUserID")
        self.user_id = self.payload.get("UserID")
        enrolled_device = self.enrollment_session.enrolled_device
        if isinstance(self.enrollment_session.get_enrollment(), UserEnrollment):
            # Apple requires the EnrollmentID and forbids the UDID
            if not self.enrollment_id:
                self.abort("missing UDID or EnrollmentID in payload")
            if enrolled_device and enrolled_device.enrollment_id == self.enrollment_id:
                # not always prefixed: the UDID of an older enrolled device cannot change, its secrets depend on it
                self.enrolled_device_udid = enrolled_device.udid
            else:
                # the prefix makes it different from the real UDIDs, because the device sends the EnrollmentID
                self.enrolled_device_udid = f"UE-{self.enrollment_id}"
        else:
            self.enrolled_device_udid = self.udid = self.payload.get("UDID")
            if not self.enrolled_device_udid:
                self.abort("missing UDID or EnrollmentID in payload")

        if not self.serial_number:
            # no serial number in the client certificate of a user enrollment
            if enrolled_device:
                self.serial_number = enrolled_device.serial_number
            else:
                # prefixed too, to make it different from the real serial numbers
                self.serial_number = self.enrolled_device_udid

        # verify enrolled device
        if enrolled_device and enrolled_device.udid != self.enrolled_device_udid:
            self.abort("enrollment session enrolled device UDID mismatch")

        self.enrolled_user_id = self.user_id or self.enrollment_user_id
        if self.enrolled_user_id:
            self.channel = Channel.USER
        else:
            self.channel = Channel.DEVICE
        return self.do_put()

    def get_certificate(self):
        if self.certificate is None:
            urlencoded_cert_pem = self.request.META.get("HTTP_X_SSL_CLIENT_CERT")
            if urlencoded_cert_pem:
                cert_pem = unquote(urlencoded_cert_pem)
                self.certificate = x509.load_pem_x509_certificate(cert_pem.encode("utf-8"))
            else:
                logger.warning("Empty X-SSL-Client-Cert header")

    def get_push_certificate(self):
        topic = self.payload.get("Topic")
        try:
            self.push_certificate = PushCertificate.objects.get(topic=topic)
        except PushCertificate.DoesNotExist:
            self.abort("unknown topic", topic=topic)

    @cached_property
    def enrolled_device(self):
        enrolled_device = self.enrollment_session.enrolled_device
        if not enrolled_device:
            self.abort("enrollment session has no enrolled device")
        return enrolled_device

    @cached_property
    def enrolled_user(self):
        if self.channel == Channel.DEVICE:
            return
        enrolled_device = self.enrolled_device
        try:
            return (enrolled_device.users.select_related("enrolled_device")
                                         .get(user_id=self.enrolled_user_id))
        except EnrolledUser.DoesNotExist:
            self.abort(f"enrolled device {enrolled_device.udid} has no user {self.enrolled_user_id}")

    @cached_property
    def target(self):
        return Target(self.enrolled_device, self.enrolled_user)


class CheckinView(MDMView):
    message_type = None

    def post_event(self, *args, **kwargs):
        if self.message_type:
            kwargs["message_type"] = self.message_type
        if self.push_certificate:
            kwargs["push_certificate"] = {"pk": self.push_certificate.pk,
                                          "topic": self.push_certificate.topic}
        super().post_event(*args, **kwargs)

    def do_authenticate(self):
        self.get_certificate()
        self.get_push_certificate()

        is_reenrollment = isinstance(self.enrollment_session, ReEnrollmentSession)

        # save the enrolled device (NOT YET ENROLLED!)
        enrolled_device_defaults = {"enrollment_id": self.enrollment_id,
                                    "serial_number": self.serial_number,
                                    "push_certificate": self.push_certificate,
                                    "os_version": self.payload.get("OSVersion"),
                                    "token": None,
                                    "push_magic": None,
                                    "unlock_token": None,
                                    "checkout_at": None}
        if not is_reenrollment:
            # Seed the awaiting-configuration state for a fresh enrollment: True only for a DEP enrollment
            # that awaits DeviceConfigured (the device sits in Setup Assistant until we send it). It is then
            # preserved across TokenUpdates that omit AwaitingConfiguration and cleared by DeviceConfigured.
            # A re-enrollment must NOT touch it: the device may still be in Setup Assistant, and re-enrolling
            # should neither clear nor re-arm that state.
            enrolled_device_defaults["awaiting_configuration"] = (
                isinstance(self.enrollment_session, DEPEnrollmentSession)
                and self.enrollment_session.dep_enrollment.await_device_configured
            )
        ms_tree = ms_tree_from_payload(self.payload)
        platform = None
        try:
            platform = ms_tree["os_version"]["name"]
        except KeyError:
            pass
        else:
            enrolled_device_defaults["platform"] = platform
        if isinstance(self.enrollment_session, DEPEnrollmentSession):
            enrolled_device_defaults["dep_enrollment"] = True
            enrolled_device_defaults["user_enrollment"] = False
            enrolled_device_defaults["supervised"] = True
            if platform == Platform.MACOS:
                enrolled_device_defaults["user_approved_enrollment"] = True
        elif isinstance(self.enrollment_session, OTAEnrollmentSession):
            enrolled_device_defaults["dep_enrollment"] = False
            enrolled_device_defaults["user_enrollment"] = False
        elif isinstance(self.enrollment_session, UserEnrollmentSession):
            enrolled_device_defaults["dep_enrollment"] = False
            enrolled_device_defaults["user_enrollment"] = True
            enrolled_device_defaults["supervised"] = False
        if self.certificate:
            enrolled_device_defaults.update(build_enrolled_device_cert_defaults(self.certificate))

        if isinstance(self.enrollment_session, UserEnrollmentSession):
            # not issued for a known device, so only a new device is accepted
            enrolled_device, created = EnrolledDevice.objects.get_or_create(udid=self.enrolled_device_udid,
                                                                            defaults=enrolled_device_defaults)
            if not created:
                self.abort("cannot overwrite existing enrolled device with user enrollment")
        else:
            if not is_reenrollment:
                # the enrollment secret of the session carries the UDID of the device it was issued for
                udids = self.enrollment_session.enrollment_secret.udids or []
                expected_udid = udids[0] if len(udids) == 1 else None
                if self.enrolled_device_udid != expected_udid:
                    self.abort("enrollment secret UDID mismatch")

                # purge the installed artifacts and sent commands.
                # Before the update, because the purge also resets the enrollment attributes of the defaults.
                existing_enrolled_device = EnrolledDevice.objects.filter(udid=self.enrolled_device_udid).first()
                if existing_enrolled_device:
                    existing_enrolled_device.purge_state(full=True)

            enrolled_device, created = EnrolledDevice.objects.update_or_create(udid=self.enrolled_device_udid,
                                                                               defaults=enrolled_device_defaults)

        # initial machine tagging
        if not is_reenrollment:
            # enrollment tags
            add_machine_tags(
                self.serial_number,
                self.enrollment_session.enrollment_secret.tags.all(),
                self.request,
            )
            # realm group tag mappings
            if self.enrollment_session.realm_user:
                update_realm_user_machine_tags(
                    self.enrollment_session.realm_user,
                    self.serial_number,
                    self.request,
                )

        # update enrollment session
        try:
            self.enrollment_session.set_authenticated_status(enrolled_device)
        except EnrollmentSessionStatusError:
            # report it instead of a 500
            self.abort("cannot authenticate enrollment session",
                       enrollment_session_status=self.enrollment_session.status)

        # post event
        self.post_event("success", new_enrolled_device=created, reenrollment=is_reenrollment)

    def do_token_update(self):
        self.get_push_certificate()
        self.get_certificate()
        if not self.enrollment_session.enrolled_device:
            self.abort("cannot complete enrollment session",
                       enrollment_session_status=self.enrollment_session.status)
        awaiting_configuration = self.payload.get("AwaitingConfiguration")
        if awaiting_configuration is None:
            # Keep the current value: a TokenUpdate that omits AwaitingConfiguration must not clobber the
            # awaiting-configuration state (seeded at authenticate, cleared by the DeviceConfigured command).
            awaiting_configuration = self.enrolled_device.awaiting_configuration
        enrolled_device_defaults = {"enrollment_id": self.enrollment_id,
                                    "blueprint": self.enrollment_session.get_blueprint(),
                                    "awaiting_configuration": awaiting_configuration,
                                    "serial_number": self.serial_number,
                                    "push_certificate": self.push_certificate,
                                    "push_magic": self.payload.get("PushMagic"),
                                    "checkout_at": None}

        payload_token = self.payload.get("Token")

        if self.channel == Channel.DEVICE:
            # payload token is the enrolled device token
            enrolled_device_defaults["token"] = payload_token

        if self.certificate:
            # cert_not_valid_after drives the re-enrollment trigger
            enrolled_device_defaults.update(build_enrolled_device_cert_defaults(self.certificate))

        # enrolled device
        enrolled_device, device_created = EnrolledDevice.objects.update_or_create(
            udid=self.enrolled_device_udid,
            defaults=enrolled_device_defaults
        )
        # UnlockToken can be absent, and must not be deleted
        unlock_token = self.payload.get("UnlockToken")
        if unlock_token:
            enrolled_device.set_unlock_token(unlock_token)
            enrolled_device.save(update_fields=["unlock_token", "updated_at"])

        # Update enrollment session
        # a user channel token update carries no device token
        if not self.enrollment_session.is_completed() and enrolled_device.token:
            self.enrollment_session.set_completed_status(enrolled_device)

        # enrolled user
        user_created = False
        if self.channel == Channel.USER and self.enrolled_user_id.upper() != "FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF":
            # user channel and no shared ipad
            # see https://developer.apple.com/documentation/devicemanagement/tokenupdaterequest
            enrolled_user_defaults = {"enrollment_id": self.enrollment_user_id,
                                      "long_name": self.payload.get("UserLongName"),
                                      "token": payload_token}
            # UserShortName is optional, and the column is not nullable
            short_name = self.payload.get("UserShortName")
            if short_name is not None:
                enrolled_user_defaults["short_name"] = short_name
            enrolled_user, user_created = EnrolledUser.objects.update_or_create(
                user_id=self.enrolled_user_id,
                defaults=enrolled_user_defaults,
                create_defaults={"enrolled_device": enrolled_device, **enrolled_user_defaults},
            )
            if enrolled_user.enrolled_device != enrolled_device:
                # this also rolls back the update
                self.abort("enrolled user belongs to another device")
        self.post_event("success",
                        token_type="user" if self.channel == Channel.USER else "device",
                        user_id=self.enrolled_user_id,
                        device_created=device_created,
                        user_created=user_created,
                        awaiting_configuration=self.payload.get("AwaitingConfiguration"),)

    def do_set_bootstrap_token(self):
        # https://developer.apple.com/documentation/devicemanagement/setbootstraptokenrequest
        update_fields = ["bootstrap_token", "updated_at"]
        awaiting_configuration = self.payload.get("AwaitingConfiguration")
        if awaiting_configuration is not None:
            # Keep the current value when the key is absent (see do_token_update).
            self.enrolled_device.awaiting_configuration = awaiting_configuration
            update_fields.append("awaiting_configuration")
        self.enrolled_device.set_bootstrap_token(self.payload.get("BootstrapToken", None))
        self.enrolled_device.save(update_fields=update_fields)
        self.post_event("success", awaiting_configuration=self.payload.get("AwaitingConfiguration"))

    def do_get_bootstrap_token(self):
        # https://developer.apple.com/documentation/devicemanagement/get_bootstrap_token
        bootstrap_token = self.enrolled_device.get_bootstrap_token()
        event_payload = {}
        if not bootstrap_token:
            status = "warning"
            event_payload["reason"] = f"Enrolled device {self.enrolled_device.udid} has no bootstrap token"
            # see https://developer.apple.com/documentation/devicemanagement/get_bootstrap_token
            # """If no bootstrap token is available, the server should return empty or no data and no error."""
            bootstrap_token = b""
        else:
            status = "success"
        self.post_event(status, **event_payload)
        return HttpResponse(plistlib.dumps({"BootstrapToken": bootstrap_token}),
                            content_type="application/xml")

    def do_declarative_management(self):
        # https://developer.apple.com/documentation/devicemanagement/declarativemanagementrequest
        endpoint = self.payload.get("Endpoint")
        event_payload = {"endpoint": endpoint}
        data = self.payload.get("Data")
        json_data = None
        if data:
            # Postgres rejects the NUL characters in the text and jsonb values
            json_data = remove_null_character(json.loads(data))
            event_payload["data"] = json_data
        blueprint = self.enrolled_device.blueprint
        if not blueprint:
            # TODO default empty configuration?
            self.abort("Missing blueprint. No declarative management possible.", **event_payload)
        if endpoint == "tokens":
            response, declarations_token = self.target.sync_tokens
            self.target.update_declarations_token(declarations_token)
        elif endpoint == "declaration-items":
            response = self.target.declaration_items
        elif endpoint == "status":
            if json_data is None:
                self.abort("Missing status report", **event_payload)
            # the full report after an OS update carries the new OS version, and the version decides if it is kept
            self.target.update_target_with_status_report(json_data)
            self.target.add_status_report(json_data)
            self.post_event("success", **event_payload)
            return HttpResponse(status=200)
        elif endpoint.startswith("declaration/"):
            try:
                response = build_declaration_response(endpoint, event_payload, self.enrollment_session, self.target)
            except DeclarationError as e:
                self.abort(str(e), **event_payload)
        ensure_target_asset_assignments(self.target)
        self.post_event("success", **event_payload)
        return JsonResponse(response)

    def do_checkout(self):
        self.enrolled_device.do_checkout()
        self.post_event("success")

    def do_put(self):
        self.message_type = self.payload.get("MessageType")

        # route the payload
        if self.message_type == "Authenticate":
            self.do_authenticate()
        elif self.message_type == "UserAuthenticate":
            # TODO: network / mobile user management
            # 410 tells the client we will not manage this user for the duration of the login session
            self.post_event("warning", user_id=self.enrolled_user_id)
            return HttpResponse(status=410)
        elif self.message_type == "TokenUpdate":
            self.do_token_update()
        elif self.message_type == "SetBootstrapToken":
            self.do_set_bootstrap_token()
        elif self.message_type == "GetBootstrapToken":
            return self.do_get_bootstrap_token()
        elif self.message_type == "DeclarativeManagement":
            return self.do_declarative_management()
        elif self.message_type == "CheckOut":
            self.do_checkout()
        else:
            self.abort("unknown message type")

        return HttpResponse()


class ConnectView(MDMView):
    def do_put(self):
        try:
            request_status = RequestStatus(self.payload["Status"])
        except KeyError:
            self.abort("missing request status")
        except ValueError:
            self.abort("unknown request status")
        command_uuid = self.payload.get("CommandUUID", None)

        self.post_event("failure" if request_status.is_error else "success",
                        command_uuid=command_uuid,
                        request_status=request_status.value,
                        user_id=self.enrolled_user_id)

        # result
        if command_uuid:
            command = get_command(self.channel, command_uuid)
            if command:
                if (
                    command.enrolled_device != self.enrolled_device
                    or (command.enrolled_user and command.enrolled_user.user_id != self.enrolled_user_id)
                ):
                    self.abort("command does not belong to target")
                command.process_response(self.payload, self.enrollment_session, self.meta_business_unit)
                # the next command depends on what the response changed
                self.enrolled_device.refresh_from_db()
        elif request_status == RequestStatus.IDLE:
            self.target.process_idle(self.request)

        # update last ip & last seen at
        self.target.update_last_info(self.request)

        if self.target.blocked:
            return HttpResponse("Blocked", status=401)

        # return next command if possible
        response = get_next_command_response(self.target, self.enrollment_session, request_status)
        ensure_target_asset_assignments(self.target)
        return response


# download views


class DownloadView(View):
    # concrete subclasses set these — used to build the MDMDownloadEvent payload.
    target_type = None
    target_key = None

    def get_token_loader(self):
        raise NotImplementedError

    def build_response(self):
        raise NotImplementedError

    def get(self, request, *args, **kwargs):
        try:
            self.object, self.enrollment_session, self.enrolled_user = self.get_token_loader()(kwargs["token"])
            self.enrolled_device = self.enrollment_session.enrolled_device
        except TokenError as e:
            logger.error("%s: token loader %s raised %s",
                         self.__class__.__name__, self.get_token_loader().__name__,
                         type(e).__name__,
                         extra={"request": request})
            post_mdm_download_error_event(request, self, e)
            if isinstance(e, TokenSignatureError):
                raise SuspiciousOperation("Bad token signature")
            raise Http404
        response = self.build_response()
        post_mdm_download_event(
            request,
            outcome="success",
            target_type=self.target_type,
            target_key=self.target_key,
            target_payload=self.object.serialize_for_event(),
            enrolled_device=self.enrolled_device,
            enrolled_user=self.enrolled_user,
            response_kind="redirect" if response.status_code == 302 else "stream",
        )
        return response


class CertCredentialView(DownloadView):
    target_key = "cert_asset"
    # ACMECredentialView and SCEPCredentialView set target_type

    def get_token_loader(self):
        return load_cert_asset_token

    def build_response(self):
        cert_payload = self.object.build_cert_payload()
        cert_payload = substitute_variables(cert_payload, self.enrollment_session, self.enrolled_user)
        self.update_cert_payload(cert_payload)
        return JsonResponse(cert_payload)


class ACMECredentialView(CertCredentialView):
    target_type = "cert_credential_acme"

    def update_cert_payload(self, cert_payload):
        if not self.object.acme_issuer:
            raise SuspiciousOperation("Certificate Asset without ACME issuer")
        acme, hardware_bound, attest = test_acme_payload(
                Platform(self.enrolled_device.platform),
                self.enrolled_device.comparable_os_version,
                self.enrolled_device.model,
        )
        if not acme:
            raise SuspiciousOperation("Device not ACME compatible")
        get_cached_cert_issuer_backend(self.object.acme_issuer).update_acme_payload(
            cert_payload, hardware_bound, attest, self.enrollment_session, self.enrolled_user
        )


class SCEPCredentialView(CertCredentialView):
    target_type = "cert_credential_scep"

    def update_cert_payload(self, cert_payload):
        if not self.object.scep_issuer:
            raise SuspiciousOperation("Certificate Asset without SCEP issuer")
        get_cached_cert_issuer_backend(self.object.scep_issuer).update_scep_payload(
            cert_payload, self.enrollment_session, self.enrolled_user
        )


class DataAssetDownloadView(DownloadView):
    target_type = "data_asset"
    target_key = "data_asset"

    def get_token_loader(self):
        return load_data_asset_token

    @cached_property
    def _file_storage(self):
        return select_dist_storage()

    @cached_property
    def _redirect_to_files(self):
        return file_storage_has_signed_urls(self._file_storage)

    def build_response(self):
        if self._redirect_to_files:
            return HttpResponseRedirect(self._file_storage.url(self.object.file.name))
        else:
            return FileResponse(self._file_storage.open(self.object.file.name),
                                as_attachment=True, content_type=self.object.get_content_type())


class ProfileDownloadView(DownloadView):
    target_type = "profile"
    target_key = "profile"

    def get_token_loader(self):
        return load_legacy_profile_token

    def build_response(self):
        return HttpResponse(build_payload(self.object, self.enrollment_session, self.enrolled_user),
                            content_type="application/x-apple-aspen-config")


# TODO limit access
class EnterpriseAppDownloadView(View):
    @cached_property
    def _file_storage(self):
        return select_dist_storage()

    @cached_property
    def _redirect_to_files(self):
        return file_storage_has_signed_urls(self._file_storage)

    def get(self, request, *args, **kwargs):
        try:
            device_command = (DeviceCommand.objects
                                           .select_related("artifact_version__enterprise_app",
                                                           "enrolled_device")
                                           .get(name="InstallEnterpriseApplication", uuid=kwargs["uuid"]))
        except DeviceCommand.DoesNotExist:
            post_mdm_download_event(request, outcome="not_found")
            raise Http404
        enterprise_app = device_command.artifact_version.enterprise_app
        package_file = enterprise_app.package
        if self._redirect_to_files:
            response = HttpResponseRedirect(self._file_storage.url(package_file.name))
        else:
            response = FileResponse(self._file_storage.open(package_file.name), as_attachment=True)
        post_mdm_download_event(
            request,
            outcome="success",
            target_type="enterprise_app",
            target_key="enterprise_app",
            target_payload=enterprise_app.serialize_for_event(),
            enrolled_device=device_command.enrolled_device,
            response_kind="redirect" if response.status_code == 302 else "stream",
        )
        return response


class PackageManifestView(DownloadView):
    target_type = "package_manifest"
    target_key = "package"

    def get_token_loader(self):
        return load_package_manifest_token

    def build_response(self):
        # Rebuild the manifest with a fresh package_file URL each time. The
        # token-time-independence guarantees the same ManifestURL keeps working
        # across regenerations, but the file URL embedded inside is rebuilt with
        # whatever the current token format is. deepcopy the stored manifest so
        # we never mutate Package.manifest (the JSONField returns the same dict
        # reference if Django ever caches the model instance across requests).
        # The stored manifest already carries chunked md5s and sha256s; devices
        # prefer SHA-256 per Apple's ManifestURL spec.
        package = self.object
        manifest = copy.deepcopy(package.manifest)
        file_token = dump_package_file_token(self.enrollment_session,
                                             Target(self.enrolled_device, self.enrolled_user),
                                             package.pk)
        asset = manifest["items"][0]["assets"][0]
        asset["url"] = "{}{}".format(
            api_base_url(),
            reverse("mdm_public:package_file", args=(file_token,)),
        )
        return HttpResponse(plistlib.dumps(manifest), content_type="application/x-plist")


class PackageFileView(DownloadView):
    target_type = "package_file"
    target_key = "package"

    def get_token_loader(self):
        return load_package_file_token

    @cached_property
    def _file_storage(self):
        return select_dist_storage()

    @cached_property
    def _redirect_to_files(self):
        return file_storage_has_signed_urls(self._file_storage)

    def build_response(self):
        package = self.object
        if self._redirect_to_files:
            return HttpResponseRedirect(self._file_storage.url(package.file.name))
        return FileResponse(self._file_storage.open(package.file.name), as_attachment=True)
