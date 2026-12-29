import logging
import os.path
import re

from django.conf import settings
from django.core.files.storage import storages
from django.core.signing import BadSignature, TimestampSigner
from django.http import FileResponse, Http404, HttpResponse, HttpResponseRedirect
from django.urls import reverse
from django.utils import timezone

from zentral.conf import api_base_url
from zentral.utils.storage import (StorageError, StorageUnavailable, create_multipart_upload,
                                   file_storage_has_multipart_uploads, file_storage_has_presigned_uploads,
                                   file_storage_has_signed_urls, file_storage_recorded_digests,
                                   generate_presigned_get, generate_presigned_part, generate_presigned_put,
                                   sha256_object, stat_object)

from .events import post_turbo_artifact_downloaded_event
from .models import UploadMode, UploadStatus, UploadVerification


logger = logging.getLogger("zentral.contrib.turbo.uploads")


# How long a minted URL is good for. Generous, because the agent may be uploading hundreds of
# megabytes over a hotel connection, and a signature is checked at request START — a slow upload that
# begins in time finishes.
UPLOAD_URL_EXPIRY = 3600

# The DEPLOYMENT ceiling on one artifact, which the config response publishes so the agent can fail
# fast instead of compressing 2 GiB it will not be allowed to send. The per-kind maxima clamp below
# it, server-side at mint.
PRESIGNED_UPLOAD_MAX_SIZE = 2 * 2**30
# what to publish when the deployment disables Django's body limit. The shipped nginx configurations
# cap at 10 MiB, so anything larger is the same mismatch again — a ceiling the agent is told about and
# a wall it meets. A deployment that raised its proxy can raise DATA_UPLOAD_MAX_MEMORY_SIZE too.
HOSTED_UPLOAD_MAX_SIZE_UNDECLARED = 10 * 2**20


def hosted_upload_max_size():
    """The ceiling without a presigned storage, which is not ours to pick.

    Without one the body comes through gunicorn, the known worker-timeout failure class, so this
    fallback is for development and small on-prem only. The deployment already declares what a
    request body may weigh, and reading request.body past it raises RequestDataTooBig — so that is
    the number. Publishing any other is publishing a wall the agent cannot see: it spends the
    artifact, the upload and every retry discovering it. The shipped nginx configurations set
    client_max_body_size to match, and a deployment that raises one must raise both.

    None means the deployment declined to declare one. Nothing then stops a worker reading an
    unbounded body, so the number is ours again — and being ours, it matches the shipped proxies.
    """
    declared = settings.DATA_UPLOAD_MAX_MEMORY_SIZE
    return HOSTED_UPLOAD_MAX_SIZE_UNDECLARED if declared is None else declared


# Mints that handed out URLs, per row. The agent gives up at five of its own accord; this is the same
# number enforced where it cannot be argued with.
MAX_UPLOAD_ATTEMPTS = 5

# Rows a machine may hold open on one schedule. MAX_UPLOAD_ATTEMPTS bounds a row, and nothing bounded
# the rows: run_id is the agent's to choose, and a gate only closes on a result, so a machine that
# never reports could mint a fresh row — and a fresh write credential — for every id it invented. A
# version bump re-arms a one-time job, so more than one open run is legitimate; a dozen is not.
MAX_PENDING_UPLOADS = 12

# The agent reads the geometry in the mint response, so a change of this value needs no agent release.
MULTIPART_PART_SIZE = 64 * 2**20
# Two part sizes, not one. At part_size + 1, the second part is one byte, and a failed first part costs as
# much as a failed single PUT. At two part sizes, a resume saves at least one full part.
MULTIPART_THRESHOLD = 2 * MULTIPART_PART_SIZE

_UNSAFE_KEY_CHARS = re.compile(r"[^A-Za-z0-9._-]")
# a length check is not a format check: a 64-character non-hex digest passes one and reaches the
# encoder, which cannot unhexlify it — on a device endpoint that is a 500 instead of a 400 the agent
# could act on. Case-insensitive because an agent formatting with %X is not wrong; stored lowercase
# so the comparison at verification time has one form to consider.
_SHA256 = re.compile(r"\A[0-9a-fA-F]{64}\Z")
# The agent sends every digest as hex, like the sha256: an 8-byte CRC is 16 characters, a 4-byte one
# 8. A CRC is big-endian, the byte order in which S3 and GCS report it: the number with its leading
# zeros. The storage layer converts to the base64 S3 wants, so one encoding crosses the wire and one
# form is stored. An odd number of characters is not hex, and an over-long value would reach
# Postgres as a DataError.
_DIGEST = re.compile(r"\A(?:[0-9a-fA-F]{2}){4,16}\Z")

_hosted_upload_signer = TimestampSigner(salt="zentral.contrib.turbo.uploads")


def upload_max_size(storage=None):
    return PRESIGNED_UPLOAD_MAX_SIZE if file_storage_has_presigned_uploads(storage) else hosted_upload_max_size()


def upload_mode(size, storage):
    """Single PUT or multipart. The server decides, and the agent reads the mode in the mint response.

    A single PUT is always possible: the S3 limit is 5 GiB, and upload_max_size is 2 GiB. Multipart is only
    an optimization.
    """
    if size >= MULTIPART_THRESHOLD and file_storage_has_multipart_uploads(storage):
        return UploadMode.MULTIPART
    return UploadMode.PUT


def part_lengths(size, part_size):
    """The mint response gives the length of each part, so the agent does not calculate them."""
    full, tail = divmod(size, part_size)
    lengths = [part_size] * full
    if tail:
        lengths.append(tail)
    return lengths


def upload_digests(storage=None):
    # The digests that the storage records, to fold into the agent's single read pass. With them,
    # verification reads no byte of the object. Not the SHA-256, which the agent always computes,
    # because it is Zentral's own identity for the artifact. On S3 this is crc64nvme, published from
    # the start even though only multipart enforces it: the server picks the mode, so an agent that
    # hashed only for the mode it expected would need a re-read the day the threshold moves.
    return [digest for digest in file_storage_recorded_digests(storage) if digest != "sha256"]


def parse_sha256(value):
    """The wire's sha256, lowercased — or None when it is not one."""
    if not isinstance(value, str) or not _SHA256.match(value):
        return None
    return value.lower()


def parse_digests(value):
    """The wire's storage digests, or None when the block is not usable.

    Unknown algorithms are dropped rather than refused: the set the server asks for can grow, and an
    agent that computed one this release does not store has done nothing wrong.
    """
    if value is None:
        return {}
    if not isinstance(value, dict):
        return None
    digests = {}
    for algorithm in ("crc64nvme", "crc32c"):
        digest = value.get(algorithm)
        if digest is None:
            continue
        if not isinstance(digest, str) or not _DIGEST.match(digest):
            return None
        # lowercased like the sha256, so the comparison at verification time has one form
        digests[algorithm] = digest.lower()
    return digests


def _safe(component):
    # A serial number is whatever the agent said it was, and it lands in the object key. A serial
    # holding a "/" would restructure the path, and one holding a space or a quote would make the key
    # awkward everywhere it is later echoed. Substitute rather than reject: the machine is enrolled,
    # its artifact is legitimate, and the key is ours to choose.
    safe = _UNSAFE_KEY_CHARS.sub("_", component)
    # dots survive that substitution, so a serial of "." or ".." would still be a traversal segment —
    # harmless on S3, where a key is an opaque string, but the fallback storage is a filesystem
    if not safe.strip("."):
        return "unknown"
    return safe


def build_upload_key(upload, artifact):
    """The object key, built by the server and stable for the life of the row.

    Stable matters twice: a retry re-signs the same key and overwrites in place instead of leaving a
    half-written twin, and the filename — built from the artifact declaration, the serial and the
    row's FIRST mint time — is what a browser saves, so no rename is needed anywhere later. First
    mint time rather than now, so a retry does not move the object. The agent's run_id never appears:
    the path segment is the row's own pk.
    """
    serial_number = _safe(upload.serial_number)
    minted_at = (upload.created_at or timezone.now()).strftime("%Y%m%d-%H%M%S")
    filename = f"{artifact.stem}_{serial_number}_{minted_at}{artifact.extension}"
    return f"turbo/uploads/{serial_number}/{upload.schedule_pk}/{upload.pk}/{filename}"


def sign_hosted_upload(upload):
    return _hosted_upload_signer.sign(str(upload.pk))


def unsign_hosted_upload(token):
    """The upload pk a hosted-upload token names, or None if it is forged or too old."""
    try:
        return _hosted_upload_signer.unsign(token, max_age=UPLOAD_URL_EXPIRY)
    except BadSignature:
        return None


def verify_upload(upload, reported, storage):
    """Does the storage agree with what the agent reported? The SECOND axis.

    It cannot reopen a spent shot. This runs after the gate has closed, and its whole output is the
    row's verification field and the flag that rides into the result event — "the agent says it
    uploaded" and "the storage agrees" stay two facts.

    The size and the digest reach here by two independent paths. One went out at the mint: S3 refused
    any body that did not match the values signed into the upload, and the hosted destination checks
    the SHA-256 itself. It comes back as the digest that the storage recorded. The other came home in
    the result. Verification is where the two copies meet, and on S3 and GCS Zentral reads no byte to
    compare them.

    Both legs are checked. An agent whose result contradicts its own mint is describing a different
    file, and comparing the stored object against the mint alone would miss it — on a signing storage
    that comparison is nearly tautological, since S3 enforced it on the way in.

    Returns an UploadVerification value, or None when nothing could be decided: a storage that timed
    out, a key we may not read, an object something else wrote without a checksum, or an upload with
    no declared digest to compare. Undecided is a real answer and deliberately not `missing`. The row
    stays pending, with a log entry, and nothing verifies it again later: a transient blip that
    permanently marked artifacts missing would be worse than no answer at all.
    """
    if not report_agrees_with_the_mint(upload, reported):
        return UploadVerification.MISMATCH
    try:
        stored = stat_object(upload.key, storage=storage)
    except Exception:
        logger.exception("Could not stat turbo upload %s", upload.pk)
        return None
    if stored is None:
        return UploadVerification.MISSING
    if stored["size"] != upload.size:
        return UploadVerification.MISMATCH
    stored_digests = stored["digests"]
    if not file_storage_recorded_digests(storage):
        # the file system storage records no digest, so the only way to know is to read the object:
        # a local read, under the small ceiling of the hosted destination
        try:
            stored_digests = {"sha256": sha256_object(upload.key, storage=storage)}
        except Exception:
            logger.exception("Could not hash turbo upload %s", upload.pk)
            return None
    declared_digests = {"sha256": upload.sha256, "crc64nvme": upload.crc64nvme, "crc32c": upload.crc32c}
    pairs = [(stored_digest, declared_digests[name]) for name, stored_digest in stored_digests.items()
             if stored_digest is not None and declared_digests.get(name)]
    if not pairs:
        # The storage records digests, and none of them can be compared: an object that something
        # else wrote, or an agent that did not declare a published digest. Saying so is more useful
        # than a verdict. Reading the object back is a download inside the request transaction.
        logger.error("Turbo upload %s: no digest to compare at %s", upload.pk, upload.key)
        return None
    if all(stored_digest == declared_digest for stored_digest, declared_digest in pairs):
        return UploadVerification.VERIFIED
    return UploadVerification.MISMATCH


def report_agrees_with_the_mint(upload, reported):
    # the result echoes the size and the digest a second time. Where it does, they have to be the
    # ones the mint signed: an agent that asks for a destination for one file and reports another has
    # told us about two files, and only one of them is at the key. Absent values are not a
    # contradiction — the row is what was signed either way.
    for attribute, declared in (("size", upload.size), ("sha256", upload.sha256)):
        echoed = reported.get(attribute)
        if isinstance(echoed, str):
            # parse_sha256 stores the digest lowercase, so the echo is read the same way
            echoed = echoed.lower()
        if echoed is not None and echoed != declared:
            logger.warning("Turbo upload %s: reported %s %r contradicts the minted %r",
                           upload.pk, attribute, echoed, declared)
            return False
    return True


def build_upload_destination(upload, artifact, storage, missing_parts=None):
    """Where to send the artifact: the part of the mint response that changes with the mode.

    A single PUT is one URL and its headers, with the same format for a presigned PUT and a hosted upload. A
    presigned PUT signs the length and the digest, so the storage refuses other bytes. Zentral must read
    the bytes of a hosted upload, so its maximum size is small.

    A multipart upload is the geometry and one presigned URL for each part. The geometry comes with the
    URLs, so the configuration does not publish it.
    """
    if upload.mode == UploadMode.MULTIPART:
        return {"upload_id": upload.upload_id,
                "part_size": upload.part_size,
                "parts": _presigned_parts(upload, storage, missing_parts)}
    if file_storage_has_presigned_uploads(storage):
        url, headers = generate_presigned_put(
            upload.key, upload.size, artifact.content_type, upload.sha256, UPLOAD_URL_EXPIRY,
            storage=storage,
        )
    else:
        url = "{}{}".format(api_base_url(),
                            reverse("turbo_public:upload", args=(sign_hosted_upload(upload),)))
        headers = {"Content-Type": artifact.content_type, "Content-Length": str(upload.size)}
    return {"url": url, "headers": headers}


def _presigned_parts(upload, storage, missing_parts):
    # the part size of the row, not MULTIPART_PART_SIZE: the parts of a resume must agree with the
    # parts that the agent uploaded before
    lengths = part_lengths(upload.size, upload.part_size)
    wanted = range(1, len(lengths) + 1)
    if missing_parts is not None:
        wanted = [n for n in missing_parts if 1 <= n <= len(lengths)]
    parts = []
    for number in wanted:
        url, headers = generate_presigned_part(
            upload.key, upload.upload_id, number, lengths[number - 1], UPLOAD_URL_EXPIRY, storage,
        )
        parts.append({"n": number, "url": url, "headers": headers})
    return parts


def start_multipart_upload(upload, artifact, storage):
    """Create the multipart upload of the row, once, at the first multipart mint.

    A resume signs the parts again with the upload id and the part size of the row.
    """
    upload.upload_id = create_multipart_upload(upload.key, artifact.content_type, storage)
    upload.part_size = MULTIPART_PART_SIZE


def build_download_response(request, upload, configuration):
    """The download of a collected artifact, for the console and for the API.

    A redirect to a signed URL, or the file of the file system storage. Each download posts an event.
    """
    if upload.status != UploadStatus.UPLOADED:
        # no object at this key
        raise Http404
    # the storage of all the upload calls. select_dist_storage() is for the MDM artifacts, and a separate dist
    # storage does not have the artifact.
    storage = storages["default"]
    # Before the redirect: after the redirect, S3 gives the error, a 404 or a 403 without s3:ListBucket, and
    # the event is for a file that does not exist.
    try:
        stored = stat_object(upload.key, storage=storage)
    except StorageError as error:
        level = logging.WARNING if isinstance(error, StorageUnavailable) else logging.ERROR
        logger.log(level, "Turbo upload %s: no answer from the storage: %s", upload.pk, error)
        return HttpResponse("The storage did not give the file.", status=503, content_type="text/plain")
    if stored is None:
        # expected: the bucket rule deletes objects, and the rows stay
        raise Http404
    post_turbo_artifact_downloaded_event(request, upload, configuration)
    filename = os.path.basename(upload.key)
    if file_storage_has_signed_urls(storage):
        return HttpResponseRedirect(generate_presigned_get(upload.key, filename, storage))
    return FileResponse(storage.open(upload.key), filename=filename, as_attachment=True)
