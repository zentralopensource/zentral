import base64
import hashlib
import io
import os
import plistlib
import tempfile
from unittest.mock import Mock, patch
from django.contrib.auth.models import Group
from django.urls import reverse
from django.utils.crypto import get_random_string
from django.test import TestCase

from accounts.models import APIToken, User
from tests.zentral_test_utils.login_case import LoginCase
from tests.zentral_test_utils.request_case import RequestCase
from tests.zentral_test_utils.list_ordering_case import ListOrderingCase
from zentral.contrib.inventory.models import MetaBusinessUnit, Tag
from zentral.contrib.mdm.models import Artifact, ArtifactVersion, ArtifactVersionTag, DeviceArtifact, TargetArtifact
from zentral.core.events.base import AuditEvent
from .utils import (build_plistfile, build_zipfile,
                    force_artifact, force_blueprint_artifact, force_dep_enrollment_session)


class MDMDataAssetsAPIViewsTestCase(TestCase, LoginCase, RequestCase, ListOrderingCase):
    maxDiff = None

    @classmethod
    def setUpTestData(cls):
        cls.service_account = User.objects.create(
            username=get_random_string(12),
            email="{}@zentral.io".format(get_random_string(12)),
            is_service_account=True
        )
        cls.user = User.objects.create_user("godzilla", "godzilla@zentral.io", get_random_string(12))
        cls.group = Group.objects.create(name=get_random_string(12))
        cls.service_account.groups.set([cls.group])
        cls.user.groups.set([cls.group])
        _, cls.api_key = APIToken.objects.create_for_user(cls.service_account)

    # LoginCase implementation

    def _get_user(self):
        return self.user

    def _get_group(self):
        return self.group

    def _get_url_namespace(self):
        return "mdm_api"

    # RequestCase implementation

    def _get_api_key(self):
        return self.api_key

    # list data assets

    def test_list_data_assets_unauthorized(self):
        response = self.get(reverse("mdm_api:data_assets"), include_token=False)
        self.assertEqual(response.status_code, 401)

    def test_list_data_assets_permission_denied(self):
        response = self.get(reverse("mdm_api:data_assets"))
        self.assertEqual(response.status_code, 403)

    def test_list_data_assets(self):
        artifact, (ea_av,) = force_artifact(artifact_type=Artifact.Type.DATA_ASSET)
        self.set_permissions("mdm.view_dataasset")
        response = self.get(reverse("mdm_api:data_assets"))
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertEqual(
            data,
            {'count': 1,
             'next': None,
             'previous': None,
             'results': [
                 {'id': str(ea_av.pk),
                  'artifact': str(artifact.pk),
                  'default_shard': 100,
                  'excluded_tags': [],
                  'file_sha256': ea_av.data_asset.file_sha256,
                  'file_size': ea_av.data_asset.file_size,
                  'filename': ea_av.data_asset.filename,
                  'ios': False,
                  'ios_max_version': '',
                  'ios_min_version': '',
                  'ipados': False,
                  'ipados_max_version': '',
                  'ipados_min_version': '',
                  'macos': True,
                  'macos_max_version': '',
                  'macos_min_version': '',
                  'shard_modulo': 100,
                  'tag_shards': [],
                  'tvos': False,
                  'tvos_max_version': '',
                  'tvos_min_version': '',
                  'type': 'ZIP',
                  'version': ea_av.version,
                  'created_at': ea_av.created_at.isoformat(),
                  'updated_at': ea_av.updated_at.isoformat()}
              ]}
        )

    def test_list_data_assets_ordering(self):
        _, artifact_versions = force_artifact(version_count=3, artifact_type=Artifact.Type.DATA_ASSET)
        ascending_ids = self.given_ordered_rows([(av, str(av.pk)) for av in artifact_versions])
        self.set_permissions("mdm.view_dataasset")
        self.assert_list_ordering(reverse("mdm_api:data_assets"), ascending_ids)

    def test_list_data_assets_pagination_pages_every_data_asset_once(self):
        _, artifact_versions = force_artifact(version_count=3, artifact_type=Artifact.Type.DATA_ASSET)
        ascending_ids = self.given_ordered_rows([(av, str(av.pk)) for av in artifact_versions])
        self.set_permissions("mdm.view_dataasset")
        self.assert_list_pages_every_row_once(reverse("mdm_api:data_assets"), ascending_ids)

    # data asset endpoint metadata
    #
    # The terraform provider reads the OPTIONS of the list endpoint to tell a Zentral that has
    # never heard of an attribute apart from one rejecting its value, so the shape of this answer
    # is a contract and not a DRF implementation detail. Note that Zentral asks for the view
    # permission on OPTIONS, where DRF asks for nothing.

    def test_options_data_assets_unauthorized(self):
        response = self.client.options(reverse("mdm_api:data_assets"))
        self.assertEqual(response.status_code, 401)

    def test_options_data_assets_permission_denied(self):
        response = self.client.options(reverse("mdm_api:data_assets"),
                                       HTTP_AUTHORIZATION=f"Token {self._get_api_key()}")
        self.assertEqual(response.status_code, 403)

    def test_options_data_assets_without_add_permission_has_no_actions(self):
        self.set_permissions("mdm.view_dataasset")
        response = self.client.options(reverse("mdm_api:data_assets"),
                                       HTTP_AUTHORIZATION=f"Token {self._get_api_key()}")
        self.assertEqual(response.status_code, 200)
        self.assertNotIn("actions", response.json())

    def test_options_data_assets(self):
        self.set_permissions("mdm.view_dataasset", "mdm.add_dataasset")
        response = self.client.options(reverse("mdm_api:data_assets"),
                                       HTTP_AUTHORIZATION=f"Token {self._get_api_key()}")
        self.assertEqual(response.status_code, 200)
        post_fields = response.json()["actions"]["POST"]
        self.assertIn("source", post_fields)
        self.assertFalse(post_fields["source"]["read_only"])
        self.assertFalse(post_fields["source"]["required"])
        self.assertFalse(post_fields["file_uri"]["required"])
        self.assertFalse(post_fields["file_uri"]["read_only"])
        self.assertFalse(post_fields["file_sha256"]["required"])
        self.assertTrue(post_fields["type"]["required"])
        self.assertTrue(post_fields["filename"]["read_only"])
        self.assertTrue(post_fields["file_size"]["read_only"])

    # create data asset

    def test_create_data_asset_unauthorized(self):
        artifact, _ = force_artifact(artifact_type=Artifact.Type.DATA_ASSET)
        response = self.post(reverse("mdm_api:data_assets"),
                             data={"artifact": str(artifact.pk),
                                   "type": "ZIP",
                                   "file_uri": "s3://yolo/fomo.zip",
                                   "file_sha256": 64 * "0",
                                   "macos": True,
                                   "version": 1},
                             include_token=False)
        self.assertEqual(response.status_code, 401)

    def test_create_data_asset_permission_denied(self):
        artifact, _ = force_artifact(artifact_type=Artifact.Type.DATA_ASSET)
        response = self.post(reverse("mdm_api:data_assets"),
                             data={"artifact": str(artifact.pk),
                                   "type": "ZIP",
                                   "file_uri": "s3://yolo/fomo.zip",
                                   "file_sha256": 64 * "0",
                                   "macos": True,
                                   "version": 1})
        self.assertEqual(response.status_code, 403)

    def test_create_data_asset_missing_fields_error(self):
        _, artifact, (ea_av,) = force_blueprint_artifact(
            artifact_type=Artifact.Type.DATA_ASSET
        )
        self.set_permissions("mdm.add_dataasset")
        response = self.post(reverse("mdm_api:data_assets"),
                             data={"artifact": str(artifact.pk),
                                   "macos": True,
                                   "version": 2})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(
            response.json(),
            {'type': ['This field is required.']}
        )

    def test_create_data_asset_plist_type_sha_error(self):
        _, artifact, (ea_av,) = force_blueprint_artifact(
            artifact_type=Artifact.Type.DATA_ASSET
        )
        self.set_permissions("mdm.add_dataasset")
        response = self.post(reverse("mdm_api:data_assets"),
                             data={"artifact": str(artifact.pk),
                                   "type": "YOLO",
                                   "file_uri": "s3://yolo/fomo.zip",
                                   "file_sha256": "0",
                                   "macos": True,
                                   "version": 2})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(
            response.json(),
            {'file_sha256': ['This value does not match the required pattern.'],
             'type': ['"YOLO" is not a valid choice.']}
        )

    def test_create_data_asset_plist_file_extension_error(self):
        _, artifact, (ea_av,) = force_blueprint_artifact(
            artifact_type=Artifact.Type.DATA_ASSET
        )
        self.set_permissions("mdm.add_dataasset")
        response = self.post(reverse("mdm_api:data_assets"),
                             data={"artifact": str(artifact.pk),
                                   "type": "PLIST",
                                   "file_uri": "s3://yolo/fomo.zip",
                                   "file_sha256": 64 * "0",
                                   "macos": True,
                                   "version": 2})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(
            response.json(),
            {'file_uri': ["Unsupported file extension: '.zip'"]}
        )

    def test_create_data_asset_zip_file_extension_error(self):
        _, artifact, (ea_av,) = force_blueprint_artifact(
            artifact_type=Artifact.Type.DATA_ASSET
        )
        self.set_permissions("mdm.add_dataasset")
        response = self.post(reverse("mdm_api:data_assets"),
                             data={"artifact": str(artifact.pk),
                                   "type": "ZIP",
                                   "file_uri": "s3://yolo/fomo.plist",
                                   "file_sha256": 64 * "0",
                                   "macos": True,
                                   "version": 2})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(
            response.json(),
            {'file_uri': ["Unsupported file extension: '.plist'"]}
        )

    def test_create_data_asset_unknown_scheme(self):
        _, artifact, (ea_av,) = force_blueprint_artifact(
            artifact_type=Artifact.Type.DATA_ASSET
        )
        self.set_permissions("mdm.add_dataasset")
        response = self.post(reverse("mdm_api:data_assets"),
                             data={"artifact": str(artifact.pk),
                                   "type": "ZIP",
                                   "file_uri": "ftp://yolo/fomo.zip",
                                   "file_sha256": 64 * "0",
                                   "macos": True,
                                   "version": 2})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(
            response.json(),
            {'file_uri': ["Unknown external resource URI scheme: 'ftp'"]}
        )

    @patch("zentral.utils.external_resources.boto3.client")
    def test_create_data_asset_s3_error(self, boto3_client):
        boom = Mock()
        boom.download_fileobj.side_effect = Exception(
            "An error occurred (403) when calling the HeadObject operation: Forbidden"
        )
        boto3_client.return_value = boom
        _, artifact, _ = force_blueprint_artifact(
            artifact_type=Artifact.Type.DATA_ASSET
        )
        self.set_permissions("mdm.add_dataasset")
        with patch.dict(os.environ, {"AWS_REGION": "eu-central-17"}):
            with self.assertLogs("zentral.contrib.mdm.serializers", level="ERROR") as captured:
                response = self.post(reverse("mdm_api:data_assets"),
                                     data={"artifact": str(artifact.pk),
                                           "type": "ZIP",
                                           "file_uri": "s3://yolo/fomo.zip",
                                           "file_sha256": 64 * "0",
                                           "macos": True,
                                           "version": 2})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(
            response.json(),
            {'file_uri': ['Could not download the data asset.']}
        )
        # the message from S3 stays on the server
        self.assertNotIn("HeadObject", response.content.decode())
        self.assertTrue(
            any("Could not download data asset from s3://yolo/fomo.zip" in r for r in captured.output)
        )
        boto3_client.assert_called_once_with("s3", region_name="eu-central-17")
        boom.download_fileobj.assert_called_once()
        self.assertEqual(boom.download_fileobj.call_args[0][0], "yolo")
        self.assertEqual(boom.download_fileobj.call_args[0][1], "fomo.zip")

    @patch("zentral.utils.external_resources.download_s3_external_resource")
    def test_create_data_asset_hash_mismatch(self, download_s3_external_resource):
        _, artifact, _ = force_blueprint_artifact(
            artifact_type=Artifact.Type.DATA_ASSET
        )
        download_s3_external_resource.return_value = build_zipfile()
        self.set_permissions("mdm.add_dataasset")
        response = self.post(reverse("mdm_api:data_assets"),
                             data={"artifact": str(artifact.pk),
                                   "type": "ZIP",
                                   "file_uri": "s3://yolo/fomo.zip",
                                   "file_sha256": 64 * "0",
                                   "macos": True,
                                   "version": 2})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(
            response.json(),
            {'file_uri': ['Hash mismatch']}
        )

    @patch("zentral.utils.external_resources.download_s3_external_resource")
    def test_create_data_asset_same_file_error(self, download_s3_external_resource):
        _, artifact, (av,) = force_blueprint_artifact(
            artifact_type=Artifact.Type.DATA_ASSET
        )
        zipfile = build_zipfile()
        file_sha256 = hashlib.sha256(zipfile.getvalue()).hexdigest()
        av.data_asset.file_sha256 = file_sha256  # create conflict
        av.data_asset.save()
        download_s3_external_resource.return_value = zipfile
        self.set_permissions("mdm.add_dataasset")
        response = self.post(reverse("mdm_api:data_assets"),
                             data={"artifact": str(artifact.pk),
                                   "type": "ZIP",
                                   "file_uri": "s3://yolo/fomo.zip",
                                   "file_sha256": file_sha256,
                                   "macos": True,
                                   "version": 2})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(
            response.json(),
            {'file_uri': ['This file is not different from the latest one']}
        )

    @patch("zentral.utils.external_resources.download_s3_external_resource")
    def test_create_data_asset_invalid_zip_error(self, download_s3_external_resource):
        _, artifact, (av,) = force_blueprint_artifact(
            artifact_type=Artifact.Type.DATA_ASSET
        )
        with tempfile.NamedTemporaryFile(delete=False) as tmp_data_asset_file:
            zipfile = io.BytesIO(b"0123")
            zipfile.name = tmp_data_asset_file.name
            zipfile.seek(0)
            zipfile_content = zipfile.getvalue()
            tmp_data_asset_file.write(zipfile_content)
            tmp_data_asset_file.close()
        self.assertTrue(os.path.exists(tmp_data_asset_file.name))
        file_sha256 = hashlib.sha256(zipfile_content).hexdigest()
        download_s3_external_resource.return_value = zipfile
        self.set_permissions("mdm.add_dataasset")
        response = self.post(reverse("mdm_api:data_assets"),
                             data={"artifact": str(artifact.pk),
                                   "type": "ZIP",
                                   "file_uri": "s3://yolo/fomo.zip",
                                   "file_sha256": file_sha256,
                                   "macos": True,
                                   "version": 2})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(
            response.json(),
            {'file_uri': ['Invalid ZIP file']}
        )
        self.assertFalse(os.path.exists(tmp_data_asset_file.name))

    @patch("zentral.utils.external_resources.download_s3_external_resource")
    def test_create_data_asset_invalid_plist_error(self, download_s3_external_resource):
        _, artifact, (av,) = force_blueprint_artifact(
            artifact_type=Artifact.Type.DATA_ASSET
        )
        with tempfile.NamedTemporaryFile(delete=False) as tmp_data_asset_file:
            plistfile = io.BytesIO(b"\x00")
            plistfile.name = tmp_data_asset_file.name
            plistfile.seek(0)
            plistfile_content = plistfile.getvalue()
            tmp_data_asset_file.write(plistfile_content)
            tmp_data_asset_file.close()
        self.assertTrue(os.path.exists(tmp_data_asset_file.name))
        file_sha256 = hashlib.sha256(plistfile_content).hexdigest()
        download_s3_external_resource.return_value = plistfile
        self.set_permissions("mdm.add_dataasset")
        response = self.post(reverse("mdm_api:data_assets"),
                             data={"artifact": str(artifact.pk),
                                   "type": "PLIST",
                                   "file_uri": "s3://yolo/fomo.plist",
                                   "file_sha256": file_sha256,
                                   "macos": True,
                                   "version": 2})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(
            response.json(),
            {'file_uri': ['Invalid PLIST file']}
        )
        self.assertFalse(os.path.exists(tmp_data_asset_file.name))

    def test_create_data_asset_file_sha256_extra_characters_error(self):
        artifact, _ = force_artifact(artifact_type=Artifact.Type.DATA_ASSET)
        self.set_permissions("mdm.add_dataasset")
        response = self.post(reverse("mdm_api:data_assets"),
                             data={"artifact": str(artifact.pk),
                                   "type": "ZIP",
                                   "file_uri": "s3://yolo/fomo.zip",
                                   "file_sha256": 64 * "0" + "yolo",
                                   "macos": True,
                                   "version": 2})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(
            response.json(),
            {'file_sha256': ['This value does not match the required pattern.']}
        )

    @patch("zentral.utils.external_resources.download_s3_external_resource")
    def test_create_data_asset_binary_plist_error(self, download_s3_external_resource):
        _, artifact, (av,) = force_blueprint_artifact(
            artifact_type=Artifact.Type.DATA_ASSET
        )
        with tempfile.NamedTemporaryFile(delete=False) as tmp_data_asset_file:
            plistfile = io.BytesIO()
            plistlib.dump({"un": 2}, plistfile, fmt=plistlib.FMT_BINARY)
            plistfile.name = tmp_data_asset_file.name
            plistfile.seek(0)
            plistfile_content = plistfile.getvalue()
            tmp_data_asset_file.write(plistfile_content)
            tmp_data_asset_file.close()
        file_sha256 = hashlib.sha256(plistfile_content).hexdigest()
        download_s3_external_resource.return_value = plistfile
        self.set_permissions("mdm.add_dataasset")
        response = self.post(reverse("mdm_api:data_assets"),
                             data={"artifact": str(artifact.pk),
                                   "type": "PLIST",
                                   "file_uri": "s3://yolo/fomo.plist",
                                   "file_sha256": file_sha256,
                                   "macos": True,
                                   "version": 2})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(
            response.json(),
            {'file_uri': ['Invalid PLIST file']}
        )
        self.assertFalse(os.path.exists(tmp_data_asset_file.name))

    @patch("zentral.core.queues.backends.kombu.EventQueues.post_event")
    @patch("zentral.utils.external_resources.download_s3_external_resource")
    def test_create_data_asset(self, download_s3_external_resource, post_event):
        with tempfile.NamedTemporaryFile(delete=False) as tmp_data_asset_file:
            zipfile = build_zipfile(filename=tmp_data_asset_file.name, random=True)
            zipfile_content = zipfile.getvalue()
            tmp_data_asset_file.write(zipfile_content)
            tmp_data_asset_file.close()
        self.assertTrue(os.path.exists(tmp_data_asset_file.name))
        file_sha256 = hashlib.sha256(zipfile_content).hexdigest()
        file_size = len(zipfile_content)
        download_s3_external_resource.return_value = zipfile
        blueprint_artifact, artifact, _ = force_blueprint_artifact(
            artifact_type=Artifact.Type.DATA_ASSET,
        )
        blueprint = blueprint_artifact.blueprint
        self.assertEqual(len(blueprint.serialized_artifacts[str(artifact.pk)]["versions"]), 1)
        self.set_permissions("mdm.add_dataasset")
        excluded_tag = Tag.objects.create(name=get_random_string(12))
        shard_tag = Tag.objects.create(name=get_random_string(12))
        with self.captureOnCommitCallbacks(execute=True) as callbacks:
            response = self.post(reverse("mdm_api:data_assets"),
                                 data={"artifact": str(artifact.pk),
                                       "type": "ZIP",
                                       "file_uri": "s3://yolo/fomo.zip",
                                       "file_sha256": file_sha256,
                                       "macos": True,
                                       "macos_max_version": "",  # blank OK
                                       "macos_min_version": "13.3.1",
                                       "excluded_tags": [excluded_tag.pk],
                                       "shard_modulo": 10,
                                       "default_shard": 0,
                                       "tag_shards": [{"tag": shard_tag.pk, "shard": 5}],
                                       "version": 17})
        self.assertEqual(response.status_code, 201)
        self.assertFalse(os.path.exists(tmp_data_asset_file.name))
        self.assertEqual(len(callbacks), 1)
        data = response.json()
        ea_av = artifact.artifactversion_set.all().order_by("-created_at").first()
        self.assertEqual(
            data,
            {'id': str(ea_av.pk),
             'artifact': str(artifact.pk),
             'default_shard': 0,
             'excluded_tags': [excluded_tag.pk],
             'file_sha256': file_sha256,
             'file_size': file_size,
             'filename': 'fomo.zip',
             'ios': False,
             'ios_max_version': '',
             'ios_min_version': '',
             'ipados': False,
             'ipados_max_version': '',
             'ipados_min_version': '',
             'macos': True,
             'macos_max_version': '',
             'macos_min_version': '13.3.1',
             'shard_modulo': 10,
             'tag_shards': [{"tag": shard_tag.pk, "shard": 5}],
             'tvos': False,
             'tvos_max_version': '',
             'tvos_min_version': '',
             'type': 'ZIP',
             'version': 17,
             'created_at': ea_av.created_at.isoformat(),
             'updated_at': ea_av.updated_at.isoformat()}
        )
        event = post_event.call_args_list[0].args[0]
        self.assertIsInstance(event, AuditEvent)
        self.assertEqual(
            event.payload,
            {"action": "created",
             "object": {
                 "model": "mdm.dataasset",
                 "pk": str(ea_av.data_asset.pk),
                 "new_value": {
                     "pk": str(ea_av.pk),
                     "artifact": {"pk": str(artifact.pk), "name": artifact.name},
                     'default_shard': 0,
                     'excluded_tags': [{"pk": excluded_tag.pk, "name": excluded_tag.name}],
                     'file_sha256': file_sha256,
                     'file_size': file_size,
                     'filename': 'fomo.zip',
                     'ios': False,
                     'ios_max_version': '',
                     'ios_min_version': '',
                     'ipados': False,
                     'ipados_max_version': '',
                     'ipados_min_version': '',
                     'macos': True,
                     'macos_max_version': '',
                     'macos_min_version': '13.3.1',
                     'shard_modulo': 10,
                     'tag_shards': [{"tag": {"pk": shard_tag.pk, "name": shard_tag.name}, "shard": 5}],
                     'tvos': False,
                     'tvos_max_version': '',
                     'tvos_min_version': '',
                     'type': 'ZIP',
                     'version': 17,
                     "created_at": ea_av.created_at.isoformat(),
                     "updated_at": ea_av.updated_at.isoformat()
                 }
              }}
        )
        metadata = event.metadata.serialize()
        self.assertEqual(metadata["objects"], {"mdm_data_asset": [str(ea_av.data_asset.pk)]})
        self.assertEqual(sorted(metadata["tags"]), ["mdm", "zentral"])
        blueprint.refresh_from_db()
        self.assertEqual(len(blueprint.serialized_artifacts[str(artifact.pk)]["versions"]), 2)

    # create data asset from an inline source

    @patch("zentral.core.queues.backends.kombu.EventQueues.post_event")
    def test_create_data_asset_source_plist(self, post_event):
        artifact, _ = force_artifact(artifact_type=Artifact.Type.DATA_ASSET)
        content = build_plistfile(random=True).getvalue()
        self.set_permissions("mdm.add_dataasset")
        with self.captureOnCommitCallbacks(execute=True):
            response = self.post(reverse("mdm_api:data_assets"),
                                 data={"artifact": str(artifact.pk),
                                       "type": "PLIST",
                                       "source": base64.b64encode(content).decode("ascii"),
                                       "macos": True,
                                       "version": 2})
        self.assertEqual(response.status_code, 201)
        data = response.json()
        self.assertEqual(data["filename"], "")
        self.assertEqual(data["file_sha256"], hashlib.sha256(content).hexdigest())
        self.assertEqual(data["file_size"], len(content))
        data_asset = ArtifactVersion.objects.get(pk=data["id"]).data_asset
        # the extension of the stored file is what sets the content type of the object
        self.assertTrue(data_asset.file.name.endswith(".plist"))
        data_asset.file.open("rb")
        self.assertEqual(data_asset.file.read(), content)
        data_asset.file.close()

    def test_create_data_asset_source_zip(self):
        artifact, _ = force_artifact(artifact_type=Artifact.Type.DATA_ASSET)
        content = build_zipfile(random=True).getvalue()
        self.set_permissions("mdm.add_dataasset")
        with self.captureOnCommitCallbacks(execute=True):
            response = self.post(reverse("mdm_api:data_assets"),
                                 data={"artifact": str(artifact.pk),
                                       "type": "ZIP",
                                       "source": base64.b64encode(content).decode("ascii"),
                                       "macos": True,
                                       "version": 2})
        self.assertEqual(response.status_code, 201)
        data = response.json()
        self.assertEqual(data["filename"], "")
        data_asset = ArtifactVersion.objects.get(pk=data["id"]).data_asset
        self.assertTrue(data_asset.file.name.endswith(".zip"))

    def test_create_data_asset_source_matching_file_sha256(self):
        artifact, _ = force_artifact(artifact_type=Artifact.Type.DATA_ASSET)
        content = build_plistfile(random=True).getvalue()
        self.set_permissions("mdm.add_dataasset")
        with self.captureOnCommitCallbacks(execute=True):
            response = self.post(reverse("mdm_api:data_assets"),
                                 data={"artifact": str(artifact.pk),
                                       "type": "PLIST",
                                       "source": base64.b64encode(content).decode("ascii"),
                                       "file_sha256": hashlib.sha256(content).hexdigest(),
                                       "macos": True,
                                       "version": 2})
        self.assertEqual(response.status_code, 201)

    def test_create_data_asset_source_hash_mismatch(self):
        artifact, _ = force_artifact(artifact_type=Artifact.Type.DATA_ASSET)
        content = build_plistfile(random=True).getvalue()
        self.set_permissions("mdm.add_dataasset")
        response = self.post(reverse("mdm_api:data_assets"),
                             data={"artifact": str(artifact.pk),
                                   "type": "PLIST",
                                   "source": base64.b64encode(content).decode("ascii"),
                                   "file_sha256": 64 * "0",
                                   "macos": True,
                                   "version": 2})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json(), {"file_sha256": ["Hash mismatch"]})

    def test_create_data_asset_source_invalid_plist(self):
        artifact, _ = force_artifact(artifact_type=Artifact.Type.DATA_ASSET)
        self.set_permissions("mdm.add_dataasset")
        response = self.post(reverse("mdm_api:data_assets"),
                             data={"artifact": str(artifact.pk),
                                   "type": "PLIST",
                                   "source": base64.b64encode(b"\x00").decode("ascii"),
                                   "macos": True,
                                   "version": 2})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json(), {"source": ["Invalid PLIST file"]})

    def test_create_data_asset_source_invalid_zip(self):
        artifact, _ = force_artifact(artifact_type=Artifact.Type.DATA_ASSET)
        self.set_permissions("mdm.add_dataasset")
        response = self.post(reverse("mdm_api:data_assets"),
                             data={"artifact": str(artifact.pk),
                                   "type": "ZIP",
                                   "source": base64.b64encode(b"\x00").decode("ascii"),
                                   "macos": True,
                                   "version": 2})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json(), {"source": ["Invalid ZIP file"]})

    def test_create_data_asset_source_not_different_from_latest_one(self):
        artifact, (ea_av,) = force_artifact(artifact_type=Artifact.Type.DATA_ASSET)
        data_asset = ea_av.data_asset
        data_asset.file.open("rb")
        content = data_asset.file.read()
        data_asset.file.close()
        self.set_permissions("mdm.add_dataasset")
        response = self.post(reverse("mdm_api:data_assets"),
                             data={"artifact": str(artifact.pk),
                                   "type": "ZIP",
                                   "source": base64.b64encode(content).decode("ascii"),
                                   "macos": True,
                                   "version": 2})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json(), {"source": ["This file is not different from the latest one"]})

    def test_create_data_asset_source_and_file_uri_error(self):
        artifact, _ = force_artifact(artifact_type=Artifact.Type.DATA_ASSET)
        content = build_plistfile(random=True).getvalue()
        self.set_permissions("mdm.add_dataasset")
        response = self.post(reverse("mdm_api:data_assets"),
                             data={"artifact": str(artifact.pk),
                                   "type": "PLIST",
                                   "file_uri": "s3://yolo/fomo.plist",
                                   "file_sha256": hashlib.sha256(content).hexdigest(),
                                   "source": base64.b64encode(content).decode("ascii"),
                                   "macos": True,
                                   "version": 2})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(
            response.json(),
            {"non_field_errors": ["file_uri and source are mutually exclusive"]}
        )

    def test_create_data_asset_no_source_no_file_uri_error(self):
        artifact, _ = force_artifact(artifact_type=Artifact.Type.DATA_ASSET)
        self.set_permissions("mdm.add_dataasset")
        response = self.post(reverse("mdm_api:data_assets"),
                             data={"artifact": str(artifact.pk),
                                   "type": "PLIST",
                                   "macos": True,
                                   "version": 2})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(
            response.json(),
            {"non_field_errors": ["file_uri or source is required"]}
        )

    def test_create_data_asset_file_uri_without_file_sha256_error(self):
        artifact, _ = force_artifact(artifact_type=Artifact.Type.DATA_ASSET)
        self.set_permissions("mdm.add_dataasset")
        response = self.post(reverse("mdm_api:data_assets"),
                             data={"artifact": str(artifact.pk),
                                   "type": "PLIST",
                                   "file_uri": "s3://yolo/fomo.plist",
                                   "macos": True,
                                   "version": 2})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(
            response.json(),
            {"file_sha256": ["This field is required with file_uri"]}
        )

    def test_create_data_asset_source_invalid_base64_error(self):
        artifact, _ = force_artifact(artifact_type=Artifact.Type.DATA_ASSET)
        self.set_permissions("mdm.add_dataasset")
        response = self.post(reverse("mdm_api:data_assets"),
                             data={"artifact": str(artifact.pk),
                                   "type": "PLIST",
                                   "source": "YQ",  # length not a multiple of four
                                   "macos": True,
                                   "version": 2})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json(), {"source": ["Invalid base64-encoded value"]})

    # get data asset

    def test_get_data_asset_unauthorized(self):
        artifact, (ea_av,) = force_artifact(artifact_type=Artifact.Type.DATA_ASSET)
        response = self.get(reverse("mdm_api:data_asset", args=(ea_av.pk,)), include_token=False)
        self.assertEqual(response.status_code, 401)

    def test_get_data_asset_permission_denied(self):
        artifact, (ea_av,) = force_artifact()
        response = self.get(reverse("mdm_api:data_asset", args=(ea_av.pk,)))
        self.assertEqual(response.status_code, 403)

    def test_get_artifact(self):
        force_artifact()
        artifact, (ea_av,) = force_artifact(artifact_type=Artifact.Type.DATA_ASSET)
        self.set_permissions("mdm.view_dataasset")
        response = self.get(reverse("mdm_api:data_asset", args=(ea_av.pk,)))
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertEqual(
            data,
            {'id': str(ea_av.pk),
             'artifact': str(artifact.pk),
             'default_shard': 100,
             'excluded_tags': [],
             'file_sha256': ea_av.data_asset.file_sha256,
             'file_size': ea_av.data_asset.file_size,
             'filename': ea_av.data_asset.filename,
             'ios': False,
             'ios_max_version': '',
             'ios_min_version': '',
             'ipados': False,
             'ipados_max_version': '',
             'ipados_min_version': '',
             'macos': True,
             'macos_max_version': '',
             'macos_min_version': '',
             'shard_modulo': 100,
             'tag_shards': [],
             'tvos': False,
             'tvos_max_version': '',
             'tvos_min_version': '',
             'type': 'ZIP',
             'version': ea_av.version,
             'created_at': ea_av.created_at.isoformat(),
             'updated_at': ea_av.updated_at.isoformat()}
        )

    # update data asset

    def test_update_data_asset_unauthorized(self):
        artifact, (ea_av,) = force_artifact(artifact_type=Artifact.Type.DATA_ASSET)
        response = self.put(reverse("mdm_api:data_asset", args=(ea_av.pk,)),
                            data={"artifact": str(artifact.pk),
                                  "type": "ZIP",
                                  "file_uri": "s3://yolo/fomo.zip",
                                  "file_sha256": 64 * "0",
                                  "macos": True,
                                  "version": 1},
                            include_token=False)
        self.assertEqual(response.status_code, 401)

    def test_update_data_asset_permission_denied(self):
        artifact, (ea_av,) = force_artifact(artifact_type=Artifact.Type.DATA_ASSET)
        response = self.put(reverse("mdm_api:data_asset", args=(ea_av.pk,)),
                            data={"artifact": str(artifact.pk),
                                  "type": "ZIP",
                                  "file_uri": "s3://yolo/fomo.zip",
                                  "file_sha256": 64 * "0",
                                  "macos": True,
                                  "version": 1})
        self.assertEqual(response.status_code, 403)

    @patch("zentral.core.queues.backends.kombu.EventQueues.post_event")
    @patch("zentral.utils.external_resources.download_s3_external_resource")
    def test_update_data_asset(self, download_s3_external_resource, post_event):
        blueprint_artifact, artifact, (ea_av,) = force_blueprint_artifact(
            artifact_type=Artifact.Type.DATA_ASSET
        )
        with tempfile.NamedTemporaryFile(delete=False) as tmp_data_asset_file:
            plistfile = build_plistfile(filename=tmp_data_asset_file.name, random=True)
            plistfile_content = plistfile.getvalue()
            tmp_data_asset_file.write(plistfile_content)
            tmp_data_asset_file.close()
        self.assertTrue(os.path.exists(tmp_data_asset_file.name))
        file_sha256 = hashlib.sha256(plistfile_content).hexdigest()
        file_size = len(plistfile_content)
        download_s3_external_resource.return_value = plistfile
        blueprint = blueprint_artifact.blueprint
        self.assertEqual(blueprint.serialized_artifacts[str(artifact.pk)]["versions"][0]["excluded_tags"], [])
        ea_av.excluded_tags.set([Tag.objects.create(name=get_random_string(12))])
        ea_av.data_asset.save()
        ArtifactVersionTag.objects.create(artifact_version=ea_av,
                                          tag=Tag.objects.create(name=get_random_string(12)),
                                          shard=1)
        prev_value = ea_av.data_asset.serialize_for_event()
        self.set_permissions("mdm.change_dataasset")
        excluded_tag = Tag.objects.create(name=get_random_string(12))
        shard_tag = Tag.objects.create(name=get_random_string(12))
        with self.captureOnCommitCallbacks(execute=True) as callbacks:
            response = self.put(reverse("mdm_api:data_asset", args=(ea_av.pk,)),
                                data={"artifact": str(artifact.pk),
                                      "type": "PLIST",
                                      "file_uri": "s3://yolo/fomo.plist",
                                      "file_sha256": file_sha256,
                                      "macos": True,
                                      "macos_min_version": "13.3.1",
                                      "excluded_tags": [excluded_tag.pk],
                                      "shard_modulo": 10,
                                      "default_shard": 0,
                                      "tag_shards": [{"tag": shard_tag.pk, "shard": 5}],
                                      "version": 17})
        self.assertEqual(response.status_code, 200)
        self.assertFalse(os.path.exists(tmp_data_asset_file.name))
        self.assertEqual(len(callbacks), 1)
        data = response.json()
        ea_av.refresh_from_db()
        self.assertEqual(
            data,
            {'id': str(ea_av.pk),
             'artifact': str(artifact.pk),
             'default_shard': 0,
             'excluded_tags': [excluded_tag.pk],
             'file_sha256': file_sha256,
             'file_size': file_size,
             'filename': "fomo.plist",
             'ios': False,
             'ios_max_version': '',
             'ios_min_version': '',
             'ipados': False,
             'ipados_max_version': '',
             'ipados_min_version': '',
             'macos': True,
             'macos_max_version': '',
             'macos_min_version': '13.3.1',
             'shard_modulo': 10,
             'tag_shards': [{"tag": shard_tag.pk, "shard": 5}],
             'tvos': False,
             'tvos_max_version': '',
             'tvos_min_version': '',
             'type': 'PLIST',
             'version': 17,
             'created_at': ea_av.created_at.isoformat(),
             'updated_at': ea_av.updated_at.isoformat()}
        )
        event = post_event.call_args_list[0].args[0]
        self.assertIsInstance(event, AuditEvent)
        self.assertEqual(
            event.payload,
            {"action": "updated",
             "object": {
                 "model": "mdm.dataasset",
                 "pk": str(ea_av.data_asset.pk),
                 "new_value": {
                     "pk": str(ea_av.pk),
                     "artifact": {"pk": str(artifact.pk), "name": artifact.name},
                     'default_shard': 0,
                     'excluded_tags': [{"pk": excluded_tag.pk, "name": excluded_tag.name}],
                     'file_sha256': file_sha256,
                     'file_size': file_size,
                     'filename': "fomo.plist",
                     'ios': False,
                     'ios_max_version': '',
                     'ios_min_version': '',
                     'ipados': False,
                     'ipados_max_version': '',
                     'ipados_min_version': '',
                     'macos': True,
                     'macos_max_version': '',
                     'macos_min_version': '13.3.1',
                     'shard_modulo': 10,
                     'tag_shards': [{"tag": {"pk": shard_tag.pk, "name": shard_tag.name}, "shard": 5}],
                     'tvos': False,
                     'tvos_max_version': '',
                     'tvos_min_version': '',
                     'type': 'PLIST',
                     'version': 17,
                     "created_at": ea_av.created_at.isoformat(),
                     "updated_at": ea_av.updated_at.isoformat()
                 },
                 "prev_value": prev_value,
              }}
        )
        metadata = event.metadata.serialize()
        self.assertEqual(metadata["objects"], {"mdm_data_asset": [str(ea_av.data_asset.pk)]})
        self.assertEqual(sorted(metadata["tags"]), ["mdm", "zentral"])
        blueprint.refresh_from_db()
        self.assertEqual(blueprint.serialized_artifacts[str(artifact.pk)]["versions"][0]["excluded_tags"],
                         [excluded_tag.pk])

    @patch("zentral.core.queues.backends.kombu.EventQueues.post_event")
    @patch("zentral.utils.external_resources.download_s3_external_resource")
    def test_update_data_asset_same_file(self, download_s3_external_resource, post_event):
        artifact, (ea_av,) = force_artifact(artifact_type=Artifact.Type.DATA_ASSET)
        data_asset = ea_av.data_asset
        data_asset.file.open("rb")
        content = data_asset.file.read()
        data_asset.file.close()
        with tempfile.NamedTemporaryFile(suffix=".zip", delete=False) as tmp_data_asset_file:
            tmp_data_asset_file.write(content)
            tmp_data_asset_file.close()
        zipfile_buffer = io.BytesIO(content)
        zipfile_buffer.name = tmp_data_asset_file.name
        download_s3_external_resource.return_value = zipfile_buffer
        self.set_permissions("mdm.change_dataasset")
        response = self.put(reverse("mdm_api:data_asset", args=(ea_av.pk,)),
                            data={"artifact": str(artifact.pk),
                                  "type": "ZIP",
                                  "file_uri": "s3://yolo/fomo.zip",
                                  "file_sha256": data_asset.file_sha256,
                                  "macos": True,
                                  "macos_min_version": "14.0",
                                  "version": ea_av.version})
        self.assertEqual(response.status_code, 200)
        ea_av.refresh_from_db()
        self.assertEqual(ea_av.macos_min_version, "14.0")
        self.assertEqual(ea_av.data_asset.file_sha256, data_asset.file_sha256)

    def test_update_data_asset_file_of_other_version(self):
        artifact, (av2, av1) = force_artifact(version_count=2, artifact_type=Artifact.Type.DATA_ASSET)
        data_asset = av2.data_asset
        data_asset.file.open("rb")
        content = data_asset.file.read()
        data_asset.file.close()
        self.set_permissions("mdm.change_dataasset")
        response = self.put(reverse("mdm_api:data_asset", args=(av1.pk,)),
                            data={"artifact": str(artifact.pk),
                                  "type": "ZIP",
                                  "source": base64.b64encode(content).decode("ascii"),
                                  "macos": True,
                                  "version": av1.version})
        self.assertEqual(response.status_code, 200)
        av1.refresh_from_db()
        self.assertEqual(av1.data_asset.file_sha256, hashlib.sha256(content).hexdigest())

    def test_update_data_asset_source(self):
        artifact, (ea_av,) = force_artifact(artifact_type=Artifact.Type.DATA_ASSET)
        content = build_zipfile(random=True).getvalue()
        self.set_permissions("mdm.change_dataasset")
        with self.captureOnCommitCallbacks(execute=True):
            response = self.put(reverse("mdm_api:data_asset", args=(ea_av.pk,)),
                                data={"artifact": str(artifact.pk),
                                      "type": "ZIP",
                                      "source": base64.b64encode(content).decode("ascii"),
                                      "macos": True,
                                      "version": ea_av.version})
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertEqual(data["filename"], "")
        self.assertEqual(data["file_sha256"], hashlib.sha256(content).hexdigest())
        ea_av.refresh_from_db()
        self.assertTrue(ea_av.data_asset.file.name.endswith(".zip"))

    # delete data asset

    def test_delete_data_asset_unauthorized(self):
        artifact, (ea_av,) = force_artifact(artifact_type=Artifact.Type.DATA_ASSET)
        response = self.delete(reverse("mdm_api:data_asset", args=(ea_av.pk,)),
                               include_token=False)
        self.assertEqual(response.status_code, 401)

    def test_delete_data_asset_permission_denied(self):
        artifact, (ea_av,) = force_artifact(artifact_type=Artifact.Type.DATA_ASSET)
        response = self.delete(reverse("mdm_api:data_asset", args=(ea_av.pk,)))
        self.assertEqual(response.status_code, 403)

    def test_delete_data_asset_cannot_be_deleted(self):
        artifact, (ea_av,) = force_artifact(artifact_type=Artifact.Type.DATA_ASSET)
        session, _, _ = force_dep_enrollment_session(MetaBusinessUnit.objects.create(name=get_random_string(12)),
                                                     completed=True)
        DeviceArtifact.objects.create(
            enrolled_device=session.enrolled_device,
            artifact_version=ea_av,
            status=TargetArtifact.Status.INSTALLED
        )
        self.set_permissions("mdm.delete_dataasset")
        response = self.delete(reverse("mdm_api:data_asset", args=(ea_av.pk,)))
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json(), ["This data asset cannot be deleted"])

    @patch("zentral.core.queues.backends.kombu.EventQueues.post_event")
    def test_delete_data_asset(self, post_event):
        blueprint_artifact, artifact, (ea_av,) = force_blueprint_artifact(
            artifact_type=Artifact.Type.DATA_ASSET
        )
        blueprint = blueprint_artifact.blueprint
        self.assertEqual(len(blueprint.serialized_artifacts[str(artifact.pk)]["versions"]), 1)
        self.assertEqual(blueprint.serialized_artifacts[str(artifact.pk)]["versions"][0]["pk"],
                         str(ea_av.pk))
        prev_value = ea_av.data_asset.serialize_for_event()
        self.set_permissions("mdm.delete_dataasset")
        with self.captureOnCommitCallbacks(execute=True) as callbacks:
            response = self.delete(reverse("mdm_api:data_asset", args=(ea_av.pk,)))
        self.assertEqual(response.status_code, 204)
        self.assertEqual(len(callbacks), 1)
        event = post_event.call_args_list[0].args[0]
        self.assertIsInstance(event, AuditEvent)
        self.assertEqual(
            event.payload,
            {"action": "deleted",
             "object": {
                 "model": "mdm.dataasset",
                 "pk": str(ea_av.data_asset.pk),
                 "prev_value": prev_value,
             }}
        )
        metadata = event.metadata.serialize()
        self.assertEqual(metadata["objects"], {"mdm_data_asset": [str(ea_av.data_asset.pk)]})
        self.assertEqual(sorted(metadata["tags"]), ["mdm", "zentral"])
        self.assertEqual(ArtifactVersion.objects.filter(pk=ea_av.pk).count(), 0)
        blueprint.refresh_from_db()
        self.assertEqual(len(blueprint.serialized_artifacts[str(artifact.pk)]["versions"]), 0)
