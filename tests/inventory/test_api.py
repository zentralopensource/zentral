import io
from unittest.mock import patch
import uuid
import pyarrow.parquet as pq
from django_celery_results.models import TaskResult
from django.contrib.auth.models import Group
from django.core.files.storage import default_storage
from django.test import TestCase
from django.urls import reverse
from django.utils.crypto import get_random_string
from rest_framework import status

from accounts.models import APIToken, User, UserTask
from tests.zentral_test_utils.login_case import LoginCase
from tests.zentral_test_utils.request_case import RequestCase
from zentral.contrib.inventory.pbac import create_tag_action, delete_tag_action, update_tag_action, view_tag_action
from zentral.contrib.inventory.models import (CurrentMachineSnapshot, MachineSnapshot,
                                              MachineSnapshotCommit, MachineTag,
                                              MetaBusinessUnit, Tag, Taxonomy)
from zentral.contrib.inventory.events import ArchiveMachine
from zentral.core.events.base import AuditEvent
from zentral.contrib.inventory.tasks import export_full_inventory
from zentral.contrib.inventory.utils import FULL_EXPORT_TABLE_NAMES
from tests.server_base.utils import force_task_result


class InventoryAPITests(TestCase, LoginCase, RequestCase):
    maxDiff = None

    @classmethod
    def setUpTestData(cls):
        cls.user = User.objects.create_user(
            get_random_string(12),
            "{}@zentral.io".format(get_random_string(12)),
            get_random_string(12)
        )
        cls.group = Group.objects.create(name=get_random_string(12))
        cls.user.groups.set([cls.group])
        cls.api_token, cls.api_key = APIToken.objects.create_for_user(user=cls.user)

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

    # utils

    def commit_machine_snapshot(self, serial_number=None, computer_name=None):
        if serial_number is None:
            serial_number = get_random_string(12)
        source = {"module": "tests.zentral.io", "name": "Zentral Tests"}
        tree = {
            "source": source,
            "business_unit": {"name": "yo bu",
                              "reference": "bu1",
                              "source": source,
                              "links": [{"anchor_text": "bu link",
                                         "url": "http://bu-link.de"}]},
            "groups": [{"name": "yo grp",
                        "reference": "grp1",
                        "source": source,
                        "links": [{"anchor_text": "group link",
                                   "url": "http://group-link.de"}]}],
            "os_version": {'name': 'OS X', 'major': 10, 'minor': 11, 'patch': 1},
            "osx_app_instances": [
                {'app': {'bundle_id': 'io.zentral.baller',
                         'bundle_name': 'Baller.app',
                         'bundle_version': '123',
                         'bundle_version_str': '1.2.3'},
                 'bundle_path': "/Applications/Baller.app"}
            ],
            "serial_number": serial_number,
        }
        if computer_name:
            tree["system_info"] = {"computer_name": computer_name,
                                   "hardware_model": "Mac15,13"}
        MachineSnapshotCommit.objects.commit_machine_snapshot_tree(tree)
        return serial_number

    # meta machines

    def test_get_meta_machine_unauthorized(self):
        response = self.get(reverse('inventory_api:meta_machine', args=("YOLO",)))
        self.assertEqual(response.status_code, 403)

    def test_get_meta_machine_wrong_permissions(self):
        self.set_permissions(view_tag_action)
        response = self.get(reverse('inventory_api:meta_machine', args=("YOLO",)))
        self.assertEqual(response.status_code, 403)

    def test_get_meta_machine_does_not_exist(self):
        self.set_permissions("inventory.view_machinesnapshot")
        response = self.get(reverse('inventory_api:meta_machine', args=("YOLO",)))
        self.assertEqual(response.status_code, 404)

    def test_get_meta_machine(self):
        computer_name = get_random_string(12)
        serial_number = self.commit_machine_snapshot(computer_name=computer_name)
        tag_name = get_random_string(12)
        tag = Tag.objects.create(name=tag_name)
        MachineTag.objects.create(serial_number=serial_number, tag=tag)
        self.set_permissions("inventory.view_machinesnapshot")
        response = self.get(reverse('inventory_api:meta_machine', args=(serial_number,)))
        self.assertEqual(
            response.data,
            {'serial_number': serial_number,
             'urlsafe_serial_number': serial_number,
             'computer_name': computer_name,
             'platform': 'MACOS',
             'type': 'LAPTOP',
             'tags': [{"id": tag.pk, "name": tag.name}]}
        )

    # archive machines

    def test_archive_machines_unauthorized(self):
        response = self.post(reverse('inventory_api:archive_machines'))
        self.assertEqual(response.status_code, 403)

    def test_archive_machines_wrong_permissions(self):
        self.set_permissions("inventory.view_machinesnapshot")
        response = self.post(reverse('inventory_api:archive_machines'))
        self.assertEqual(response.status_code, 403)

    def test_archive_machines_bad_request(self):
        self.set_permissions("inventory.change_machinesnapshot")
        response = self.post(reverse('inventory_api:archive_machines'),
                             {"yolo": "fomo"})
        self.assertEqual(response.status_code, 400)

    @patch("zentral.core.queues.backends.kombu.EventQueues.post_event")
    def test_archive_machines(self, post_event):
        serial_number = self.commit_machine_snapshot()
        serial_number2 = self.commit_machine_snapshot()
        self.set_permissions("inventory.change_machinesnapshot")
        response = self.post(reverse('inventory_api:archive_machines'),
                             {"serial_numbers": [serial_number]})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data,
                         {"current_machine_snapshots": 1})
        self.assertEqual(
            CurrentMachineSnapshot.objects.filter(serial_number__in=[serial_number, serial_number2]).count(),
            1
        )
        self.assertEqual(len(post_event.call_args_list), 1)
        event = post_event.call_args_list[0].args[0]
        self.assertIsInstance(event, ArchiveMachine)
        self.assertEqual(event.metadata.machine_serial_number, serial_number)
        self.assertEqual(event.payload,
                         {"sources": [{"module": "tests.zentral.io", "name": "Zentral Tests"}]})

    @patch("zentral.core.queues.backends.kombu.EventQueues.post_event")
    def test_archive_machines_one_event_per_machine(self, post_event):
        serial_number = self.commit_machine_snapshot()
        serial_number2 = self.commit_machine_snapshot()
        self.set_permissions("inventory.change_machinesnapshot")
        response = self.post(reverse('inventory_api:archive_machines'),
                             {"serial_numbers": [serial_number, serial_number2]})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data,
                         {"current_machine_snapshots": 2})
        self.assertEqual(len(post_event.call_args_list), 2)
        events = [ca.args[0] for ca in post_event.call_args_list]
        self.assertEqual({e.metadata.machine_serial_number for e in events},
                         {serial_number, serial_number2})
        # one operation, so the events share a uuid and are indexed
        self.assertEqual(len({e.metadata.uuid for e in events}), 1)
        self.assertEqual(sorted(e.metadata.index for e in events), [0, 1])

    @patch("zentral.core.queues.backends.kombu.EventQueues.post_event")
    def test_archive_machines_unknown_serial_number_no_event(self, post_event):
        self.set_permissions("inventory.change_machinesnapshot")
        response = self.post(reverse('inventory_api:archive_machines'),
                             {"serial_numbers": [get_random_string(12)]})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data,
                         {"current_machine_snapshots": 0})
        self.assertEqual(len(post_event.call_args_list), 0)

    # prune machines

    def test_prune_machines_unauthorized(self):
        response = self.post(reverse('inventory_api:prune_machines'))
        self.assertEqual(response.status_code, 403)

    def test_prune_machines_wrong_permissions(self):
        self.set_permissions("inventory.change_machinesnapshot")
        response = self.post(reverse('inventory_api:prune_machines'))
        self.assertEqual(response.status_code, 403)

    def test_prune_machines_bad_request(self):
        self.set_permissions("inventory.delete_machinesnapshot")
        response = self.post(reverse('inventory_api:prune_machines'),
                             {"yolo": "fomo"})
        self.assertEqual(response.status_code, 400)

    def test_prune_machines(self):
        serial_number = self.commit_machine_snapshot()
        self.commit_machine_snapshot(serial_number)
        serial_number2 = self.commit_machine_snapshot()
        self.set_permissions("inventory.delete_machinesnapshot")
        response = self.post(reverse('inventory_api:prune_machines'),
                             {"serial_numbers": [serial_number]})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data,
                         {"current_machine_snapshots": 1,
                          "machine_snapshot_commits": 2,
                          "machine_snapshots": 1})
        self.assertEqual(
            CurrentMachineSnapshot.objects.filter(serial_number__in=[serial_number, serial_number2]).count(),
            1
        )
        self.assertEqual(
            MachineSnapshot.objects.filter(serial_number__in=[serial_number, serial_number2]).count(),
            1
        )
        self.assertEqual(
            MachineSnapshotCommit.objects.filter(serial_number__in=[serial_number, serial_number2]).count(),
            1
        )

    # machines export

    def test_export_machines_unauthorized(self):
        response = self.post(reverse('inventory_api:machines_export'))
        self.assertEqual(response.status_code, 403)

    def test_export_machines(self):
        self.set_permissions("inventory.view_machinesnapshot")
        response = self.post(reverse('inventory_api:machines_export'))
        self.assertEqual(response.status_code, status.HTTP_201_CREATED)
        self.assertIn("task_id", response.data)
        self.assertIn("task_result_url", response.data)
        tr = TaskResult.objects.get(task_id=response.data['task_id'])
        self.assertEqual(tr.usertask.user.id, self.user.id)

    # Android apps export

    def test_export_android_apps_unauthorized(self):
        response = self.post(reverse('inventory_api:android_apps_export'))
        self.assertEqual(response.status_code, 403)

    def test_export_android_apps(self):
        self.set_permissions("inventory.view_androidapp")
        response = self.post(reverse('inventory_api:android_apps_export'))
        self.assertEqual(response.status_code, status.HTTP_201_CREATED)
        self.assertIn("task_id", response.data)
        self.assertIn("task_result_url", response.data)
        tr = TaskResult.objects.get(task_id=response.data['task_id'])
        self.assertEqual(tr.usertask.user.id, self.user.id)

    # Debian packages export

    def test_export_deb_packages_unauthorized(self):
        response = self.post(reverse('inventory_api:deb_packages_export'))
        self.assertEqual(response.status_code, 403)

    def test_export_deb_packages(self):
        self.set_permissions("inventory.view_debpackage")
        response = self.post(reverse('inventory_api:deb_packages_export'))
        self.assertEqual(response.status_code, status.HTTP_201_CREATED)
        self.assertIn("task_id", response.data)
        self.assertIn("task_result_url", response.data)
        tr = TaskResult.objects.get(task_id=response.data['task_id'])
        self.assertEqual(tr.usertask.user.id, self.user.id)

    # iOS apps export

    def test_export_ios_apps_unauthorized(self):
        response = self.post(reverse('inventory_api:ios_apps_export'))
        self.assertEqual(response.status_code, 403)

    def test_export_ios_apps(self):
        self.set_permissions("inventory.view_iosapp")
        response = self.post(reverse('inventory_api:ios_apps_export'))
        self.assertEqual(response.status_code, status.HTTP_201_CREATED)
        self.assertIn("task_id", response.data)
        self.assertIn("task_result_url", response.data)
        tr = TaskResult.objects.get(task_id=response.data['task_id'])
        self.assertEqual(tr.usertask.user.id, self.user.id)

    # macOS apps export

    def test_export_macos_apps_unauthorized(self):
        response = self.post(reverse('inventory_api:macos_apps_export'))
        self.assertEqual(response.status_code, 403)

    def test_export_macos_apps(self):
        self.set_permissions("inventory.view_osxapp", "inventory.view_osxappinstance")
        response = self.post(reverse('inventory_api:macos_apps_export'))
        self.assertEqual(response.status_code, status.HTTP_201_CREATED)
        self.assertIn("task_id", response.data)
        self.assertIn("task_result_url", response.data)
        tr = TaskResult.objects.get(task_id=response.data['task_id'])
        self.assertEqual(tr.usertask.user.id, self.user.id)

    # Programs export

    def test_export_programs_unauthorized(self):
        response = self.post(reverse('inventory_api:programs_export'))
        self.assertEqual(response.status_code, 403)

    def test_export_programs(self):
        self.set_permissions("inventory.view_program", "inventory.view_programinstance")
        response = self.post(reverse('inventory_api:programs_export'))
        self.assertEqual(response.status_code, status.HTTP_201_CREATED)
        self.assertIn("task_id", response.data)
        self.assertIn("task_result_url", response.data)
        tr = TaskResult.objects.get(task_id=response.data['task_id'])
        self.assertEqual(tr.usertask.user.id, self.user.id)

    # machine android apps export

    def test_export_machine_android_apps_unauthorized(self):
        response = self.post(reverse('inventory_api:machine_android_apps_export'))
        self.assertEqual(response.status_code, 403)

    def test_export_machine_android_apps(self):
        self.set_permissions("inventory.view_androidapp")
        response = self.post(reverse('inventory_api:machine_android_apps_export'))
        self.assertEqual(response.status_code, status.HTTP_201_CREATED)
        self.assertIn("task_id", response.data)
        self.assertIn("task_result_url", response.data)
        tr = TaskResult.objects.get(task_id=response.data['task_id'])
        self.assertEqual(tr.usertask.user.id, self.user.id)

    # machine Debian packages export

    def test_export_machine_deb_packages_unauthorized(self):
        response = self.post(reverse('inventory_api:machine_deb_packages_export'))
        self.assertEqual(response.status_code, 403)

    def test_export_machine_deb_packages(self):
        self.set_permissions("inventory.view_debpackage")
        response = self.post(reverse('inventory_api:machine_deb_packages_export'))
        self.assertEqual(response.status_code, status.HTTP_201_CREATED)
        self.assertIn("task_id", response.data)
        self.assertIn("task_result_url", response.data)
        tr = TaskResult.objects.get(task_id=response.data['task_id'])
        self.assertEqual(tr.usertask.user.id, self.user.id)

    # machine iOS apps export

    def test_export_machine_ios_apps_unauthorized(self):
        response = self.post(reverse('inventory_api:machine_ios_apps_export'))
        self.assertEqual(response.status_code, 403)

    def test_export_machine_ios_apps(self):
        self.set_permissions("inventory.view_iosapp")
        response = self.post(reverse('inventory_api:machine_ios_apps_export'))
        self.assertEqual(response.status_code, status.HTTP_201_CREATED)
        self.assertIn("task_id", response.data)
        self.assertIn("task_result_url", response.data)
        tr = TaskResult.objects.get(task_id=response.data['task_id'])
        self.assertEqual(tr.usertask.user.id, self.user.id)

    # machine macos apps export

    def test_export_machine_macos_apps_unauthorized(self):
        response = self.post(reverse('inventory_api:machine_macos_app_instances_export'))
        self.assertEqual(response.status_code, 403)

    def test_export_machine_macos_apps(self):
        self.set_permissions("inventory.view_osxapp", "inventory.view_osxappinstance")
        response = self.post(reverse('inventory_api:machine_macos_app_instances_export'))
        self.assertEqual(response.status_code, status.HTTP_201_CREATED)
        self.assertIn("task_id", response.data)
        self.assertIn("task_result_url", response.data)
        tr = TaskResult.objects.get(task_id=response.data['task_id'])
        self.assertEqual(tr.usertask.user.id, self.user.id)

    # machine program instances export

    def test_export_machine_program_instances_unauthorized(self):
        response = self.post(reverse('inventory_api:machine_program_instances_export'))
        self.assertEqual(response.status_code, 403)

    def test_export_machine_program_instances(self):
        self.set_permissions("inventory.view_program", "inventory.view_programinstance")
        response = self.post(reverse('inventory_api:machine_program_instances_export'))
        self.assertEqual(response.status_code, status.HTTP_201_CREATED)
        self.assertIn("task_id", response.data)
        self.assertIn("task_result_url", response.data)
        tr = TaskResult.objects.get(task_id=response.data['task_id'])
        self.assertEqual(tr.usertask.user.id, self.user.id)

    # machine snapshots export

    def test_export_machine_snapshots_unauthorized(self):
        response = self.post(reverse('inventory_api:machine_snapshots_export'))
        self.assertEqual(response.status_code, 403)

    def test_export_machine_snapshots(self):
        self.set_permissions("inventory.view_machinesnapshot")
        response = self.post(reverse('inventory_api:machine_snapshots_export'))
        self.assertEqual(response.status_code, status.HTTP_201_CREATED)
        self.assertIn("task_id", response.data)
        self.assertIn("task_result_url", response.data)
        tr = TaskResult.objects.get(task_id=response.data['task_id'])
        self.assertEqual(tr.usertask.user.id, self.user.id)

    # cleanup

    def test_cleanup_unauthorized(self):
        response = self.post(reverse('inventory_api:cleanup'))
        self.assertEqual(response.status_code, 403)

    def test_cleanup_bad_request(self):
        self.set_permissions("inventory.delete_machinesnapshot")
        response = self.post(reverse('inventory_api:cleanup'), {"days": 7000})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json(), {"days": ["Ensure this value is less than or equal to 3660."]})

    def test_cleanup(self):
        self.set_permissions("inventory.delete_machinesnapshot")
        response = self.post(reverse('inventory_api:cleanup'), {"days": 70})
        self.assertEqual(response.status_code, status.HTTP_201_CREATED)
        self.assertIn("task_id", response.data)
        self.assertIn("task_result_url", response.data)

    def test_cleanup_creates_user_task(self):
        self.set_permissions("inventory.delete_machinesnapshot")
        response = self.post(reverse('inventory_api:cleanup'), {"days": 70})
        self.assertEqual(response.status_code, status.HTTP_201_CREATED)
        user_task = UserTask.objects.get(task_result__task_id=response.data["task_id"])
        self.assertEqual(user_task.user, self.user)

    # full export

    def test_full_export_unauthorized(self):
        response = self.post(reverse('inventory_api:full_export'))
        self.assertEqual(response.status_code, 403)

    def test_full_export(self):
        self.set_permissions("inventory.view_machinesnapshot")
        response = self.post(reverse('inventory_api:full_export'))
        self.assertEqual(response.status_code, status.HTTP_201_CREATED)
        self.assertIn("task_id", response.data)
        self.assertIn("task_result_url", response.data)

    def test_full_export_creates_user_task(self):
        self.set_permissions("inventory.view_machinesnapshot")
        response = self.post(reverse('inventory_api:full_export'))
        self.assertEqual(response.status_code, status.HTTP_201_CREATED)
        # the export produces a file, and its download button lives on the task page
        user_task = UserTask.objects.get(task_result__task_id=response.data["task_id"])
        self.assertEqual(user_task.user, self.user)

    @patch("zentral.contrib.inventory.api_views.export_full_inventory.apply_async")
    def test_full_export_tables(self, apply_async):
        apply_async.return_value.id = str(uuid.uuid4())
        self.set_permissions("inventory.view_machinesnapshot")
        response = self.post(reverse('inventory_api:full_export'), {"tables": ["os_version", "machine", "machine"]})
        self.assertEqual(response.status_code, status.HTTP_201_CREATED)
        # canonical order, no duplicates
        apply_async.assert_called_once_with(
            kwargs={"tables": ["machine", "os_version"], "export_format": "JSONL", "task_user": self.user.id}
        )

    @patch("zentral.contrib.inventory.api_views.export_full_inventory.apply_async")
    def test_full_export_null_tables(self, apply_async):
        apply_async.return_value.id = str(uuid.uuid4())
        self.set_permissions("inventory.view_machinesnapshot")
        response = self.post(reverse('inventory_api:full_export'), {"tables": None})
        self.assertEqual(response.status_code, status.HTTP_201_CREATED)
        apply_async.assert_called_once_with(
            kwargs={"tables": None, "export_format": "JSONL", "task_user": self.user.id}
        )

    def test_full_export_unknown_table(self):
        self.set_permissions("inventory.view_machinesnapshot")
        response = self.post(reverse('inventory_api:full_export'), {"tables": ["machine", "yolo"]})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(
            response.json(),
            {"tables": {"1": [f'"yolo" is not a valid table. Valid tables: {", ".join(FULL_EXPORT_TABLE_NAMES)}.']}}
        )

    def test_full_export_empty_tables(self):
        self.set_permissions("inventory.view_machinesnapshot")
        response = self.post(reverse('inventory_api:full_export'), {"tables": []})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(
            response.json(),
            {"tables": [f"This list may not be empty. Valid tables: {', '.join(FULL_EXPORT_TABLE_NAMES)}."]}
        )

    @patch("zentral.contrib.inventory.api_views.export_full_inventory.apply_async")
    def test_full_export_parquet_format(self, apply_async):
        apply_async.return_value.id = str(uuid.uuid4())
        self.set_permissions("inventory.view_machinesnapshot")
        response = self.post(reverse('inventory_api:full_export'), {"export_format": "PARQUET", "tables": ["machine"]})
        self.assertEqual(response.status_code, status.HTTP_201_CREATED)
        apply_async.assert_called_once_with(
            kwargs={"tables": ["machine"], "export_format": "PARQUET", "task_user": self.user.id}
        )

    @patch("zentral.contrib.inventory.api_views.export_full_inventory.apply_async")
    def test_full_export_csv_format(self, apply_async):
        apply_async.return_value.id = str(uuid.uuid4())
        self.set_permissions("inventory.view_machinesnapshot")
        response = self.post(reverse('inventory_api:full_export'), {"export_format": "CSV", "tables": ["machine"]})
        self.assertEqual(response.status_code, status.HTTP_201_CREATED)
        apply_async.assert_called_once_with(
            kwargs={"tables": ["machine"], "export_format": "CSV", "task_user": self.user.id}
        )

    def test_full_export_unknown_format(self):
        self.set_permissions("inventory.view_machinesnapshot")
        response = self.post(reverse('inventory_api:full_export'), {"export_format": "YOLO"})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json(), {"export_format": ['"YOLO" is not a valid choice.']})

    def test_full_export_parquet_download(self):
        self.commit_machine_snapshot()
        result = export_full_inventory(tables=["machine"], export_format="PARQUET")
        tr, _, _ = force_task_result(result=result, user=self.user)
        location = result["manifest"]["location"]
        key = "machine/machine-00001.parquet"
        # the manifest, with a download URL for each file
        response = self.get(reverse("base_api:task_result_file_download", args=(tr.task_id,)))
        self.assertEqual(response.status_code, 200)
        self.assertNotIn("location", response.json())
        download_url = response.json()["files"][key]["download_url"]
        self.assertEqual(download_url,
                         f"/api/task_result/{tr.task_id}/download/?file=machine%2Fmachine-00001.parquet")
        # one file
        response = self.get(download_url)
        self.assertEqual(response.status_code, 200)
        content = b"".join(response.streaming_content)
        pa_table = pq.read_table(io.BytesIO(content))
        self.assertEqual(pa_table.num_rows, result["manifest"]["tables"]["machine"]["rows"])
        self.assertIn("serial_number", pa_table.schema.names)
        for name in list(result["manifest"]["files"]) + ["manifest.json"]:
            default_storage.delete(location + name)

    # create meta business unit

    def test_create_meta_business_unit_unauthorized(self):
        data = {'name': 'TestMBU0'}
        response = self.post(reverse('inventory_api:meta_business_units'), data)
        self.assertEqual(response.status_code, 403)

    @patch("zentral.core.queues.backends.kombu.EventQueues.post_event")
    def test_create_meta_business_unit(self, post_event):
        name = get_random_string(12)
        data = {'name': name}
        self.set_permissions("inventory.add_metabusinessunit")
        with self.captureOnCommitCallbacks(execute=True) as callbacks:
            response = self.post(reverse('inventory_api:meta_business_units'), data)
        self.assertEqual(response.status_code, status.HTTP_201_CREATED)
        self.assertEqual(len(callbacks), 1)
        mbus = list(MetaBusinessUnit.objects.filter(name=name))
        self.assertEqual(len(mbus), 1)
        meta_business_unit = mbus[0]
        self.assertEqual(meta_business_unit.name, name)
        self.assertFalse(meta_business_unit.api_enrollment_enabled())
        self.assertEqual(len(post_event.call_args_list), 1)
        event = post_event.call_args_list[0].args[0]
        self.assertIsInstance(event, AuditEvent)
        self.assertEqual(
            event.payload,
            {"action": "created",
             "object": {
                 "model": "inventory.metabusinessunit",
                 "pk": str(meta_business_unit.pk),
                 "new_value": {
                     "pk": meta_business_unit.pk,
                     "name": name,
                     "api_enrollment_enabled": False,
                     "created_at": meta_business_unit.created_at,
                     "updated_at": meta_business_unit.updated_at
                 }
              }}
        )
        metadata = event.metadata.serialize()
        metadata["tags"].sort()
        self.assertEqual(
            metadata,
            {'created_at': event.metadata.created_at.isoformat(),
             'id': str(event.metadata.uuid),
             'index': 0,
             'namespace': 'zentral_audit',
             'objects': {'meta_business_unit': [str(meta_business_unit.pk)]},
             'request': {'ip': '127.0.0.1',
                         'user_agent': '',
                         'method': 'POST',
                         'path': '/api/inventory/meta_business_units/',
                         'user': {'email': self.user.email,
                                  'id': self.user.pk,
                                  'is_remote': False,
                                  'is_service_account': False,
                                  'is_superuser': False,
                                  'session': {'is_remote': False,
                                              'mfa_authenticated': False,
                                              'token': {'pk': str(self.api_token.pk)},
                                              'token_authenticated': True},
                                  'username': self.user.username},
                         'view': 'inventory_api:meta_business_units'},
             'tags': ['inventory', 'zentral'],
             'type': 'zentral_audit'}
        )

    def test_create_api_enabled_meta_business_unit(self):
        url = reverse('inventory_api:meta_business_units')
        data = {'name': 'TestMBU1', 'api_enrollment_enabled': True}
        self.set_permissions("inventory.add_metabusinessunit")
        response = self.post(url, data)
        self.assertEqual(response.status_code, status.HTTP_201_CREATED)
        self.assertEqual(MetaBusinessUnit.objects.filter(name='TestMBU1').count(), 1)
        meta_business_unit = MetaBusinessUnit.objects.get(name='TestMBU1')
        self.assertEqual(meta_business_unit.name, 'TestMBU1')
        self.assertTrue(meta_business_unit.api_enrollment_enabled())

    def test_create_meta_business_unit_name_error(self):
        name = get_random_string(12)
        MetaBusinessUnit.objects.create(name=name)
        data = {'name': name}
        self.set_permissions("inventory.add_metabusinessunit")
        response = self.post(reverse('inventory_api:meta_business_units'), data)
        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)
        self.assertEqual(response.data, {"name": ["meta business unit with this name already exists."]})

    # get meta business unit

    def test_get_meta_business_unit_unauthorized(self):
        meta_business_unit = MetaBusinessUnit.objects.create(name=get_random_string(12))
        response = self.get(reverse('inventory_api:meta_business_unit', args=(meta_business_unit.pk,)))
        self.assertEqual(response.status_code, 403)

    def test_get_meta_business_unit(self):
        meta_business_unit = MetaBusinessUnit.objects.create(name=get_random_string(12))
        self.set_permissions("inventory.view_metabusinessunit")
        response = self.get(reverse('inventory_api:meta_business_unit', args=(meta_business_unit.pk,)))
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.data,
                         {'id': meta_business_unit.pk,
                          'name': meta_business_unit.name,
                          'api_enrollment_enabled': meta_business_unit.api_enrollment_enabled(),
                          'created_at': meta_business_unit.created_at.isoformat(),
                          'updated_at': meta_business_unit.updated_at.isoformat()})

    # update meta business unit

    def test_update_meta_business_unit_unauthorized(self):
        meta_business_unit = MetaBusinessUnit.objects.create(name=get_random_string(12))
        response = self.put(reverse('inventory_api:meta_business_unit', args=(meta_business_unit.pk,)))
        self.assertEqual(response.status_code, 403)

    @patch("zentral.core.queues.backends.kombu.EventQueues.post_event")
    def test_update_meta_business_unit(self, post_event):
        name = get_random_string(12)
        meta_business_unit = MetaBusinessUnit.objects.create(name=name)
        self.assertFalse(meta_business_unit.api_enrollment_enabled())
        self.set_permissions("inventory.change_metabusinessunit")
        url = reverse('inventory_api:meta_business_unit', args=(meta_business_unit.pk,))
        updated_name = get_random_string(12)
        data = {'name': updated_name, 'api_enrollment_enabled': True}
        with self.captureOnCommitCallbacks(execute=True) as callbacks:
            response = self.put(url, data)
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(len(callbacks), 1)
        prev_updated_at = meta_business_unit.updated_at
        meta_business_unit.refresh_from_db()
        self.assertEqual(meta_business_unit.name, updated_name)
        self.assertTrue(meta_business_unit.api_enrollment_enabled())
        self.assertEqual(len(post_event.call_args_list), 1)
        event = post_event.call_args_list[0].args[0]
        self.assertIsInstance(event, AuditEvent)
        self.assertEqual(
            event.payload,
            {"action": "updated",
             "object": {
                 "model": "inventory.metabusinessunit",
                 "pk": str(meta_business_unit.pk),
                 "new_value": {
                     "pk": meta_business_unit.pk,
                     "name": updated_name,
                     "api_enrollment_enabled": True,
                     "created_at": meta_business_unit.created_at,
                     "updated_at": meta_business_unit.updated_at
                 },
                 "prev_value": {
                     "pk": meta_business_unit.pk,
                     "name": name,
                     "api_enrollment_enabled": False,
                     "created_at": meta_business_unit.created_at,
                     "updated_at": prev_updated_at
                 }
              }}
        )
        metadata = event.metadata.serialize()
        metadata["tags"].sort()
        self.assertEqual(
            metadata,
            {'created_at': event.metadata.created_at.isoformat(),
             'id': str(event.metadata.uuid),
             'index': 0,
             'namespace': 'zentral_audit',
             'objects': {'meta_business_unit': [str(meta_business_unit.pk)]},
             'request': {'ip': '127.0.0.1',
                         'user_agent': '',
                         'method': 'PUT',
                         'path': f'/api/inventory/meta_business_units/{meta_business_unit.pk}/',
                         'user': {'email': self.user.email,
                                  'id': self.user.pk,
                                  'is_remote': False,
                                  'is_service_account': False,
                                  'is_superuser': False,
                                  'session': {'is_remote': False,
                                              'mfa_authenticated': False,
                                              'token': {'pk': str(self.api_token.pk)},
                                              'token_authenticated': True},
                                  'username': self.user.username},
                         'view': 'inventory_api:meta_business_unit'},
             'tags': ['inventory', 'zentral'],
             'type': 'zentral_audit'}
        )

    def test_update_meta_business_unit_disable_api_enrollment_error(self):
        meta_business_unit = MetaBusinessUnit.objects.create(name=get_random_string(12))
        meta_business_unit.create_enrollment_business_unit()
        self.assertTrue(meta_business_unit.api_enrollment_enabled())
        self.set_permissions("inventory.change_metabusinessunit")
        url = reverse('inventory_api:meta_business_unit', args=(meta_business_unit.pk,))
        data = {"name": get_random_string(12), 'api_enrollment_enabled': False}
        response = self.put(url, data)
        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)
        self.assertEqual(response.data,
                         {"api_enrollment_enabled": [
                              "Cannot disable API enrollment"
                          ]})

    def test_update_meta_business_unit_name_error(self):
        name = get_random_string(12)
        MetaBusinessUnit.objects.create(name=name)
        meta_business_unit = MetaBusinessUnit.objects.create(name=get_random_string(12))
        self.set_permissions("inventory.change_metabusinessunit")
        url = reverse('inventory_api:meta_business_unit', args=(meta_business_unit.pk,))
        data = {'name': name, 'api_enrollment_enabled': False}
        response = self.put(url, data)
        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)
        self.assertEqual(response.data, {"name": ["meta business unit with this name already exists."]})

    # delete meta business unit

    def test_delete_meta_business_unit_unauthorized(self):
        meta_business_unit = MetaBusinessUnit.objects.create(name=get_random_string(12))
        url = reverse('inventory_api:meta_business_unit', args=(meta_business_unit.pk,))
        response = self.delete(url)
        self.assertEqual(response.status_code, 403)

    @patch("zentral.core.queues.backends.kombu.EventQueues.post_event")
    def test_delete_meta_business_unit(self, post_event):
        name = get_random_string(12)
        meta_business_unit = MetaBusinessUnit.objects.create(name=name)
        prev_pk = meta_business_unit.pk
        self.set_permissions("inventory.delete_metabusinessunit")
        url = reverse('inventory_api:meta_business_unit', args=(meta_business_unit.pk,))
        with self.captureOnCommitCallbacks(execute=True) as callbacks:
            response = self.delete(url)
        self.assertEqual(response.status_code, 204)
        self.assertEqual(len(callbacks), 1)
        self.assertEqual(MetaBusinessUnit.objects.filter(pk=meta_business_unit.pk).count(), 0)
        event = post_event.call_args_list[0].args[0]
        self.assertIsInstance(event, AuditEvent)
        self.assertEqual(
            event.payload,
            {"action": "deleted",
             "object": {
                 "model": "inventory.metabusinessunit",
                 "pk": str(prev_pk),
                 "prev_value": {
                     "pk": prev_pk,
                     "name": name,
                     "api_enrollment_enabled": False,
                     "created_at": meta_business_unit.created_at,
                     "updated_at": meta_business_unit.updated_at
                 }
              }}
        )
        metadata = event.metadata.serialize()
        metadata["tags"].sort()
        self.assertEqual(
            metadata,
            {'created_at': event.metadata.created_at.isoformat(),
             'id': str(event.metadata.uuid),
             'index': 0,
             'namespace': 'zentral_audit',
             'objects': {'meta_business_unit': [str(meta_business_unit.pk)]},
             'request': {'ip': '127.0.0.1',
                         'user_agent': '',
                         'method': 'DELETE',
                         'path': f'/api/inventory/meta_business_units/{prev_pk}/',
                         'user': {'email': self.user.email,
                                  'id': self.user.pk,
                                  'is_remote': False,
                                  'is_service_account': False,
                                  'is_superuser': False,
                                  'session': {'is_remote': False,
                                              'mfa_authenticated': False,
                                              'token': {'pk': str(self.api_token.pk)},
                                              'token_authenticated': True},
                                  'username': self.user.username},
                         'view': 'inventory_api:meta_business_unit'},
             'tags': ['inventory', 'zentral'],
             'type': 'zentral_audit'}
        )

    # list meta business unit

    def test_list_meta_business_unit_unauthorized(self):
        response = self.get(reverse('inventory_api:meta_business_units'))
        self.assertEqual(response.status_code, 403)

    def test_list_meta_business_unit(self):
        meta_business_unit = MetaBusinessUnit.objects.create(name=get_random_string(12))
        url = reverse('inventory_api:meta_business_units')
        self.set_permissions("inventory.view_metabusinessunit")
        response = self.get(url, {"name": meta_business_unit.name})
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.data,
                         [{"id": meta_business_unit.pk,
                           "name": meta_business_unit.name,
                           "api_enrollment_enabled": meta_business_unit.api_enrollment_enabled(),
                           "created_at": meta_business_unit.created_at.isoformat(),
                           "updated_at": meta_business_unit.updated_at.isoformat()}])

    # create tag

    def test_create_tag_unauthorized(self):
        data = {'name': 'TestTag0'}
        response = self.post(reverse('inventory_api:tags'), data)
        self.assertEqual(response.status_code, 403)

    @patch("zentral.core.queues.backends.kombu.EventQueues.post_event")
    def test_create_tag(self, post_event):
        mbu_name = get_random_string(12)
        meta_business_unit = MetaBusinessUnit.objects.create(name=mbu_name)
        name = get_random_string(12)
        data = {'meta_business_unit': meta_business_unit.pk, 'name': name, 'color': 'ff0000'}
        self.set_permissions(create_tag_action)
        with self.captureOnCommitCallbacks(execute=True) as callbacks:
            response = self.post(reverse('inventory_api:tags'), data)
        self.assertEqual(response.status_code, status.HTTP_201_CREATED)
        self.assertEqual(len(callbacks), 1)
        tag = Tag.objects.get(name=name)
        self.assertEqual(tag.meta_business_unit, meta_business_unit)
        self.assertEqual(tag.name, name)
        self.assertEqual(tag.color, data["color"])
        self.assertEqual(
            response.data,
            {"id": tag.pk,
             "taxonomy": None,
             "meta_business_unit": meta_business_unit.pk,
             "name": name,
             "slug": tag.slug,
             "color": tag.color}
        )
        event = post_event.call_args_list[0].args[0]
        self.assertIsInstance(event, AuditEvent)
        self.assertEqual(
            event.payload,
            {"action": "created",
             "object": {
                 "model": "inventory.tag",
                 "pk": str(tag.pk),
                 "new_value": {
                     "pk": tag.pk,
                     "name": name,
                     "slug": name.lower(),
                     "meta_business_unit": {"pk": meta_business_unit.pk, "name": mbu_name},
                     "color": "ff0000",
                 }
              }}
        )
        metadata = event.metadata.serialize()
        metadata["tags"].sort()
        self.assertEqual(
            metadata,
            {'created_at': event.metadata.created_at.isoformat(),
             'id': str(event.metadata.uuid),
             'index': 0,
             'namespace': 'zentral_audit',
             'objects': {'tag': [str(tag.pk)],
                         'meta_business_unit': [str(meta_business_unit.pk)]},
             'request': {'ip': '127.0.0.1',
                         'user_agent': '',
                         'method': 'POST',
                         'path': '/api/inventory/tags/',
                         'user': {'email': self.user.email,
                                  'id': self.user.pk,
                                  'is_remote': False,
                                  'is_service_account': False,
                                  'is_superuser': False,
                                  'session': {'is_remote': False,
                                              'mfa_authenticated': False,
                                              'token': {'pk': str(self.api_token.pk)},
                                              'token_authenticated': True},
                                  'username': self.user.username},
                         'view': 'inventory_api:tags'},
             'tags': ['inventory', 'zentral'],
             'type': 'zentral_audit'}
        )

    # get tag

    def test_get_tag_unauthorized(self):
        tag = Tag.objects.create(name=get_random_string(12))
        response = self.get(reverse('inventory_api:tag', args=(tag.pk,)))
        self.assertEqual(response.status_code, 404)

    def test_get_tag(self):
        meta_business_unit = MetaBusinessUnit.objects.create(name=get_random_string(12))
        tag = Tag.objects.create(meta_business_unit=meta_business_unit, name=get_random_string(12))
        self.set_permissions(view_tag_action)
        response = self.get(reverse('inventory_api:tag', args=(tag.pk,)))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.data,
            {"id": tag.pk,
             "taxonomy": None,
             "meta_business_unit": meta_business_unit.pk,
             "name": tag.name,
             "slug": tag.slug,
             "color": tag.color}
        )

    # update tag

    def test_update_tag_unauthorized(self):
        tag = Tag.objects.create(name=get_random_string(12))
        response = self.put(reverse('inventory_api:tag', args=(tag.pk,)))
        self.assertEqual(response.status_code, 404)

    @patch("zentral.core.queues.backends.kombu.EventQueues.post_event")
    def test_update_tag(self, post_event):
        name = get_random_string(12)
        tag = Tag.objects.create(name=name)
        taxonomy = Taxonomy.objects.create(name=get_random_string(12))
        self.set_permissions(update_tag_action, create_tag_action)
        url = reverse('inventory_api:tag', args=(tag.pk,))
        updated_name = get_random_string(12)
        data = {'name': updated_name, 'taxonomy': taxonomy.pk}
        with self.captureOnCommitCallbacks(execute=True) as callbacks:
            response = self.put(url, data)
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(len(callbacks), 1)
        tag.refresh_from_db()
        self.assertEqual(tag.name, updated_name)
        event = post_event.call_args_list[0].args[0]
        self.assertIsInstance(event, AuditEvent)
        self.assertEqual(
            event.payload,
            {"action": "updated",
             "object": {
                 "model": "inventory.tag",
                 "pk": str(tag.pk),
                 "new_value": {
                     "pk": tag.pk,
                     "name": updated_name,
                     "slug": updated_name.lower(),
                     "taxonomy": {"pk": taxonomy.pk, "name": taxonomy.name},
                     "color": "0079bf",
                 },
                 "prev_value": {
                     "pk": tag.pk,
                     "name": name,
                     "slug": name.lower(),
                     "color": "0079bf",
                 },
             }}
        )
        metadata = event.metadata.serialize()
        metadata["tags"].sort()
        self.assertEqual(
            metadata,
            {'created_at': event.metadata.created_at.isoformat(),
             'id': str(event.metadata.uuid),
             'index': 0,
             'namespace': 'zentral_audit',
             'objects': {'tag': [str(tag.pk)],
                         'taxonomy': [str(taxonomy.pk)]},
             'request': {'ip': '127.0.0.1',
                         'user_agent': '',
                         'method': 'PUT',
                         'path': f'/api/inventory/tags/{tag.pk}/',
                         'user': {'email': self.user.email,
                                  'id': self.user.pk,
                                  'is_remote': False,
                                  'is_service_account': False,
                                  'is_superuser': False,
                                  'session': {'is_remote': False,
                                              'mfa_authenticated': False,
                                              'token': {'pk': str(self.api_token.pk)},
                                              'token_authenticated': True},
                                  'username': self.user.username},
                         'view': 'inventory_api:tag'},
             'tags': ['inventory', 'zentral'],
             'type': 'zentral_audit'}
        )

    def test_update_tag_name_error(self):
        name = get_random_string(12)
        Tag.objects.create(name=name)
        tag = Tag.objects.create(name=get_random_string(12))
        self.set_permissions(update_tag_action)
        url = reverse('inventory_api:tag', args=(tag.pk,))
        data = {'name': name}
        response = self.put(url, data)
        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)
        self.assertEqual(response.data, {"name": ["tag with this name already exists."]})

    # delete tag

    def test_delete_tag_unauthorized(self):
        tag = Tag.objects.create(name=get_random_string(12))
        response = self.delete(reverse('inventory_api:tag', args=(tag.pk,)))
        self.assertEqual(response.status_code, 404)

    @patch("zentral.core.queues.backends.kombu.EventQueues.post_event")
    def test_delete_tag(self, post_event):
        tag = Tag.objects.create(name=get_random_string(12))
        prev_pk = tag.pk
        self.set_permissions(delete_tag_action)
        with self.captureOnCommitCallbacks(execute=True) as callbacks:
            response = self.delete(reverse('inventory_api:tag', args=(tag.pk,)))
        self.assertEqual(response.status_code, 204)
        self.assertEqual(len(callbacks), 1)
        self.assertEqual(Tag.objects.filter(pk=tag.pk).count(), 0)
        event = post_event.call_args_list[0].args[0]
        self.assertIsInstance(event, AuditEvent)
        self.assertEqual(
            event.payload,
            {"action": "deleted",
             "object": {
                 "model": "inventory.tag",
                 "pk": str(prev_pk),
                 "prev_value": {
                     "pk": prev_pk,
                     "name": tag.name,
                     "slug": tag.name.lower(),
                     "color": "0079bf",
                 },
             }}
        )
        metadata = event.metadata.serialize()
        metadata["tags"].sort()
        self.assertEqual(
            metadata,
            {'created_at': event.metadata.created_at.isoformat(),
             'id': str(event.metadata.uuid),
             'index': 0,
             'namespace': 'zentral_audit',
             'objects': {'tag': [str(prev_pk)]},
             'request': {'ip': '127.0.0.1',
                         'user_agent': '',
                         'method': 'DELETE',
                         'path': f'/api/inventory/tags/{prev_pk}/',
                         'user': {'email': self.user.email,
                                  'id': self.user.pk,
                                  'is_remote': False,
                                  'is_service_account': False,
                                  'is_superuser': False,
                                  'session': {'is_remote': False,
                                              'mfa_authenticated': False,
                                              'token': {'pk': str(self.api_token.pk)},
                                              'token_authenticated': True},
                                  'username': self.user.username},
                         'view': 'inventory_api:tag'},
             'tags': ['inventory', 'zentral'],
             'type': 'zentral_audit'}
        )

    # list tag

    def test_list_tag_unauthorized(self):
        Tag.objects.create(name=get_random_string(12))
        response = self.get(reverse('inventory_api:tags'))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), [])

    def test_list_tag(self):
        meta_business_unit = MetaBusinessUnit.objects.create(name=get_random_string(12))
        taxonomy = Taxonomy.objects.create(name=get_random_string(12))
        tag = Tag.objects.create(
            taxonomy=taxonomy,
            meta_business_unit=meta_business_unit,
            name=get_random_string(12)
        )
        self.set_permissions(view_tag_action)
        response = self.get(reverse('inventory_api:tags'), {"name": tag.name})
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(len(response.data), 1)
        self.assertEqual(
            response.data[0],
            {"id": tag.pk,
             "taxonomy": taxonomy.pk,
             "meta_business_unit": meta_business_unit.pk,
             "name": tag.name,
             "slug": tag.slug,
             "color": tag.color}
        )

    # create taxonomy

    def test_create_taxonomy_unauthorized(self):
        data = {"name": "TestTax01"}
        response = self.post(reverse('inventory_api:taxonomies'), data)
        self.assertEqual(response.status_code, 403)

    @patch("zentral.core.queues.backends.kombu.EventQueues.post_event")
    def test_create_taxonomy(self, post_event):
        meta_business_unit = MetaBusinessUnit.objects.create(name=get_random_string(12))
        name = get_random_string(12)
        data = {'meta_business_unit': meta_business_unit.pk, 'name': name}
        self.set_permissions("inventory.add_taxonomy")
        with self.captureOnCommitCallbacks(execute=True) as callbacks:
            response = self.post(reverse('inventory_api:taxonomies'), data)
        self.assertEqual(response.status_code, status.HTTP_201_CREATED)
        self.assertEqual(len(callbacks), 1)
        taxonomy = Taxonomy.objects.get(name=name)
        self.assertEqual(taxonomy.meta_business_unit, meta_business_unit)
        self.assertEqual(taxonomy.name, data["name"])
        self.assertEqual(
            response.data,
            {"id": taxonomy.pk,
             "meta_business_unit": meta_business_unit.pk,
             "name": taxonomy.name,
             "created_at": taxonomy.created_at.isoformat(),
             "updated_at": taxonomy.updated_at.isoformat()}
        )
        event = post_event.call_args_list[0].args[0]
        self.assertIsInstance(event, AuditEvent)
        self.assertEqual(
            event.payload,
            {"action": "created",
             "object": {
                 "model": "inventory.taxonomy",
                 "pk": str(taxonomy.pk),
                 "new_value": {
                     "pk": taxonomy.pk,
                     "meta_business_unit": {"pk": meta_business_unit.pk, "name": meta_business_unit.name},
                     "name": name,
                     "created_at": taxonomy.created_at,
                     "updated_at": taxonomy.updated_at
                 }
              }}
        )
        metadata = event.metadata.serialize()
        metadata["tags"].sort()
        self.assertEqual(
            metadata,
            {'created_at': event.metadata.created_at.isoformat(),
             'id': str(event.metadata.uuid),
             'index': 0,
             'namespace': 'zentral_audit',
             'objects': {'taxonomy': [str(taxonomy.pk)],
                         'meta_business_unit': [str(meta_business_unit.pk)]},
             'request': {'ip': '127.0.0.1',
                         'user_agent': '',
                         'method': 'POST',
                         'path': '/api/inventory/taxonomies/',
                         'user': {'email': self.user.email,
                                  'id': self.user.pk,
                                  'is_remote': False,
                                  'is_service_account': False,
                                  'is_superuser': False,
                                  'session': {'is_remote': False,
                                              'mfa_authenticated': False,
                                              'token': {'pk': str(self.api_token.pk)},
                                              'token_authenticated': True},
                                  'username': self.user.username},
                         'view': 'inventory_api:taxonomies'},
             'tags': ['inventory', 'zentral'],
             'type': 'zentral_audit'}
        )

    # get taxonomy

    def test_get_taxonomy_unauthorized(self):
        taxonomy = Taxonomy.objects.create(name=get_random_string(12))
        response = self.get(reverse('inventory_api:taxonomy', args=(taxonomy.pk,)))
        self.assertEqual(response.status_code, 403)

    def test_get_taxonomy(self):
        meta_business_unit = MetaBusinessUnit.objects.create(name=get_random_string(12))
        taxonomy = Taxonomy.objects.create(meta_business_unit=meta_business_unit, name=get_random_string(12))
        self.set_permissions("inventory.view_taxonomy")
        response = self.get(reverse('inventory_api:taxonomy', args=(taxonomy.pk,)))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.data,
            {"id": taxonomy.pk,
             "meta_business_unit": meta_business_unit.pk,
             "name": taxonomy.name,
             "created_at": taxonomy.created_at.isoformat(),
             "updated_at": taxonomy.updated_at.isoformat()}
        )

    # update taxonomy

    def test_update_taxonomy_unauthorized(self):
        taxonomy = Taxonomy.objects.create(name=get_random_string(12))
        response = self.put(reverse('inventory_api:taxonomy', args=(taxonomy.pk,)))
        self.assertEqual(response.status_code, 403)

    @patch("zentral.core.queues.backends.kombu.EventQueues.post_event")
    def test_update_taxonomy(self, post_event):
        name = get_random_string(12)
        taxonomy = Taxonomy.objects.create(name=name)
        prev_updated_at = taxonomy.updated_at
        self.set_permissions("inventory.change_taxonomy", create_tag_action)
        url = reverse('inventory_api:taxonomy', args=(taxonomy.pk,))
        updated_name = get_random_string(12)
        data = {'name': updated_name}
        with self.captureOnCommitCallbacks(execute=True) as callbacks:
            response = self.put(url, data)
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(len(callbacks), 1)
        taxonomy.refresh_from_db()
        self.assertEqual(taxonomy.name, updated_name)
        event = post_event.call_args_list[0].args[0]
        self.assertIsInstance(event, AuditEvent)
        self.assertEqual(
            event.payload,
            {"action": "updated",
             "object": {
                 "model": "inventory.taxonomy",
                 "pk": str(taxonomy.pk),
                 "new_value": {
                     "pk": taxonomy.pk,
                     "name": updated_name,
                     "created_at": taxonomy.created_at,
                     "updated_at": taxonomy.updated_at,
                 },
                 "prev_value": {
                     "pk": taxonomy.pk,
                     "name": name,
                     "created_at": taxonomy.created_at,
                     "updated_at": prev_updated_at,
                 }
              }}
        )
        metadata = event.metadata.serialize()
        metadata["tags"].sort()
        self.assertEqual(
            metadata,
            {'created_at': event.metadata.created_at.isoformat(),
             'id': str(event.metadata.uuid),
             'index': 0,
             'namespace': 'zentral_audit',
             'objects': {'taxonomy': [str(taxonomy.pk)]},
             'request': {'ip': '127.0.0.1',
                         'user_agent': '',
                         'method': 'PUT',
                         'path': f'/api/inventory/taxonomies/{taxonomy.pk}/',
                         'user': {'email': self.user.email,
                                  'id': self.user.pk,
                                  'is_remote': False,
                                  'is_service_account': False,
                                  'is_superuser': False,
                                  'session': {'is_remote': False,
                                              'mfa_authenticated': False,
                                              'token': {'pk': str(self.api_token.pk)},
                                              'token_authenticated': True},
                                  'username': self.user.username},
                         'view': 'inventory_api:taxonomy'},
             'tags': ['inventory', 'zentral'],
             'type': 'zentral_audit'}
        )

    def test_update_taxonomy_name_error(self):
        name = get_random_string(12)
        Taxonomy.objects.create(name=name)
        taxonomy = Taxonomy.objects.create(name=get_random_string(12))
        self.set_permissions("inventory.change_taxonomy")
        url = reverse('inventory_api:taxonomy', args=(taxonomy.pk,))
        data = {'name': name}
        response = self.put(url, data)
        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)
        self.assertEqual(response.data, {"name": ["taxonomy with this name already exists."]})

    # delete taxonomy

    def test_delete_taxonomy_unauthorized(self):
        taxonomy = Taxonomy.objects.create(name=get_random_string(12))
        response = self.delete(reverse('inventory_api:taxonomy', args=(taxonomy.pk,)))
        self.assertEqual(response.status_code, 403)

    @patch("zentral.core.queues.backends.kombu.EventQueues.post_event")
    def test_delete_taxonomy(self, post_event):
        taxonomy = Taxonomy.objects.create(name=get_random_string(12))
        prev_pk = taxonomy.pk
        self.set_permissions("inventory.delete_taxonomy")
        with self.captureOnCommitCallbacks(execute=True) as callbacks:
            response = self.delete(reverse('inventory_api:taxonomy', args=(taxonomy.pk,)))
        self.assertEqual(response.status_code, 204)
        self.assertEqual(len(callbacks), 1)
        self.assertEqual(Taxonomy.objects.filter(pk=taxonomy.pk).count(), 0)
        event = post_event.call_args_list[0].args[0]
        self.assertIsInstance(event, AuditEvent)
        self.assertEqual(
            event.payload,
            {"action": "deleted",
             "object": {
                 "model": "inventory.taxonomy",
                 "pk": str(prev_pk),
                 "prev_value": {
                     "pk": prev_pk,
                     "name": taxonomy.name,
                     "created_at": taxonomy.created_at,
                     "updated_at": taxonomy.updated_at,
                 },
              }}
        )
        metadata = event.metadata.serialize()
        metadata["tags"].sort()
        self.assertEqual(
            metadata,
            {'created_at': event.metadata.created_at.isoformat(),
             'id': str(event.metadata.uuid),
             'index': 0,
             'namespace': 'zentral_audit',
             'objects': {'taxonomy': [str(taxonomy.pk)]},
             'request': {'ip': '127.0.0.1',
                         'user_agent': '',
                         'method': 'DELETE',
                         'path': f'/api/inventory/taxonomies/{taxonomy.pk}/',
                         'user': {'email': self.user.email,
                                  'id': self.user.pk,
                                  'is_remote': False,
                                  'is_service_account': False,
                                  'is_superuser': False,
                                  'session': {'is_remote': False,
                                              'mfa_authenticated': False,
                                              'token': {'pk': str(self.api_token.pk)},
                                              'token_authenticated': True},
                                  'username': self.user.username},
                         'view': 'inventory_api:taxonomy'},
             'tags': ['inventory', 'zentral'],
             'type': 'zentral_audit'}
        )

    # list taxonomy

    def test_list_taxonomy_unauthorized(self):
        response = self.get(reverse('inventory_api:taxonomies'))
        self.assertEqual(response.status_code, 403)

    def test_list_taxonomy(self):
        meta_business_unit = MetaBusinessUnit.objects.create(name=get_random_string(12))
        taxonomy = Taxonomy.objects.create(
            meta_business_unit=meta_business_unit,
            name=get_random_string(12)
        )
        self.set_permissions("inventory.view_taxonomy")
        response = self.get(reverse('inventory_api:taxonomies'), {"name": taxonomy.name})
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(len(response.data), 1)
        self.assertEqual(
            response.data[0],
            {"id": taxonomy.pk,
             "meta_business_unit": meta_business_unit.pk,
             "name": taxonomy.name,
             "created_at": taxonomy.created_at.isoformat(),
             "updated_at": taxonomy.updated_at.isoformat()}
        )
