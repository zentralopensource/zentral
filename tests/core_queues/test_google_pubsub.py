from unittest.mock import Mock, call, patch
from google.api_core.exceptions import AlreadyExists, NotFound, PermissionDenied
from google.cloud import pubsub_v1, resourcemanager_v3
from django.test import TestCase
from kombu.utils import json
from zentral.core.queues.backends.google_pubsub import (BulkStoreWorker, EnrichWorker, EventQueues,
                                                        PreprocessWorker, ProcessWorker, StoreWorker)
from zentral.conf.config import ConfigDict
from zentral.core.queues.backends.google_pubsub.consumer import BaseWorker
from zentral.core.queues.compression import COMPRESSED_RAW_EVENT_KEY, decompress_raw_event
from zentral.core.queues.exceptions import RetryLater
from .test_compression import build_big_raw_event


class GooglePubSubQueuesTestCase(TestCase):
    maxDiff = None

    @staticmethod
    def get_queues():
        return EventQueues({
            "topics": {
                "raw_events": "projects/p/topics/raw-events",
                "events": "projects/p/topics/events",
                "enriched_events": "projects/p/topics/enriched-events",
            }
        })

    def test_create_event_queues(self):
        eq = self.get_queues()
        self.assertEqual(eq.raw_events_topic, "projects/p/topics/raw-events")
        self.assertEqual(eq.events_topic, "projects/p/topics/events")
        self.assertEqual(eq.enriched_events_topic, "projects/p/topics/enriched-events")
        self.assertIsNone(eq.credentials)
        self.assertIsNone(eq.publisher_client)

    def test_preprocess_worker_callback_publishes_events(self):
        w = self.get_queues().get_preprocess_worker()
        self.assertIsInstance(w, PreprocessWorker)
        w.metrics_exporter = None
        w.publish_event = Mock()
        event = Mock(event_type="yolo")
        preprocessor = Mock(routing_key="test_routing_key")
        preprocessor.process_raw_event.return_value = iter([event])
        w.preprocessors = {"test_routing_key": preprocessor}
        message = Mock(data=b'{"foo": "bar"}')
        message.attributes = {"routing_key": "test_routing_key"}
        w.callback(message)
        preprocessor.process_raw_event.assert_called_once_with({"foo": "bar"})
        w.publish_event.assert_called_once_with(event, machine_metadata=False)
        message.ack.assert_called_once()

    def test_preprocess_worker_callback_nacks_on_retry_later(self):
        w = self.get_queues().get_preprocess_worker()
        w.metrics_exporter = None
        w.publish_event = Mock()
        preprocessor = Mock(routing_key="test_routing_key")
        preprocessor.process_raw_event.side_effect = RetryLater
        w.preprocessors = {"test_routing_key": preprocessor}
        message = Mock(data=b'{"foo": "bar"}')
        message.attributes = {"routing_key": "test_routing_key"}
        w.callback(message)
        message.nack.assert_called_once()
        message.ack.assert_not_called()

    @patch("zentral.core.queues.backends.google_pubsub.pubsub_v1.PublisherClient")
    def test_publish_creates_publisher_client_once(self, PublisherClient):
        eq = self.get_queues()
        event = Mock()
        event.event_type = "yolo"
        event.serialize.return_value = {"_zentral": {"type": "yolo"}}
        eq.post_event(event)
        # concurrent publishes must reuse the single lazily-built PublisherClient
        eq.post_raw_event("routing-key", {"foo": "bar"})
        eq.post_event(event)
        event.serialize.assert_called_with(machine_metadata=False)
        PublisherClient.assert_called_once_with(credentials=None)
        self.assertIs(eq.publisher_client, PublisherClient.return_value)
        publish = PublisherClient.return_value.publish
        self.assertEqual(publish.call_count, 3)
        # topic + attributes per call; the payload is JSON-encoded bytes
        self.assertEqual(
            [c.args[0] for c in publish.call_args_list],
            ["projects/p/topics/events", "projects/p/topics/raw-events", "projects/p/topics/events"]
        )
        self.assertIsInstance(publish.call_args_list[0].args[1], bytes)
        self.assertEqual(publish.call_args_list[0].kwargs, {"event_type": "yolo"})
        self.assertEqual(publish.call_args_list[1].kwargs, {"routing_key": "routing-key"})

    @patch("zentral.core.queues.backends.google_pubsub.pubsub_v1.PublisherClient")
    def test_post_raw_event_compresses_big_raw_event(self, PublisherClient):
        eq = self.get_queues()
        raw_event = build_big_raw_event()
        eq.post_raw_event("routing-key", raw_event)
        publish = PublisherClient.return_value.publish
        publish.assert_called_once()
        posted_raw_event = json.loads(publish.call_args.args[1])
        self.assertEqual(list(posted_raw_event), [COMPRESSED_RAW_EVENT_KEY])
        self.assertEqual(decompress_raw_event(posted_raw_event), raw_event)


class GooglePubSubBaseWorkerTestCase(TestCase):
    maxDiff = None

    @patch("zentral.core.queues.backends.google_pubsub.consumer.setup_signal_handler")
    def test_run_wires_signal_handler(self, setup_signal_handler):
        worker = BaseWorker("projects/p/topics/events", None)
        worker.ensure_subscription = Mock()
        worker.start_metrics_exporter = Mock()
        worker.do_run = Mock()
        self.assertEqual(worker.run(), 0)
        worker.ensure_subscription.assert_called_once()
        setup_signal_handler.assert_called_once_with(worker.handle_signal)
        worker.start_metrics_exporter.assert_called_once()
        worker.do_run.assert_called_once()

    @patch("zentral.core.queues.backends.google_pubsub.consumer.setup_signal_handler")
    def test_run_skips_signal_handler_when_subscription_fails(self, setup_signal_handler):
        worker = BaseWorker("projects/p/topics/events", None)
        worker.ensure_subscription = Mock(side_effect=ValueError)
        worker.start_metrics_exporter = Mock()
        worker.do_run = Mock()
        self.assertEqual(worker.run(), 1)
        setup_signal_handler.assert_not_called()
        worker.do_run.assert_not_called()

    # subscriptions

    @staticmethod
    def get_namespaced_queues():
        return EventQueues({
            "topics": {
                "raw_events": "projects/p/topics/t-raw-events-topic",
                "events": "projects/p/topics/t-events-topic",
                "enriched_events": "projects/p/topics/t-enriched-events-topic",
            },
            "subscription_id_prefix": "t-",
            "subscription_tags": {"tagKeys/1": "tagValues/2"},
        })

    @staticmethod
    def get_worker(topic="projects/p/topics/events", **kwargs):
        worker = BaseWorker(topic, None, **kwargs)
        worker.subscription_id = "events-subscription"
        worker.subscriber_client = Mock()
        return worker

    def test_default_subscription_paths(self):
        eq = GooglePubSubQueuesTestCase.get_queues()
        event_store = Mock(slug="splunk", batch_size=1)
        event_store.name = "Splunk"
        for worker, path in ((eq.get_preprocess_worker(), "projects/p/subscriptions/raw-events-subscription"),
                             (eq.get_enrich_worker(Mock()), "projects/p/subscriptions/events-subscription"),
                             (eq.get_process_worker(Mock()),
                              "projects/p/subscriptions/process-enriched-events-subscription"),
                             (eq.get_store_worker(event_store),
                              "projects/p/subscriptions/splunk-store-enriched-events-subscription")):
            self.assertEqual(worker.subscription_path, path)
            self.assertIsNone(worker.subscription_tags)

    def test_namespaced_subscription_paths(self):
        eq = self.get_namespaced_queues()
        event_store = Mock(slug="splunk", batch_size=1)
        event_store.name = "Splunk"
        bulk_event_store = Mock(slug="clickhouse", batch_size=100)
        bulk_event_store.name = "ClickHouse"
        for worker_class, worker, path in (
            (PreprocessWorker, eq.get_preprocess_worker(), "projects/p/subscriptions/t-raw-events-subscription"),
            (EnrichWorker, eq.get_enrich_worker(Mock()), "projects/p/subscriptions/t-events-subscription"),
            (ProcessWorker, eq.get_process_worker(Mock()),
             "projects/p/subscriptions/t-process-enriched-events-subscription"),
            (StoreWorker, eq.get_store_worker(event_store),
             "projects/p/subscriptions/t-splunk-store-enriched-events-subscription"),
            (BulkStoreWorker, eq.get_store_worker(bulk_event_store),
             "projects/p/subscriptions/t-clickhouse-store-enriched-events-subscription"),
        ):
            self.assertIsInstance(worker, worker_class)
            self.assertEqual(worker.subscription_path, path)
            self.assertEqual(worker.subscription_tags, {"tagKeys/1": "tagValues/2"})

    def test_ensure_subscription_created(self):
        worker = self.get_worker()
        worker.ensure_subscription()
        worker.subscriber_client.create_subscription.assert_called_once_with(
            request={"name": "projects/p/subscriptions/events-subscription",
                     "topic": "projects/p/topics/events"}
        )
        worker.subscriber_client.get_subscription.assert_not_called()

    def test_ensure_subscription_created_with_tags(self):
        worker = self.get_worker(subscription_id_prefix="t-", subscription_tags={"tagKeys/1": "tagValues/2"})
        worker.ack_deadline_seconds = 60
        worker.ensure_subscription()
        worker.subscriber_client.create_subscription.assert_called_once_with(
            request={"name": "projects/p/subscriptions/t-events-subscription",
                     "topic": "projects/p/topics/events",
                     "ack_deadline_seconds": 60,
                     "tags": {"tagKeys/1": "tagValues/2"}}
        )

    def test_ensure_subscription_exists(self):
        worker = self.get_worker()
        worker.subscriber_client.create_subscription.side_effect = AlreadyExists("yolo")
        worker.subscriber_client.get_subscription.return_value = pubsub_v1.types.Subscription(
            name="projects/p/subscriptions/events-subscription",
            topic="projects/p/topics/events",
            ack_deadline_seconds=10,
        )
        worker.ensure_subscription()
        worker.subscriber_client.get_subscription.assert_called_once_with(
            request={"subscription": "projects/p/subscriptions/events-subscription"}
        )
        worker.subscriber_client.update_subscription.assert_not_called()

    def test_ensure_subscription_exists_update_ack_deadline(self):
        worker = self.get_worker(subscription_id_prefix="t-", subscription_tags={"tagKeys/1": "tagValues/2"})
        worker.ack_deadline_seconds = 60
        worker.subscriber_client.create_subscription.side_effect = AlreadyExists("yolo")
        worker.subscriber_client.get_subscription.return_value = pubsub_v1.types.Subscription(
            name="projects/p/subscriptions/t-events-subscription",
            topic="projects/p/topics/events",
            ack_deadline_seconds=10,
        )
        worker.ensure_subscription()
        worker.subscriber_client.update_subscription.assert_called_once()
        request = worker.subscriber_client.update_subscription.call_args.kwargs["request"]
        self.assertEqual(request["subscription"].ack_deadline_seconds, 60)
        # the tags are only given at creation
        self.assertEqual(dict(request["subscription"].tags), {})
        self.assertEqual(list(request["update_mask"].paths), ["ack_deadline_seconds"])

    def test_ensure_subscription_exists_different_topic(self):
        worker = self.get_worker(subscription_id_prefix="t-", subscription_tags={"tagKeys/1": "tagValues/2"})
        worker.subscriber_client.create_subscription.side_effect = AlreadyExists("yolo")
        worker.subscriber_client.get_subscription.return_value = pubsub_v1.types.Subscription(
            name="projects/p/subscriptions/t-events-subscription",
            topic="projects/p/topics/other-events",
        )
        with self.assertLogs("zentral.core.queues.backends.google_pubsub.consumer", level="ERROR") as cm:
            with self.assertRaises(ValueError):
                worker.ensure_subscription()
        self.assertIn("has a different topic: 'projects/p/topics/other-events'", cm.output[0])

    def test_ensure_subscription_exists_different_filter(self):
        worker = self.get_worker()
        worker.subscriber_client.create_subscription.side_effect = AlreadyExists("yolo")
        worker.subscriber_client.get_subscription.return_value = pubsub_v1.types.Subscription(
            name="projects/p/subscriptions/events-subscription",
            topic="projects/p/topics/events",
            filter='attributes.event_type = "yolo"',
        )
        with self.assertLogs("zentral.core.queues.backends.google_pubsub.consumer", level="ERROR"):
            with self.assertRaises(ValueError):
                worker.ensure_subscription()

    def test_ensure_subscription_created_by_someone_else(self):
        # the service account cannot attach a subscription to the topic, but Terraform created it
        worker = self.get_worker(subscription_id_prefix="t-", subscription_tags={"tagKeys/1": "tagValues/2"})
        worker.subscriber_client.create_subscription.side_effect = PermissionDenied("yolo")
        worker.subscriber_client.get_subscription.return_value = pubsub_v1.types.Subscription(
            name="projects/p/subscriptions/t-events-subscription",
            topic="projects/p/topics/events",
        )
        worker.ensure_subscription()
        worker.subscriber_client.get_subscription.assert_called_once_with(
            request={"subscription": "projects/p/subscriptions/t-events-subscription"}
        )

    def test_ensure_subscription_cannot_be_created_nor_read(self):
        for get_exception in (NotFound("yolo"), PermissionDenied("fomo")):
            worker = self.get_worker(subscription_id_prefix="t-", subscription_tags={"tagKeys/1": "tagValues/2"})
            worker.subscriber_client.create_subscription.side_effect = PermissionDenied("yolo")
            worker.subscriber_client.get_subscription.side_effect = get_exception
            with self.assertLogs("zentral.core.queues.backends.google_pubsub.consumer", level="ERROR") as cm:
                with self.assertRaises(ValueError):
                    worker.ensure_subscription()
            self.assertEqual(len(cm.output), 1)
            self.assertIn("cannot create subscription projects/p/subscriptions/t-events-subscription: 403 yolo, "
                          f"and cannot get it: {get_exception}", cm.output[0])

    def test_ensure_subscription_created_by_someone_else_different_ack_deadline(self):
        # the subscription is not updated, and the worker runs
        worker = self.get_worker(subscription_id_prefix="t-", subscription_tags={"tagKeys/1": "tagValues/2"})
        worker.ack_deadline_seconds = 60
        worker.subscriber_client.create_subscription.side_effect = PermissionDenied("yolo")
        worker.subscriber_client.get_subscription.return_value = pubsub_v1.types.Subscription(
            name="projects/p/subscriptions/t-events-subscription",
            topic="projects/p/topics/events",
            ack_deadline_seconds=10,
        )
        with self.assertLogs("zentral.core.queues.backends.google_pubsub.consumer", level="ERROR") as cm:
            worker.ensure_subscription()
        self.assertEqual(
            cm.output,
            ["ERROR:zentral.core.queues.backends.google_pubsub.consumer:UNDEFINED - "
             "subscription projects/p/subscriptions/t-events-subscription ack_deadline_seconds is 10, not 60"]
        )
        worker.subscriber_client.update_subscription.assert_not_called()

    def test_ensure_subscription_exists_ack_deadline_update_denied(self):
        # the worker runs
        worker = self.get_worker(subscription_id_prefix="t-", subscription_tags={"tagKeys/1": "tagValues/2"})
        worker.ack_deadline_seconds = 60
        worker.subscriber_client.create_subscription.side_effect = AlreadyExists("yolo")
        worker.subscriber_client.get_subscription.return_value = pubsub_v1.types.Subscription(
            name="projects/p/subscriptions/t-events-subscription",
            topic="projects/p/topics/events",
            ack_deadline_seconds=10,
        )
        worker.subscriber_client.update_subscription.side_effect = PermissionDenied("fomo")
        with self.assertLogs("zentral.core.queues.backends.google_pubsub.consumer", level="ERROR") as cm:
            worker.ensure_subscription()
        self.assertIn("cannot update subscription projects/p/subscriptions/t-events-subscription "
                      "ack_deadline_seconds: 403 fomo", cm.output[0])
        worker.subscriber_client.update_subscription.assert_called_once()

    def test_subscription_options_from_the_zentral_config(self):
        # the options come from the Zentral configuration, a ConfigDict
        eq = EventQueues(ConfigDict({
            "backend": "zentral.core.queues.backends.google_pubsub",
            "topics": {
                "raw_events": "projects/p/topics/t-raw-events-topic",
                "events": "projects/p/topics/t-events-topic",
                "enriched_events": "projects/p/topics/t-enriched-events-topic",
            },
            "subscription_id_prefix": "t-",
            "subscription_tags": {"tagKeys/1": "tagValues/2"},
        }))
        worker = eq.get_process_worker(Mock())
        self.assertEqual(worker.subscription_path, "projects/p/subscriptions/t-process-enriched-events-subscription")
        self.assertIs(type(worker.subscription_tags), dict)
        self.assertEqual(worker.subscription_tags, {"tagKeys/1": "tagValues/2"})
        worker.subscriber_client = Mock()
        worker.ensure_subscription()
        request = worker.subscriber_client.create_subscription.call_args.kwargs["request"]
        self.assertIs(type(request["tags"]), dict)
        # the protobuf message accepts the request
        self.assertEqual(dict(pubsub_v1.types.Subscription(**request).tags), {"tagKeys/1": "tagValues/2"})

    # store subscription deletion

    @staticmethod
    def get_store_subscription_clients(topic="projects/p/topics/t-enriched-events-topic"):
        clients = Mock()
        clients.subscriber.get_subscription.return_value = pubsub_v1.types.Subscription(
            name="projects/p/subscriptions/t-splunk-store-enriched-events-subscription",
            topic=topic,
        )
        clients.projects.get_project.return_value = resourcemanager_v3.Project(name="projects/123")
        return clients

    def delete_store_subscription(self, eq, clients):
        event_store = Mock(slug="splunk")
        with patch("zentral.core.queues.backends.google_pubsub.pubsub_v1.SubscriberClient",
                   return_value=clients.subscriber), \
             patch("zentral.core.queues.backends.google_pubsub.resourcemanager_v3.ProjectsClient",
                   return_value=clients.projects), \
             patch("zentral.core.queues.backends.google_pubsub.resourcemanager_v3.TagBindingsClient",
                   return_value=clients.tag_bindings):
            eq.mark_store_worker_queue_for_deletion(event_store)

    def test_delete_store_subscription(self):
        clients = self.get_store_subscription_clients(topic="projects/p/topics/enriched-events")
        with self.assertLogs("zentral.core.queues.backends.google_pubsub", level="INFO") as cm:
            self.delete_store_subscription(GooglePubSubQueuesTestCase.get_queues(), clients)
        self.assertEqual(
            cm.output,
            ["INFO:zentral.core.queues.backends.google_pubsub:"
             "Subscription projects/p/subscriptions/splunk-store-enriched-events-subscription deleted"]
        )
        self.assertEqual(
            clients.mock_calls,
            [call.subscriber.get_subscription(
                request={"subscription": "projects/p/subscriptions/splunk-store-enriched-events-subscription"}
             ),
             call.subscriber.delete_subscription(
                request={"subscription": "projects/p/subscriptions/splunk-store-enriched-events-subscription"}
             )]
        )

    def test_delete_namespaced_store_subscription(self):
        clients = self.get_store_subscription_clients()
        with self.assertLogs("zentral.core.queues.backends.google_pubsub", level="INFO") as cm:
            self.delete_store_subscription(self.get_namespaced_queues(), clients)
        tag_binding_name = (
            "tagBindings/%2F%2Fpubsub.googleapis.com%2Fprojects%2F123%2Fsubscriptions"
            "%2Ft-splunk-store-enriched-events-subscription/tagValues/2"
        )
        self.assertEqual(
            cm.output,
            [f"INFO:zentral.core.queues.backends.google_pubsub:Tag binding {tag_binding_name} deleted",
             "INFO:zentral.core.queues.backends.google_pubsub:"
             "Subscription projects/p/subscriptions/t-splunk-store-enriched-events-subscription deleted"]
        )
        self.assertEqual(
            clients.mock_calls,
            [call.subscriber.get_subscription(
                request={"subscription": "projects/p/subscriptions/t-splunk-store-enriched-events-subscription"}
             ),
             call.projects.get_project(name="projects/p"),
             call.tag_bindings.delete_tag_binding(name=tag_binding_name),
             call.tag_bindings.delete_tag_binding().result(timeout=60),
             call.subscriber.delete_subscription(
                request={"subscription": "projects/p/subscriptions/t-splunk-store-enriched-events-subscription"}
             )]
        )

    def test_delete_namespaced_store_subscription_already_deleted(self):
        clients = self.get_store_subscription_clients()
        clients.tag_bindings.delete_tag_binding.side_effect = NotFound("yolo")
        clients.subscriber.delete_subscription.side_effect = NotFound("fomo")
        with self.assertLogs("zentral.core.queues.backends.google_pubsub", level="INFO") as cm:
            self.delete_store_subscription(self.get_namespaced_queues(), clients)
        self.assertEqual(
            cm.output,
            ["INFO:zentral.core.queues.backends.google_pubsub:"
             "Subscription projects/p/subscriptions/t-splunk-store-enriched-events-subscription deleted"]
        )
        clients.tag_bindings.delete_tag_binding.assert_called_once()
        clients.subscriber.delete_subscription.assert_called_once()

    def test_delete_missing_store_subscription(self):
        clients = self.get_store_subscription_clients()
        clients.subscriber.get_subscription.side_effect = NotFound("yolo")
        with self.assertLogs("zentral.core.queues.backends.google_pubsub", level="INFO") as cm:
            self.delete_store_subscription(self.get_namespaced_queues(), clients)
        self.assertEqual(
            cm.output,
            ["WARNING:zentral.core.queues.backends.google_pubsub:Missing subscription "
             "projects/p/subscriptions/t-splunk-store-enriched-events-subscription cannot be deleted"]
        )
        clients.projects.get_project.assert_not_called()
        clients.tag_bindings.delete_tag_binding.assert_not_called()
        clients.subscriber.delete_subscription.assert_not_called()

    def test_delete_store_subscription_different_topic(self):
        clients = self.get_store_subscription_clients(topic="projects/p/topics/u-enriched-events-topic")
        with self.assertLogs("zentral.core.queues.backends.google_pubsub", level="INFO") as cm:
            self.delete_store_subscription(self.get_namespaced_queues(), clients)
        self.assertEqual(
            cm.output,
            ["ERROR:zentral.core.queues.backends.google_pubsub:Subscription "
             "projects/p/subscriptions/t-splunk-store-enriched-events-subscription has a different topic: "
             "'projects/p/topics/u-enriched-events-topic'. Not deleted."]
        )
        clients.projects.get_project.assert_not_called()
        clients.tag_bindings.delete_tag_binding.assert_not_called()
        clients.subscriber.delete_subscription.assert_not_called()

    def test_delete_store_subscription_tag_binding_error(self):
        for side_effect, error in ((PermissionDenied("yolo"), "403 yolo"),
                                   (TimeoutError("fomo"), "fomo")):
            clients = self.get_store_subscription_clients()
            clients.tag_bindings.delete_tag_binding.return_value.result.side_effect = side_effect
            with self.assertLogs("zentral.core.queues.backends.google_pubsub", level="INFO") as cm:
                self.delete_store_subscription(self.get_namespaced_queues(), clients)
            self.assertEqual(len(cm.output), 1)
            self.assertTrue(cm.output[0].startswith(
                "ERROR:zentral.core.queues.backends.google_pubsub:Could not delete subscription "
                "projects/p/subscriptions/t-splunk-store-enriched-events-subscription\n"
            ))
            self.assertTrue(cm.output[0].endswith(error))
            clients.subscriber.delete_subscription.assert_not_called()
