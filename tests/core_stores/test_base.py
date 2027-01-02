from django.test import TestCase
from zentral.core.stores.backends.all import StoreBackend, get_store_backend
from zentral.core.stores.backends.base import BaseStore
from zentral.core.stores.models import Store
from .utils import build_login_event, force_store


class TestBaseStore(TestCase):
    def test_no_event_filters_event_is_included(self):
        store = force_store()
        event = build_login_event()
        self.assertTrue(store.is_serialized_event_included(event.serialize()))

    def test_event_filters_event_is_included(self):
        store = force_store(event_filters={
            "included_event_filters": [{"event_type": ["zentral_login", "zentral_logout"]}],
            "excluded_event_filters": [{"routing_key": ["yolo"]}, {"event_type": ["munki_event"]}],
        })
        event = build_login_event(routing_key="jomo")
        self.assertTrue(store.is_serialized_event_included(event.serialize()))

    def test_event_filters_event_is_excluded(self):
        store = force_store(event_filters={
            "included_event_filters": [{"event_type": ["zentral_login", "zentral_logout"]}],
            "excluded_event_filters": [{"routing_key": ["yolo"]}, {"event_type": ["munki_event"]}],
        })
        event = build_login_event(routing_key="yolo")
        self.assertFalse(store.is_serialized_event_included(event.serialize()))

    def test_no_zql(self):
        store = force_store()
        self.assertIs(store.zql, False)
        self.assertEqual(store.zql_limits(), {})
        with self.assertRaises(NotImplementedError):
            store.compile_zql(None)
        with self.assertRaises(NotImplementedError):
            store.run_zql(None)

    def test_zql_methods_of_each_backend(self):
        for backend in StoreBackend:
            with self.subTest(backend=backend):
                backend_class = type(get_store_backend(Store(slug="zql", backend=backend)))
                for method in ("compile_zql", "run_zql"):
                    implemented = getattr(backend_class, method) is not getattr(BaseStore, method)
                    self.assertIs(implemented, backend_class.zql)
