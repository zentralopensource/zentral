from concurrent.futures import ThreadPoolExecutor
from dataclasses import FrozenInstanceError
from django.test import SimpleTestCase
from zentral.core.zql.registry import Capability, Type
from zentral.core.zql.sources import DYNAMIC, Array, Dynamic, Object, RowType, Scalar, Source, Sources, sources
from .utils import EVENTS, MACHINES, build_sources


class ZQLSourcesTestCase(SimpleTestCase):
    def test_registered_sources(self):
        self.assertIsInstance(sources, Sources)

    def test_unknown_source(self):
        registry = build_sources(EVENTS)
        self.assertIsNone(registry.get("machines"))
        self.assertIsNone(Sources().get("events"))

    def test_names(self):
        self.assertEqual(Sources().names(), [])
        self.assertEqual(build_sources(MACHINES, EVENTS).names(), ["events", "machines"])

    def test_same_name_twice(self):
        registry = build_sources(EVENTS)
        with self.assertRaises(ValueError) as cm:
            registry.register("events", lambda: MACHINES)
        self.assertEqual(str(cm.exception), "two sources with the name events")
        self.assertIs(registry.get("events"), EVENTS)

    def test_source_built_at_first_use_and_once(self):
        calls = []

        def factory():
            calls.append(1)
            return Source(name="late", row_type=RowType(fields={"id": Scalar(Type.NUMBER)}))

        registry = Sources()
        registry.register("late", factory)
        self.assertEqual(registry.names(), ["late"])
        self.assertEqual(calls, [])
        source = registry.get("late")
        self.assertEqual(source.name, "late")
        self.assertIs(registry.get("late"), source)
        self.assertEqual(calls, [1])

    def test_source_built_once_by_several_threads(self):
        calls = []

        def factory():
            calls.append(1)
            return Source(name="late", row_type=RowType(fields={}))

        registry = Sources()
        registry.register("late", factory)
        with ThreadPoolExecutor(max_workers=8) as executor:
            built = list(executor.map(registry.get, ["late"] * 32))
        self.assertEqual(calls, [1])
        self.assertEqual(len({id(source) for source in built}), 1)

    def test_factory_that_reads_the_registry(self):
        registry = build_sources(EVENTS)

        def factory():
            self.assertEqual(registry.names(), ["events", "late"])
            return Source(name="late", row_type=registry.get("events").row_type)

        registry.register("late", factory)
        self.assertIs(registry.get("late").row_type, EVENTS.row_type)

    def test_factory_that_reads_its_own_source(self):
        registry = Sources()
        registry.register("loop", lambda: registry.get("loop"))
        with self.assertRaises(RecursionError):
            registry.get("loop")
        self.assertEqual(registry.names(), ["loop"])

    def test_defaults(self):
        source = Source(name="s", row_type=RowType(fields={}))
        self.assertEqual(source.entity_types, frozenset())
        self.assertEqual(source.row_type.capabilities, frozenset())
        scalar = Scalar(Type.STRING)
        self.assertIsNone(scalar.values)
        self.assertIsNone(scalar.entity_type)
        self.assertIsNone(Object({}).extra)
        self.assertEqual(DYNAMIC, Dynamic())

    def test_frozen(self):
        for value, name in (
            (Scalar(Type.STRING), "type"),
            (Array(DYNAMIC), "element"),
            (Object({}), "extra"),
            (EVENTS.row_type, "capabilities"),
            (EVENTS, "name"),
        ):
            with self.subTest(value=type(value).__name__):
                with self.assertRaises(FrozenInstanceError):
                    setattr(value, name, None)

    def test_events_fixture(self):
        self.assertEqual(EVENTS.row_type.capabilities, frozenset(Capability))
        self.assertIn("Santa::Configuration", EVENTS.entity_types)
