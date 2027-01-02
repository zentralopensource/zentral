from django.test import SimpleTestCase
from zentral.core.zql.results import Cost, CostEntry, ZQLResult


class ZQLResultsTestCase(SimpleTestCase):
    def test_result(self):
        cost = Cost(CostEntry(840, 20000), {"rows_scanned": CostEntry(12800000)})
        result = ZQLResult(({"type": "santa_event", "n": 3},), cost)
        self.assertEqual(result.rows[0]["n"], 3)
        self.assertEqual(result.cost.elapsed_ms, CostEntry(used=840, limit=20000))
        self.assertIsNone(result.cost.others["rows_scanned"].limit)

    def test_cost_with_the_elapsed_time_only(self):
        self.assertEqual(Cost(CostEntry(840)).others, {})
