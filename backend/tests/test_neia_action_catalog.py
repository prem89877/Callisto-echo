"""NEIA actions in ACTION_CATALOG: explicit, conservative, never standing-approved."""

import unittest

from app.aasf.approvals import standing_eligible
from app.aasf.contracts import RiskLevel
from app.aasf.risk import ACTION_CATALOG, classify_action
from app.neia.actions import KINDS

NEIA_ENTRIES = {name for name in ACTION_CATALOG if name.startswith("neia.")}


class NeiaActionCatalog(unittest.TestCase):
    def test_every_kind_the_python_side_can_build_is_registered(self):
        self.assertEqual(NEIA_ENTRIES, {f"neia.{kind}" for kind in KINDS})

    def test_actions_that_can_submit_or_change_a_page_are_high(self):
        for kind in ("click", "fill", "type", "select", "press", "dialog"):
            self.assertEqual(classify_action(f"neia.{kind}").level, RiskLevel.HIGH, kind)

    def test_nothing_is_rated_below_what_it_can_do(self):
        levels = {name: classify_action(name).level for name in NEIA_ENTRIES}
        self.assertEqual(levels["neia.navigate"], RiskLevel.MEDIUM)
        for name in ("neia.scroll", "neia.wait", "neia.switch_tab"):
            self.assertEqual(levels[name], RiskLevel.LOW)
        self.assertNotIn(RiskLevel.CRITICAL, levels.values())

    def test_no_neia_action_qualifies_for_a_standing_approval(self):
        for name in NEIA_ENTRIES:
            self.assertFalse(standing_eligible(name), name)
            self.assertFalse(standing_eligible(name.upper()), name)
            self.assertFalse(standing_eligible(f"  {name} "), name)

    def test_existing_standing_rules_are_unchanged(self):
        self.assertTrue(standing_eligible("public_search"))
        self.assertFalse(standing_eligible("payment_execution"))

    def test_unknown_and_unsupported_neia_actions_stay_critical(self):
        for name in (
            "neia.download",
            "neia.upload",
            "neia.evaluate",
            "neia.",
            "neia.click2",
            "click",
            "neia",
        ):
            result = classify_action(name)
            self.assertEqual(result.level, RiskLevel.CRITICAL, name)
            self.assertEqual(result.factors, ("unknown_action",), name)
            self.assertFalse(standing_eligible(name), name)


if __name__ == "__main__":
    unittest.main()
