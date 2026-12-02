"""Scorer-backed summaries use only synthetic, private-artifact fixtures."""
from tests.test_benchmark_campaign import CampaignCase, campaign, load_module, encoded

summary = load_module("summary_test", "summarize_baseline.py")


class SummaryTracerTests(CampaignCase):
    def test_one_attempt_scores_and_renders_deterministically(self):
        self.assertIsNotNone(summary, "scorer-backed summary is required")
        self.setup_campaign()
        self.accept()
        attempts = summary.load_attempts(self.protocol, self.index, self.root)
        result = summary.build_summary(self.protocol, self.index, attempts, self.keys, stage="pre")
        self.assertEqual(result["splits"]["holdout"]["views"]["confirmed_only"]["strict"]["recall"]["x"], 1)
        first = summary.render_results(result)
        self.assertEqual(first, summary.render_results(result))
        self.assertNotIn("PRIVATE_TRANSCRIPT_SENTINEL", first + encoded(result).decode())

    def test_incomplete_campaign_cannot_publish(self):
        self.assertIsNotNone(summary, "scorer-backed summary is required")
        self.setup_campaign(k=3)
        self.accept()
        attempts = summary.load_attempts(self.protocol, self.index, self.root)
        with self.assertRaises(summary.SummaryError):
            summary.build_summary(self.protocol, self.index, attempts, self.keys, stage="pre")
