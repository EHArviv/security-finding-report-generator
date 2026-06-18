import unittest
from pathlib import Path
import sys


PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from src.finding_report_generator import calculate_risk_score
from src.finding_report_generator import risk_level_from_score
from src.finding_report_generator import get_recommendation


class TestRiskScore(unittest.TestCase):
    def test_low_risk_score(self):
        score = calculate_risk_score("Low", "Low", "Info")
        self.assertEqual(score, 5)
        self.assertEqual(risk_level_from_score(score), "Low")

    def test_medium_risk_score(self):
        score = calculate_risk_score("Medium", "Medium", "Low")
        self.assertEqual(score, 8)
        self.assertEqual(risk_level_from_score(score), "Medium")

    def test_high_risk_score(self):
        score = calculate_risk_score("High", "High", "Medium")
        self.assertEqual(score, 11)
        self.assertEqual(risk_level_from_score(score), "High")

    def test_critical_risk_score(self):
        score = calculate_risk_score("Critical", "Critical", "High")
        self.assertEqual(score, 14)
        self.assertEqual(risk_level_from_score(score), "Critical")

    def test_default_recommendation(self):
        recommendation = get_recommendation("missing_security_header", "")
        self.assertIn("HTTP security header", recommendation)


if __name__ == "__main__":
    unittest.main()
