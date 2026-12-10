import unittest
from unittest.mock import patch

from app import validate_scholarship_acknowledgement


class ScholarshipAcknowledgementTests(unittest.TestCase):
    @patch(
        "app._extract_scholarship_student_id",
        return_value={
            "valid": True,
            "student_id": "22230112928",
            "error": None,
        },
    )
    def test_matching_ssp_id_is_accepted(self, _extract):
        result = validate_scholarship_acknowledgement(
            object(),
            "22230112928",
        )

        self.assertTrue(result["valid"])
        self.assertEqual(result["student_id"], "22230112928")

    @patch(
        "app._extract_scholarship_student_id",
        return_value={
            "valid": True,
            "student_id": "22230112928",
            "error": None,
        },
    )
    def test_different_ssp_id_is_rejected(self, _extract):
        result = validate_scholarship_acknowledgement(
            object(),
            "22230112929",
        )

        self.assertFalse(result["valid"])
        self.assertIn("does not match", result["error"])

    @patch(
        "app._extract_scholarship_student_id",
        return_value={
            "valid": False,
            "student_id": None,
            "error": "Upload a valid Karnataka SSP PDF.",
        },
    )
    def test_non_ssp_pdf_is_rejected(self, _extract):
        result = validate_scholarship_acknowledgement(
            object(),
            "22230112928",
        )

        self.assertFalse(result["valid"])
        self.assertIn("Karnataka SSP PDF", result["error"])


if __name__ == "__main__":
    unittest.main()
