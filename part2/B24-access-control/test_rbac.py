import unittest
from rbac_demo import can


class TestRBAC(unittest.TestCase):
    def test_student_can_submit_but_not_grade(self):
        self.assertTrue(can("mohammad", "submit_assignment"))
        self.assertFalse(can("mohammad", "grade_assignment"))

    def test_tutor_can_grade(self):
        self.assertTrue(can("sam", "grade_assignment"))

    def test_guest_cannot_manage_users(self):
        self.assertFalse(can("ali", "manage_users"))

    def test_unknown_user_denied(self):
        self.assertFalse(can("unknown", "read_public"))


if __name__ == "__main__":
    unittest.main()
