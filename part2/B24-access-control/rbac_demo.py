"""Role-based access control demonstration."""
from __future__ import annotations

ROLE_PERMISSIONS = {
    "guest": {"read_public"},
    "student": {"read_public", "submit_assignment"},
    "tutor": {"read_public", "submit_assignment", "grade_assignment"},
    "admin": {"read_public", "submit_assignment", "grade_assignment", "manage_users"},
}

USERS = {
    "ali": "guest",
    "mohammad": "student",
    "sam": "tutor",
    "owner": "admin",
}


def can(user: str, action: str) -> bool:
    role = USERS.get(user)
    if role is None:
        return False
    return action in ROLE_PERMISSIONS[role]


def main() -> None:
    checks = [
        ("mohammad", "submit_assignment"),
        ("mohammad", "grade_assignment"),
        ("sam", "grade_assignment"),
        ("ali", "manage_users"),
        ("owner", "manage_users"),
    ]
    for user, action in checks:
        print(f"{user:10s} -> {action:18s}: {'ALLOW' if can(user, action) else 'DENY'}")


if __name__ == "__main__":
    main()
