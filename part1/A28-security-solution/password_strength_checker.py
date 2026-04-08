"""
password_strength_checker.py

A simple defensive cybersecurity tool that rates password strength
based on common security checks.

This script does NOT store passwords.
It only checks the password entered during runtime.
"""

from __future__ import annotations

import getpass
import re


def check_password_strength(password: str) -> tuple[str, list[str]]:
    """
    Return a strength label and a list of feedback messages.

    Rules checked:
    - minimum length of 12 characters
    - contains lowercase letter
    - contains uppercase letter
    - contains digit
    - contains special character
    """
    feedback: list[str] = []
    score = 0

    if len(password) >= 12:
        score += 1
    else:
        feedback.append("Use at least 12 characters.")

    if re.search(r"[a-z]", password):
        score += 1
    else:
        feedback.append("Add at least one lowercase letter.")

    if re.search(r"[A-Z]", password):
        score += 1
    else:
        feedback.append("Add at least one uppercase letter.")

    if re.search(r"\d", password):
        score += 1
    else:
        feedback.append("Add at least one number.")

    if re.search(r"[^A-Za-z0-9]", password):
        score += 1
    else:
        feedback.append("Add at least one special character.")

    common_passwords = {
        "password",
        "password123",
        "qwerty",
        "letmein",
        "123456",
        "admin",
        "welcome",
    }

    if password.lower() in common_passwords:
        feedback.append("This password is too common and should not be used.")
        return "Very Weak", feedback

    if score <= 2:
        return "Weak", feedback
    if score == 3:
        return "Moderate", feedback
    if score == 4:
        return "Strong", feedback
    return "Very Strong", feedback


def main() -> None:
    print("Password Strength Checker")
    print("-" * 25)
    print("This tool checks password strength using basic defensive rules.\n")

    password = getpass.getpass("Enter a password to test: ")

    if not password:
        print("No password entered.")
        return

    strength, feedback = check_password_strength(password)

    print(f"\nStrength rating: {strength}")

    if feedback:
        print("\nSuggestions:")
        for item in feedback:
            print(f"- {item}")
    else:
        print("\nGood job. This password meets all the basic checks.")


if __name__ == "__main__":
    main()
