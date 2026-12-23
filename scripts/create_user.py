"""Provision ThreatLog user accounts."""

import argparse
from getpass import getpass

from src.security.authentication import (
    VALID_ROLES,
    AuthenticationManager,
)


def main():

    parser = argparse.ArgumentParser(description="Create a ThreatLog user.")

    parser.add_argument(
        "username",
        help="Username for the new account",
    )

    parser.add_argument(
        "--role",
        choices=sorted(VALID_ROLES),
        default="viewer",
        help="Account role",
    )

    args = parser.parse_args()

    password = getpass("Password: ")
    confirmation = getpass("Confirm password: ")

    if password != confirmation:
        print("Error: Passwords do not match.")
        return 1

    try:
        manager = AuthenticationManager()

        user = manager.create_user(
            username=args.username,
            password=password,
            role=args.role,
        )

        print("\nUser created successfully.")
        print(f"Username: {user.username}")
        print(f"Role: {user.role}")

        return 0

    except ValueError as error:
        print(f"Error: {error}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
