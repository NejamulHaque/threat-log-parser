"""Create the initial ThreatLog administrator."""

from getpass import getpass

from src.security.authentication import AuthenticationManager


def main():
    print("=" * 50)
    print("THREATLOG ADMINISTRATOR SETUP")
    print("=" * 50)

    username = input("Admin username: ").strip()

    password = getpass("Admin password: ")
    confirmation = getpass("Confirm password: ")

    if password != confirmation:
        print("Error: Passwords do not match.")
        return 1

    try:
        manager = AuthenticationManager()

        user = manager.create_user(
            username=username,
            password=password,
            role="admin",
        )

        print("\nAdministrator created successfully.")
        print(f"Username: {user.username}")
        print(f"Role: {user.role}")

        return 0

    except ValueError as error:
        print(f"Error: {error}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
