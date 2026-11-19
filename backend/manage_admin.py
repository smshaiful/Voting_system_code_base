#!/usr/bin/env python3
"""
CLI Tool for Admin Account Management
Usage:
    python backend/manage_admin.py list
    python backend/manage_admin.py create --username <username> [--password <password>]
    python backend/manage_admin.py delete <username_or_id>
    python backend/manage_admin.py reset-password <username_or_id> [--password <new_password>]
    python backend/manage_admin.py toggle-status <username_or_id>
"""

import argparse
import getpass
import os
import sys
from pathlib import Path

# Auto-delegate to .venv python if executed with system python
root_dir = Path(__file__).resolve().parent.parent
venv_dir = root_dir / '.venv'
venv_python = venv_dir / 'bin' / 'python'
if venv_python.exists() and sys.prefix != str(venv_dir):
    os.execv(str(venv_python), [str(venv_python)] + sys.argv)

# Ensure backend directory is in python path
backend_dir = Path(__file__).resolve().parent
if str(backend_dir) not in sys.path:
    sys.path.insert(0, str(backend_dir))

from werkzeug.security import generate_password_hash
from app import create_app
import db
import ledger


def list_admins(args):
    app = create_app()
    with app.app_context():
        database = db.get_db()
        admins = database.execute(
            'SELECT id, username, is_active, created_at FROM admin_users ORDER BY id ASC'
        ).fetchall()

        print("\n=== Registered Admin Accounts ===")
        print(f"{'ID':<5} {'Username':<22} {'Status':<12} {'Created At'}")
        print("-" * 60)
        for a in admins:
            status = "ACTIVE" if a['is_active'] == 1 else "INACTIVE"
            print(f"{a['id']:<5} {a['username']:<22} {status:<12} {a['created_at']}")
        print(f"\nTotal admins: {len(admins)}\n")


def create_admin(args):
    username = args.username.strip()
    if not username:
        print("Error: Username cannot be empty.")
        sys.exit(1)

    password = args.password
    if not password:
        password = getpass.getpass(f"Enter password for admin '{username}': ")
        confirm = getpass.getpass("Confirm password: ")
        if password != confirm:
            print("Error: Passwords do not match.")
            sys.exit(1)

    if len(password) < 6:
        print("Error: Password must be at least 6 characters.")
        sys.exit(1)

    app = create_app()
    with app.app_context():
        database = db.get_db()
        existing = database.execute(
            'SELECT id FROM admin_users WHERE username = ?', (username,)
        ).fetchone()
        if existing:
            print(f"Error: Admin '{username}' already exists.")
            sys.exit(1)

        password_hash = generate_password_hash(password)
        try:
            database.execute(
                'INSERT INTO admin_users (username, password_hash, is_active) VALUES (?, ?, 1)',
                (username, password_hash)
            )
            ledger.append_audit('admin', 'cli', 'ADMIN_CREATED', f'username={username}')
            database.commit()
            print(f"[SUCCESS] Admin account '{username}' created successfully!")
        except Exception as e:
            database.rollback()
            print(f"Error creating admin: {e}")
            sys.exit(1)


def delete_admin(args):
    identifier = args.identifier.strip()
    app = create_app()
    with app.app_context():
        database = db.get_db()
        if identifier.isdigit():
            admin = database.execute('SELECT * FROM admin_users WHERE id = ?', (int(identifier),)).fetchone()
        else:
            admin = database.execute('SELECT * FROM admin_users WHERE username = ?', (identifier,)).fetchone()

        if not admin:
            print(f"Error: Admin '{identifier}' not found.")
            sys.exit(1)

        active_count = database.execute(
            'SELECT COUNT(*) as cnt FROM admin_users WHERE is_active = 1'
        ).fetchone()['cnt']
        if admin['is_active'] == 1 and active_count <= 1:
            print("Error: Cannot delete the only remaining active admin account!")
            sys.exit(1)

        try:
            database.execute(
                'UPDATE election SET published_by_admin_id = NULL WHERE published_by_admin_id = ?',
                (admin['id'],)
            )
            database.execute('DELETE FROM admin_users WHERE id = ?', (admin['id'],))
            ledger.append_audit('admin', 'cli', 'ADMIN_DELETED', f"username={admin['username']}")
            database.commit()
            print(f"[SUCCESS] Admin account '{admin['username']}' (ID: {admin['id']}) has been deleted.")
        except Exception as e:
            database.rollback()
            print(f"Error deleting admin: {e}")
            sys.exit(1)


def reset_password(args):
    identifier = args.identifier.strip()
    password = args.password
    if not password:
        password = getpass.getpass(f"Enter new password for '{identifier}': ")
        confirm = getpass.getpass("Confirm new password: ")
        if password != confirm:
            print("Error: Passwords do not match.")
            sys.exit(1)

    if len(password) < 6:
        print("Error: Password must be at least 6 characters.")
        sys.exit(1)

    app = create_app()
    with app.app_context():
        database = db.get_db()
        if identifier.isdigit():
            admin = database.execute('SELECT * FROM admin_users WHERE id = ?', (int(identifier),)).fetchone()
        else:
            admin = database.execute('SELECT * FROM admin_users WHERE username = ?', (identifier,)).fetchone()

        if not admin:
            print(f"Error: Admin '{identifier}' not found.")
            sys.exit(1)

        try:
            database.execute(
                'UPDATE admin_users SET password_hash = ? WHERE id = ?',
                (generate_password_hash(password), admin['id'])
            )
            ledger.append_audit('admin', 'cli', 'PASSWORD_RESET', f"username={admin['username']}")
            database.commit()
            print(f"[SUCCESS] Password for admin '{admin['username']}' updated successfully!")
        except Exception as e:
            database.rollback()
            print(f"Error resetting password: {e}")
            sys.exit(1)


def toggle_status(args):
    identifier = args.identifier.strip()
    app = create_app()
    with app.app_context():
        database = db.get_db()
        if identifier.isdigit():
            admin = database.execute('SELECT * FROM admin_users WHERE id = ?', (int(identifier),)).fetchone()
        else:
            admin = database.execute('SELECT * FROM admin_users WHERE username = ?', (identifier,)).fetchone()

        if not admin:
            print(f"Error: Admin '{identifier}' not found.")
            sys.exit(1)

        new_status = 0 if admin['is_active'] == 1 else 1
        if new_status == 0:
            active_count = database.execute(
                'SELECT COUNT(*) as cnt FROM admin_users WHERE is_active = 1'
            ).fetchone()['cnt']
            if active_count <= 1:
                print("Error: Cannot deactivate the only active admin account!")
                sys.exit(1)

        try:
            database.execute(
                'UPDATE admin_users SET is_active = ? WHERE id = ?',
                (new_status, admin['id'])
            )
            status_str = "ACTIVE" if new_status == 1 else "INACTIVE"
            ledger.append_audit('admin', 'cli', 'STATUS_TOGGLED', f"username={admin['username']}, status={status_str}")
            database.commit()
            print(f"[SUCCESS] Admin '{admin['username']}' status is now {status_str}.")
        except Exception as e:
            database.rollback()
            print(f"Error toggling status: {e}")
            sys.exit(1)


def main():
    parser = argparse.ArgumentParser(description="Smart E-Voting Admin Account Manager")
    subparsers = parser.add_subparsers(dest="command", required=True)

    # list
    sub = subparsers.add_parser("list", help="List all admin accounts")
    sub.set_defaults(func=list_admins)

    # create
    sub = subparsers.add_parser("create", help="Create a new admin account")
    sub.add_argument("--username", "-u", required=True, help="Admin username")
    sub.add_argument("--password", "-p", help="Admin password (prompted if omitted)")
    sub.set_defaults(func=create_admin)

    # delete
    sub = subparsers.add_parser("delete", help="Delete an admin account")
    sub.add_argument("identifier", help="Admin username or numeric ID")
    sub.set_defaults(func=delete_admin)

    # reset-password
    sub = subparsers.add_parser("reset-password", help="Reset password for an admin")
    sub.add_argument("identifier", help="Admin username or numeric ID")
    sub.add_argument("--password", "-p", help="New password (prompted if omitted)")
    sub.set_defaults(func=reset_password)

    # toggle-status
    sub = subparsers.add_parser("toggle-status", help="Activate/Deactivate an admin account")
    sub.add_argument("identifier", help="Admin username or numeric ID")
    sub.set_defaults(func=toggle_status)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
