"""Helpers for writing row-level-security policies in migrations.

Every tenant-scoped table gets the same shape of policy, so it is generated
rather than hand-written - a hand-written policy is one more place to get a
column name wrong, and a wrong policy fails open.

Used from Alembic migrations only. Nothing here runs at request time.
"""

from __future__ import annotations

from alembic import op

# Matches db/tenancy.TENANT_SETTING. Duplicated on purpose: migrations must
# not import application code that may change after the migration is written.
TENANT_SETTING = "app.workspace_id"

# NULLIF guards the empty string: current_setting() returns '' rather than
# NULL in some code paths after a RESET, and ''::uuid is an error. NULL on
# either side of = is never true, so no tenant bound means no rows match.
_TENANT_EXPR = f"NULLIF(current_setting('{TENANT_SETTING}', true), '')::uuid"


def enable_tenant_rls(table: str, column: str = "workspace_id") -> None:
    """Enable RLS on a table and restrict every operation to the bound tenant.

    Deliberately NOT `FORCE ROW LEVEL SECURITY`. The owner role is the
    privileged path by design - migrations, the pre-tenant auth lookup, and
    test fixtures all run as owner and must see every row. Isolation rests
    on requests running as the non-owner app role (db/session.py), and
    tests/integration/test_rls.py proves that as the app role, not the owner.
    """
    op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
    op.execute(
        f"CREATE POLICY tenant_isolation ON {table} "
        f"USING ({column} = {_TENANT_EXPR}) "
        f"WITH CHECK ({column} = {_TENANT_EXPR})"
    )


def disable_tenant_rls(table: str) -> None:
    op.execute(f"DROP POLICY IF EXISTS tenant_isolation ON {table}")
    op.execute(f"ALTER TABLE {table} DISABLE ROW LEVEL SECURITY")
