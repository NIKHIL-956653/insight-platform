"""row level security for tenant isolation

Revision ID: 7ec946011735
Revises: 6ad5bbaa61f7
Created: 2026-12-22 13:19:10.752672

"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

from insight.db.rls import TENANT_SETTING, disable_tenant_rls, enable_tenant_rls

revision: str = "7ec946011735"
down_revision: str | None = "6ad5bbaa61f7"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # ------------------------------------------------------------------
    # workspaces: a bound tenant sees only itself.
    # ------------------------------------------------------------------
    enable_tenant_rls("workspaces", column="id")

    # ------------------------------------------------------------------
    # memberships: two policies, OR-ed by Postgres.
    #
    #   tenant_isolation  - once a tenant is bound, rows of that workspace.
    #   own_memberships   - a user's OWN rows, always. The workspace
    #                       switcher and the tenant resolver both run before
    #                       any tenant is bound and need this. Keyed on a
    #                       second session variable, app.user_id, set by the
    #                       auth dependency for the signed-in user.
    #
    # With neither variable set, both policies are NULL = NULL -> false, and
    # the table is empty. Fails closed.
    # ------------------------------------------------------------------
    enable_tenant_rls("memberships")
    # FOR SELECT only. Policies on a table are OR-ed, and a policy with no
    # WITH CHECK reuses its USING for writes - which would let a user insert
    # their own membership into ANY workspace. Reads by user, writes by
    # tenant. tests/integration/test_rls.py::test_cannot_insert_into_another_tenant
    # is the test that found this.
    op.execute(
        "CREATE POLICY own_memberships ON memberships FOR SELECT "
        "USING (user_id = NULLIF(current_setting('app.user_id', true), '')::uuid)"
    )

    # ------------------------------------------------------------------
    # refresh_tokens: scoped by user, not workspace - a session belongs to
    # a person and spans their workspaces. Login and refresh run BEFORE any
    # tenant or user is bound, so those code paths must use the owner
    # engine (auth is pre-tenant by definition). Once a user is bound, the
    # app role may see only that user's tokens.
    # ------------------------------------------------------------------
    op.execute("ALTER TABLE refresh_tokens ENABLE ROW LEVEL SECURITY")
    op.execute(
        "CREATE POLICY own_tokens ON refresh_tokens "
        "USING (user_id = NULLIF(current_setting('app.user_id', true), '')::uuid) "
        "WITH CHECK (user_id = NULLIF(current_setting('app.user_id', true), '')::uuid)"
    )

    # ------------------------------------------------------------------
    # users: a signed-in user may read themselves, plus anyone who shares
    # the bound workspace (member lists, "who uploaded this"). Nothing else.
    # ------------------------------------------------------------------
    op.execute("ALTER TABLE users ENABLE ROW LEVEL SECURITY")
    op.execute(
        "CREATE POLICY self_or_coworker ON users USING ("
        "  id = NULLIF(current_setting('app.user_id', true), '')::uuid"
        "  OR id IN ("
        "    SELECT user_id FROM memberships"
        f"    WHERE workspace_id = NULLIF(current_setting('{TENANT_SETTING}', true), '')::uuid"
        "  )"
        ")"
    )


def downgrade() -> None:
    op.execute("DROP POLICY IF EXISTS self_or_coworker ON users")
    op.execute("ALTER TABLE users DISABLE ROW LEVEL SECURITY")

    op.execute("DROP POLICY IF EXISTS own_tokens ON refresh_tokens")
    op.execute("ALTER TABLE refresh_tokens DISABLE ROW LEVEL SECURITY")

    op.execute("DROP POLICY IF EXISTS own_memberships ON memberships")
    disable_tenant_rls("memberships")
    disable_tenant_rls("workspaces")
