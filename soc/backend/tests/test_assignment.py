"""Round-robin: 1st incident -> analyst 1 ... Nth -> analyst N, then back to analyst 1."""
import pytest
from sqlalchemy import delete, select

from app.core.config import get_settings
from app.db.base import incident_session
from app.db.models import AssignmentCursor, Incident
from app.services import assignment


def _roster(tmp_path, names, inactive=()):
    p = tmp_path / "analysts.yml"
    p.write_text("analysts:\n" + "".join(
        f"  - {{name: {n}, oid: oid-{n}, active: {'false' if n in inactive else 'true'}}}\n" for n in names))
    return p


async def _pick(n, tenant_id):
    out = []
    for _ in range(n):
        async with incident_session() as s:
            a = await assignment.next_analyst(s, tenant_id, scoped_cursor=True)
            await s.commit()
        out.append(a.name if a else None)
    return out


@pytest.fixture
async def fresh_cursor(stores, monkeypatch, tmp_path):
    async with incident_session() as s:
        await s.execute(delete(AssignmentCursor)); await s.commit()
    return lambda *a, **k: monkeypatch.setattr(get_settings(), "analyst_roster_file", _roster(tmp_path, *a, **k))


async def test_ten_analysts_rotate(fresh_cursor, tenant_id):
    names = [f"A{i}" for i in range(1, 11)]
    fresh_cursor(names)
    assert await _pick(23, tenant_id) == names + names + names[:3]  # 11th goes back to A1


async def test_inactive_skipped_and_roster_changes(fresh_cursor, tenant_id):
    fresh_cursor(["Anika", "Rahul", "Meera"], inactive=["Rahul"])
    assert await _pick(3, tenant_id) == ["Anika", "Meera", "Anika"]
    fresh_cursor(["Anika", "Rahul", "Meera"])          # Rahul back on shift
    assert await _pick(3, tenant_id) == ["Rahul", "Meera", "Anika"]  # continues after Anika


async def test_empty_roster_leaves_unassigned(fresh_cursor, tenant_id):
    fresh_cursor([])
    assert await _pick(1, tenant_id) == [None]


async def test_other_tenant_analyst_is_excluded(fresh_cursor, tenant_id):
    fresh_cursor(["Outside", "Anika"])
    assert await _pick(3, tenant_id) == ["Anika"] * 3
