import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock
from uuid import uuid4

import pytest
from app.db.models import Playbook, HistoricalCase
from app.services.tenant_knowledge import scoped, load_knowledge, visible_analysis, member_playbooks


def session(*rows):
    s = Mock()
    s.flush = AsyncMock()
    results = []
    for row in rows:
        result = Mock()
        result.scalars.return_value = row
        result.rowcount = 1
        results.append(result)
    s.execute = AsyncMock(side_effect=results)
    return s


def test_missing_tenant_no_query():
    s = session()
    assert asyncio.run(load_knowledge(s, None)) == ([], [])
    assert asyncio.run(visible_analysis(s, 'INC-X', None)) is None
    s.execute.assert_not_called()


def test_query_requires_provenance_and_active_tenant():
    tenant = uuid4()
    for model in (Playbook, HistoricalCase):
        q = scoped(model, tenant)
        assert '.tenant_id = :knowledge_tenant' in str(q)
        assert 't.active' in str(q)
        assert q.compile().params['knowledge_tenant'] == tenant
        assert 'tenant_v1' in q.compile().params.values()
    with pytest.raises(ValueError):
        scoped(Playbook, None)


def test_approved_only_retrieval():
    s = session([], [])
    assert asyncio.run(load_knowledge(s, uuid4())) == ([], [])
    q = s.execute.call_args_list[0].args[0]
    assert 'approved' in q.compile().params.values()


def test_tenant_id_present_on_insert():
    from sqlalchemy.dialects import postgresql
    from app.db.models import Incident
    tenant = uuid4()
    for model in (Incident, Playbook, HistoricalCase):
        stmt = model.__table__.insert().values(id='test', tenant_id=tenant)
        compiled = stmt.compile(dialect=postgresql.dialect())
        assert compiled.params['tenant_id'] == tenant
        assert 'tenant_id' in str(compiled)


@pytest.mark.parametrize('marker,expected', [('legacy', False), ('other', False), ('same', True)])
def test_analysis_visibility(marker, expected):
    tenant = uuid4()
    guard = {} if marker == 'legacy' else {'tenant_scope_v1': str(tenant if marker == 'same' else uuid4())}
    row = SimpleNamespace(guard=guard)
    s = session()
    result = Mock()
    result.scalars.return_value.all.return_value = [row]
    s.execute = AsyncMock(return_value=result)
    assert (asyncio.run(visible_analysis(s, 'INC-X', tenant)) is row) == expected


def test_playbook_membership_query():
    s = session([])
    assert asyncio.run(member_playbooks(s, 'analyst', 'approved')) == []
    q = s.execute.call_args.args[0]
    assert 'm.active' in str(q) and 't.active' in str(q)
    assert q.compile().params['oid'] == 'analyst'


def test_compute_keyword_arguments():
    from app.pipeline.orchestrator import _compute
    assert asyncio.run(_compute(lambda *, flag: flag, flag=True)) is True


def test_two_tenant_sql_filter():
    # Real SQL execution against synthetic data, not a PostgreSQL/RLS acceptance test.
    from sqlalchemy import create_engine, text
    from sqlalchemy.orm import Session
    from app.db.models import Playbook
    engine = create_engine('sqlite://')
    with engine.begin() as conn:
        conn.execute(text("ATTACH DATABASE ':memory:' AS public"))
        conn.execute(text('CREATE TABLE public.soc_tenants (id TEXT, active BOOLEAN)'))
        a, b, c = uuid4(), uuid4(), uuid4()
        conn.execute(text('INSERT INTO public.soc_tenants VALUES (:a,1),(:b,1),(:c,0)'), {'a': a.hex, 'b': b.hex, 'c': c.hex})
        Playbook.__table__.create(conn)
        with Session(bind=conn) as s:
            for key, tenant, origin in [('a',a,'tenant_v1'),('b',b,'tenant_v1'),('old',a,'generated'),('none',None,'tenant_v1'),('inactive',c,'tenant_v1')]:
                s.add(Playbook(id=key, tenant_id=tenant, name=key, origin=origin, status='approved'))
                s.flush()
            assert [p.id for p in s.execute(scoped(Playbook, a.hex)).scalars()] == ['a']
            assert [p.id for p in s.execute(scoped(Playbook, b.hex)).scalars()] == ['b']
            assert list(s.execute(scoped(Playbook, c.hex)).scalars()) == []
    engine.dispose()
