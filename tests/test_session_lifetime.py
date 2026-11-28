"""PERMANENT_SESSION_LIFETIME is an idle timeout; SECURITY_SESSION_MAX_AGE caps it."""

import time
from datetime import timedelta

import pytest
from sqlalchemy import select
from sqlalchemy_models import User

from quart_security.datastore import SQLAlchemyUserDatastore


class Clock:
    def __init__(self, monkeypatch):
        self.now = time.time()
        monkeypatch.setattr(time, "time", lambda: self.now)


async def _signed_in(app, monkeypatch, **config):
    app.config.update(PERMANENT_SESSION_LIFETIME=timedelta(seconds=100), **config)
    clock = Clock(monkeypatch)
    client = app.test_client()
    await client.post(
        "/login", form={"email": "user@example.com", "password": "correct-password"}
    )
    assert (await client.get("/protected")).status_code == 200
    return client, clock


async def _status(client, clock, at):
    clock.now = at
    return (await client.get("/protected")).status_code


@pytest.mark.asyncio
async def test_an_active_session_outlives_the_lifetime(app, monkeypatch):
    client, clock = await _signed_in(app, monkeypatch)
    start = clock.now
    for step in range(1, 6):  # a request every 60 s, 300 s in all
        assert await _status(client, clock, start + 60 * step) == 200


@pytest.mark.asyncio
async def test_an_idle_session_expires_after_the_lifetime(app, monkeypatch):
    client, clock = await _signed_in(app, monkeypatch)
    assert await _status(client, clock, clock.now + 101) == 302


@pytest.mark.asyncio
async def test_max_age_ends_an_active_session(app, monkeypatch):
    client, clock = await _signed_in(
        app, monkeypatch, SECURITY_SESSION_MAX_AGE=timedelta(seconds=250)
    )
    start = clock.now
    for step in range(1, 5):  # active up to 240 s
        assert await _status(client, clock, start + 60 * step) == 200
    assert await _status(client, clock, start + 250) == 302


@pytest.mark.asyncio
async def test_a_refresh_never_extends_past_max_age(app, monkeypatch):
    client, clock = await _signed_in(
        app, monkeypatch, SECURITY_SESSION_MAX_AGE=timedelta(seconds=150)
    )
    start = clock.now
    # Refreshed at 60 s: to 150 s (the cap), not 160 s (60 + the lifetime).
    assert await _status(client, clock, start + 60) == 200
    assert await _status(client, clock, start + 149) == 200
    assert await _status(client, clock, start + 151) == 302


@pytest.mark.asyncio
async def test_requests_within_the_interval_write_nothing(app, monkeypatch):
    client, clock = await _signed_in(app, monkeypatch)
    store = app.extensions["security"].state_store
    calls = []
    original = store.touch

    async def counting(token, *, ttl):
        calls.append(ttl)
        await original(token, ttl=ttl)

    monkeypatch.setattr(store, "touch", counting)
    start = clock.now
    for offset in (1, 5, 9):  # inside lifetime // 10 = 10 s
        assert await _status(client, clock, start + offset) == 200
    assert calls == []
    assert await _status(client, clock, start + 11) == 200
    assert calls == [100]


async def test_sqlalchemy_store_touch_extends_a_live_token(database):
    from quart_security.state import SecurityState, SQLAlchemyStateStore

    async with database.kw["bind"].begin() as connection:
        await connection.run_sync(SecurityState.metadata.create_all)
    datastore = SQLAlchemyUserDatastore(database, User, User)
    store = SQLAlchemyStateStore(datastore)
    live = await store.put({"user_id": "u"}, ttl=300)
    dead = await store.put({"user_id": "u"}, ttl=-1)
    await store.touch(live, ttl=900)
    await store.touch(dead, ttl=900)
    expires = await datastore.session.scalar(
        select(SecurityState.expires_at).where(SecurityState.token == live)
    )
    assert expires >= int(time.time()) + 899
    assert await store.get(dead) is None  # an expired token is never revived
    await datastore.close()
