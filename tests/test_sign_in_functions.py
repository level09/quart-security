"""The sign-in steps as functions, for apps that answer with JSON."""

import pyotp
from quart import request

from quart_security import (
    csrf_token,
    register_account,
    sign_in,
    verify_second_factor,
)

SECRET = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
GOOD = {"email": "user@example.com", "password": "correct-password"}


def add_routes(app):
    @app.post("/api/login")
    async def login():
        return {"result": await sign_in(**await request.get_json())}

    @app.post("/api/code")
    async def code():
        return {"result": await verify_second_factor(**await request.get_json())}

    @app.post("/api/register")
    async def register():
        return {"result": await register_account(**await request.get_json())}

    @app.get("/api/csrf")
    async def csrf():
        return {"result": csrf_token()}

    return app.test_client()


async def post(client, path, **body):
    response = await client.post(path, json=body)
    return (
        (await response.get_json())["result"]
        if response.status_code == 200
        else (response.status_code)
    )


async def signed_in(client):
    return (await client.get("/protected")).status_code == 200


async def test_sign_in_and_lockout(app):
    client = add_routes(app)
    assert await post(client, "/api/login", **GOOD) == "signed_in"
    assert await signed_in(client)

    client = app.test_client()
    unknown = {"email": "nobody@example.com", "password": "x"}
    assert await post(client, "/api/login", **unknown) == "invalid"
    for _ in range(5):
        assert await post(client, "/api/login", **{**GOOD, "password": "x"}) == (
            "invalid"
        )
    # Locked: the right password now answers like a wrong one.
    assert await post(client, "/api/login", **GOOD) == "invalid"
    assert not await signed_in(client)


async def test_second_factor_is_required_and_locks(app_two_factor):
    client = add_routes(app_two_factor)
    user = app_two_factor.extensions["test_basic_user"]
    user.tf_primary_method, user.tf_totp_secret = "authenticator", SECRET

    code = pyotp.TOTP(SECRET).now()
    assert await post(client, "/api/code", code=code) == "expired"
    assert await post(client, "/api/login", **GOOD) == "second_factor"
    assert not await signed_in(client)
    for wrong in ("", "000000", "000000", "000000", "000000"):
        assert await post(client, "/api/code", code=wrong) == "invalid"
    assert await post(client, "/api/code", code=code) == "locked"
    assert not await signed_in(client)

    user.locked_until, user.failed_login_count = None, 0
    assert await post(client, "/api/code", code=code) == "signed_in"
    assert await signed_in(client)

    # The same code does not work twice.
    other = app_two_factor.test_client()
    assert await post(other, "/api/login", **GOOD) == "second_factor"
    assert await post(other, "/api/code", code=code) == "invalid"


async def test_recovery_code_works_once(app_two_factor):
    client = add_routes(app_two_factor)
    user = app_two_factor.extensions["test_basic_user"]
    user.tf_primary_method, user.mf_recovery_codes = "authenticator", ["recovery-1"]
    assert await post(client, "/api/login", **GOOD) == "second_factor"
    assert await post(client, "/api/code", code="recovery-1") == "signed_in"
    assert user.mf_recovery_codes == []


async def test_register_account(app, datastore):
    client = add_routes(app)
    new = {"email": "New@example.com", "password": "long-enough"}
    assert len(await post(client, "/api/register", **{**new, "email": "x"})) == 1
    assert len(await post(client, "/api/register", **{**new, "password": "x"})) == 1
    assert datastore.find_user(email="new@example.com") is None

    assert await post(client, "/api/register", **new, name="New") == []
    assert datastore.find_user(email="new@example.com").name == "New"
    # A taken email is not told apart, and its password is untouched.
    assert await post(client, "/api/register", **{**new, "password": "different"}) == []
    assert await post(client, "/api/login", **new) == "signed_in"

    app.config["SECURITY_REGISTERABLE"] = False
    assert await post(client, "/api/register", **new) == 404


async def test_csrf_token_is_stable_within_a_session(app):
    client = add_routes(app)
    first = (await (await client.get("/api/csrf")).get_json())["result"]
    assert first == (await (await client.get("/api/csrf")).get_json())["result"]
