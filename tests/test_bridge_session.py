"""The bridge's sign-in: a window key signs asks, a session key signs its exchanges, and nothing
about the person's sign-in ever reaches the bridge."""

import base64
import hashlib
import json

import pytest

pytest.importorskip("cryptography")

from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature  # noqa: E402

from prism.bridge import session as S  # noqa: E402

ORIGIN = "http://origin"
ENDPOINT = ORIGIN + "/auth/token"


def _d(part: str) -> bytes:
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


def verify(token: str):
    """Check a compact ES256 JWS against its own header key; return (header, claims, jkt)."""
    head, body, sig = token.split(".")
    h, c, raw = json.loads(_d(head)), json.loads(_d(body)), _d(sig)
    assert h["alg"] == "ES256" and len(raw) == 64
    jwk = h["jwk"]
    pub = ec.EllipticCurvePublicNumbers(int.from_bytes(_d(jwk["x"]), "big"),
                                        int.from_bytes(_d(jwk["y"]), "big"),
                                        ec.SECP256R1()).public_key()
    pub.verify(encode_dss_signature(int.from_bytes(raw[:32], "big"),
                                    int.from_bytes(raw[32:], "big")),
               f"{head}.{body}".encode(), ec.ECDSA(hashes.SHA256()))
    canon = json.dumps({k: jwk[k] for k in ("crv", "kty", "x", "y")}, separators=(",", ":"),
                       sort_keys=True)
    return h, c, S._b64(hashlib.sha256(canon.encode()).digest())


def jwt(claims: dict) -> str:
    return "e30." + S._b64(json.dumps(claims).encode()) + ".sig"


class Memory:
    def __init__(self):
        self.d = {}

    def get(self, n):
        return self.d.get(n)

    def set(self, n, v):
        self.d[n] = v

    def delete(self, n):
        self.d.pop(n, None)


class FakeOrigin:
    """Origin's side, as far as the bridge sees it."""

    def __init__(self, approve_after: int = 0):
        self.approve_after = approve_after
        self.asks = 0
        self.window_jkt = None
        self.approval = None
        self.session_jkt = None
        self.exchanges = 0
        self.revoked = []

    def __call__(self, url, form):
        if url == ORIGIN + "/auth/agent-sessions/revoke":
            h, c, jkt = verify(form["token"])
            assert h["typ"] == "agent-revoke+jwt" and c["aud"] == ENDPOINT and c["jti"]
            self.revoked.append((jkt, c))
            return 200, {"revoked": "window" if jkt == self.window_jkt else "session"}
        assert url == ENDPOINT and form["grant_type"] == S.EXCHANGE
        if form["subject_token_type"] == S.ASK_TYPE:
            h, c, jkt = verify(form["subject_token"])
            assert h["typ"] == "agent-ask+jwt" and c["aud"] == ENDPOINT
            assert c["exp"] - c["iat"] <= 300 and c["jti"]
            assert "grant" not in c and "sub" not in c         # the window grant is found by key
            assert c["home"] in c["collections"] and len(c["cnf"]["jkt"]) == 43
            assert c["cnf"]["jkt"] != jkt                      # the session's key, not the window's
            self.asks += 1
            if self.asks <= self.approve_after:
                return 403, {"detail": "no live agent window grant"}
            self.window_jkt, self.session_jkt = jkt, c["cnf"]["jkt"]
            self.approval = jwt({"sub": "person-1", "agent": "agent-9", "jti": "ap-1",
                                 "job_grant": "g-1", "exp": 10_000, "cnf": c["cnf"]})
            return 200, {"access_token": self.approval, "agent": "agent-9",
                         "issued_token_type": S.APPROVAL_TYPE}
        assert form["subject_token_type"] == S.APPROVAL_TYPE
        assert form["subject_token"] == self.approval
        h, c, jkt = verify(form["actor_token"])
        assert jkt == self.session_jkt and c["iss"] == c["sub"] == "agent-9"
        assert c["subject_digest"] == hashlib.sha256(self.approval.encode()).hexdigest()
        self.exchanges += 1
        return 200, {"access_token": f"mantle-{self.exchanges}", "expires_in": 300}


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t

    def sleep(self, s):
        self.t += s


def sign_in(origin, store=None, clock=None):
    clock = clock or Clock()
    return S.SignIn(ORIGIN, store or Memory(), post=origin, sleep=clock.sleep, clock=clock)


def test_login_opens_the_window_grant_page_for_the_window_key():
    store = Memory()
    url = sign_in(FakeOrigin(), store).grant_page(["c1", "c2"], ["read", "create"], days=30)
    key = S.Key(store.get("window"))
    assert url.startswith(ORIGIN + "/job-grant?")
    assert f"job=agent.window.{key.jkt}" in url and "reach=c1%2Cc2" in url
    assert "actions=read%2Ccreate" in url and "days=7" in url     # at most seven days
    again = sign_in(FakeOrigin(), store).grant_page(["c1"], ["read"])
    assert key.jkt in again                                       # one key per window


def test_a_session_asks_until_the_window_is_approved_then_exchanges():
    origin, store, clock = FakeOrigin(approve_after=2), Memory(), Clock()
    si = sign_in(origin, store, clock)
    si.grant_page(["home"], ["read"])
    out = si.ask("s1", agent="Builder", role="role-1", home="home", collections=["c2"],
                 actions=["read"])
    assert origin.asks == 3 and clock.t == 1000.0 + 2 * S.ASK_EVERY
    assert out["agent"] == "agent-9" and si.sessions() == ["s1"] and si.agent("s1") == "agent-9"
    assert si.token("s1") == "mantle-1" and si.token("s1") == "mantle-1"   # held while it lives
    clock.t += 300 - S.REFRESH_BEFORE
    assert si.token("s1") == "mantle-2"                                    # exchanged again


def test_an_ask_without_a_signed_in_window_or_approval_in_time_stops():
    with pytest.raises(S.SignInError, match="login"):
        sign_in(FakeOrigin()).ask("s", agent="a", role="r", home="h", collections=[],
                                  actions=["read"])
    si = sign_in(FakeOrigin(approve_after=10**6))
    si.grant_page(["h"], ["read"])
    with pytest.raises(S.SignInError, match="in time"):
        si.ask("s", agent="a", role="r", home="h", collections=[], actions=["read"], wait_for=20)


def test_a_refused_ask_says_why():
    def refuse(url, form):
        return 403, {"detail": "the ask reaches past the grant"}
    si = sign_in(refuse)
    si.grant_page(["h"], ["read"])
    with pytest.raises(S.SignInError, match="past the grant"):
        si.ask("s", agent="a", role="r", home="h", collections=[], actions=["read"])


def test_ending_a_session_is_signed_by_its_own_key_and_names_its_approval():
    origin, store = FakeOrigin(), Memory()
    si = sign_in(origin, store)
    si.grant_page(["h"], ["read"])
    si.ask("s1", agent="a", role="r", home="h", collections=[], actions=["read"])
    assert si.end("s1") == {"revoked": "session"}
    jkt, claims = origin.revoked[-1]
    assert jkt == origin.session_jkt
    assert (claims["grant"], claims["approval"], claims["sub"]) == ("g-1", "ap-1", "person-1")
    assert si.sessions() == [] and store.get("session.s1.key") is None
    assert store.get("window")                                   # the window stays signed in


def test_logout_signs_the_window_out_and_forgets_every_key():
    origin, store = FakeOrigin(), Memory()
    si = sign_in(origin, store)
    si.grant_page(["h"], ["read"])
    si.ask("s1", agent="a", role="r", home="h", collections=[], actions=["read"])
    assert si.sign_out() == {"revoked": "window"}
    jkt, claims = origin.revoked[-1]
    assert jkt == origin.window_jkt and "grant" not in claims    # found by the window's key
    assert store.d == {}


def test_logout_with_no_grant_left_still_forgets_the_keys():
    store = Memory()
    si = sign_in(lambda url, form: (403, {"detail": "no live agent window grant"}), store)
    si.grant_page(["h"], ["read"])
    si.sign_out()
    assert store.d == {}
