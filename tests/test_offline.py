"""Checks that need no router: framing, redaction, the write tiers, the settings table, read-only mode."""
import asyncio
import http.cookiejar
import io
import os
import struct
import subprocess
import sys
import urllib.error
import zlib

import pytest

from deco_local import tmp, web


def test_tmp_frame_crc():
    body = b'{"x":1}'
    pkt = tmp._tmp_wrap(7, body)
    assert struct.unpack(">H", pkt[4:6])[0] == len(body)
    assert struct.unpack(">I", pkt[8:12])[0] == 7
    crc = struct.unpack(">I", pkt[12:16])[0]
    assert zlib.crc32(pkt[:12] + struct.pack(">I", tmp.CRC_PLACEHOLDER) + pkt[16:]) & 0xFFFFFFFF == crc


def test_redact():
    out = tmp.redact("wifi_bands_info", {"band5": {"host": {"ssid": "home", "password": "s3cret"}}})
    assert out["band5"]["host"] == {"ssid": "home", "password": "***REDACTED***"}
    assert tmp.redact("device_list", {"password": "x"}) == {"password": "x"}  # only listed reads


def test_tiers():
    tiers = {op.tier for op in tmp.WRITE.values()}
    assert tiers <= {"verified", "upstream", "noop", "inferred"}
    assert tmp.WRITE["led_set"].tier == "verified"
    assert tmp.WRITE["homeshield_features_set"].tier == "noop"


def test_reservation_writes_are_verified_and_documented():
    """Issue #1: remove takes bare MACs, add takes objects. The note is what MCP callers see."""
    for name in ("reservation_add", "reservation_remove"):
        assert tmp.WRITE[name].tier == "verified"
    assert '{"reservation_list": [{"ip": ' in tmp.WRITE["reservation_add"].note
    assert '{"reservation_list": ["AA-' in tmp.WRITE["reservation_remove"].note
    assert tmp.WRITE["reservation_modify"].tier == "upstream"


def test_settings_point_at_real_ops():
    for name, s in tmp.SETTINGS.items():
        assert s.read in tmp.READ, name
        for w in (s.write, s.add, s.modify, s.remove):
            assert not w or w in tmp.WRITE, (name, w)


def test_web_reads_are_tmp_names():
    assert set(web.WEB_READS) <= set(tmp.READ)


def _tools(readonly):
    code = ("import asyncio, deco_local.mcp_server as m;"
            "print(sorted(t.name for t in asyncio.run(m.server.list_tools())))")
    env = dict(os.environ, DECO_MCP_READONLY="1" if readonly else "")
    return eval(subprocess.check_output([sys.executable, "-c", code], env=env, text=True))


def test_readonly_drops_writes():
    full, ro = _tools(False), _tools(True)
    assert "write_router_setting" in full and "get_router_data_unredacted" in full
    assert set(ro) == {"list_reads", "get_router_data", "mesh_overview", "lockout_status"}


def test_web_snapshot_rotates_node_probes(tmp_path, monkeypatch):
    """Which node a client is on costs a request per node: only `probes` nodes are re-asked per call."""
    import contextlib
    monkeypatch.setenv("DECO_STATE_DIR", str(tmp_path))
    asked = []

    class Fake:
        def devices(self):
            return [{"mac": f"N{i}", "device_id": f"id{i}", "role": "master" if i == 0 else "slave",
                     "group_status": "connected"} for i in range(4)]

        def clients(self):
            return [{"mac": "C1", "connection_type": "band5"}]

        def read(self, path, params=None):
            asked.append(params["device_mac"])
            return {"client_list": [{"mac": "C1"}] if params["device_mac"] == "N2" else []}

    @contextlib.contextmanager
    def fake_session(host, password):
        yield Fake()

    monkeypatch.setattr(web, "session", fake_session)
    snap = web.snapshot("h", "p", ["client_list"], gap=0, probes=2)
    assert asked == ["N0", "N1", "N2", "N3"]  # first call builds the whole map
    assert snap["client_list"]["result"]["client_list"][0]["linked_device_info"]["device_id"] == "id2"
    asked.clear()
    web.snapshot("h", "p", ["client_list"], gap=0, probes=2)
    assert asked == ["N0", "N1"]
    asked.clear()
    snap = web.snapshot("h", "p", ["client_list"], gap=0, probes=2)
    assert asked == ["N2", "N3"]
    assert snap["client_list"]["result"]["client_list"][0]["linked_device_info"]["device_id"] == "id2"


def test_timeouts(monkeypatch):
    """Issue #2: an X20 needs ~30 s for client_list; other replies keep the short default."""
    monkeypatch.delenv("DECO_TIMEOUT", raising=False)
    waits = []

    class Chan:
        now = None

        def settimeout(self, t):
            self.now = t

    def client():
        c = tmp.DecoClient("h", "e", "p")
        c._chan = Chan()
        c._chan.settimeout(c.timeout)
        c._call = lambda op, params=None: waits.append(c._chan.now) or {}
        return c

    c = client()
    c.get("device_list"), c.get("client_list"), c.get("device_list")
    assert waits == [10.0, 60.0, 10.0]
    monkeypatch.setenv("DECO_TIMEOUT", "90")
    waits.clear()
    c = client()
    c.get("device_list"), c.get("client_list")
    assert waits == [90.0, 90.0]
    assert web.DecoWeb("h", "p").timeout == 90.0
    for bad in ("soon", "0", "-1", "nan"):
        monkeypatch.setenv("DECO_TIMEOUT", bad)
        with pytest.raises(RuntimeError, match="DECO_TIMEOUT"):
            web.DecoWeb("h", "p")


def _redirecting(monkeypatch, location):
    """A DecoWeb whose router answers http with a 307 to `location` and https with JSON."""
    monkeypatch.delenv("DECO_TIMEOUT", raising=False)
    w = web.DecoWeb("router.test", "p")
    asked = []

    def fake_open(req, timeout):
        asked.append((req.full_url, req.data, timeout))
        if req.full_url.startswith("http://"):
            raise urllib.error.HTTPError(req.full_url, 307, "Temporary Redirect", {"Location": location}, None)
        return io.BytesIO(b'{"ok": 1}')

    w._open = fake_open
    return w, asked


def test_web_follows_redirect_to_https(monkeypatch, tmp_path):
    w, asked = _redirecting(monkeypatch, "https://router.test/cgi-bin/luci/;stok=/x")
    assert w._post(w.base + "/x", {"a": "b"}, 60.0) == {"ok": 1}
    assert [(u.split(":")[0], d, t) for u, d, t in asked] == [("http", b"a=b", 60.0), ("https", b"a=b", 60.0)]
    asked.clear()
    w._post(w.base + "/x")
    assert [u.split(":")[0] for u, _, _ in asked] == ["https"]  # stays there
    # a saved session goes straight back to https
    w._stok, w._seq, w._sign_key = "s", 1, ["1", "1"]
    w._jar.set_cookie(http.cookiejar.Cookie(0, "sysauth", "c", None, False, "router.test", False, False, "/",
                                            True, False, None, False, None, None, {}))
    path = str(tmp_path / "session.json")
    w.save(path)
    again = web.DecoWeb("router.test", "p")
    assert again.restore(path) and again.base.startswith("https://router.test/")


@pytest.mark.parametrize("location", ["https://elsewhere.test/x", "http://router.test/x", "https://router.test:8443/x", ""])
def test_web_refuses_other_redirects(monkeypatch, location):
    w, asked = _redirecting(monkeypatch, location)
    with pytest.raises(web.DecoWebError, match="307"):
        w._post(w.base + "/x", {"a": "b"})
    assert len(asked) == 1
