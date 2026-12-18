"""Run the native Windows or Linux binaries after build.ps1. No real TUNs or LAN servers."""
import json
import os
import re
import secrets
import struct
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack
from http.client import HTTPConnection
from pathlib import Path


BUILD = Path(__file__).resolve().parents[1] / "build"
CLIENT = "netbridge.exe" if os.name == "nt" else "netbridge-linux-amd64"
SERVER = "netbridge-server.exe" if os.name == "nt" else "netbridge-server-linux-amd64"


def subsystem(exe):
    # The PE subsystem decides whether Explorer allocates a console before main().
    with (BUILD / exe).open("rb") as file:
        file.seek(0x3C)
        offset, = struct.unpack("<I", file.read(4))
        file.seek(offset)
        assert file.read(4) == b"PE\0\0", exe
        file.seek(offset + 4 + 20 + 68)
        return struct.unpack("<H", file.read(2))[0]


def wait(check, message):
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        result = check()
        if result:
            return result
        time.sleep(0.15)
    raise TimeoutError(message)


def start(stack, work, name, exe, args, pattern, password=None):
    env = os.environ.copy()
    env.pop("NETBRIDGE_PASSWORD", None)
    env.pop("NETBRIDGE_ALLOW_CREATE", None)
    if password is not None:
        env["NETBRIDGE_PASSWORD"] = password
    log = work / (name + ".log")
    with log.open("wb") as output:
        proc = subprocess.Popen(
            [BUILD / exe, *args], cwd=work, env=env, stdin=subprocess.DEVNULL,
            stdout=output, stderr=subprocess.STDOUT, creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0),
        )

    def stop():
        if proc.poll() is None:
            proc.terminate()
        proc.wait(timeout=10)

    def started():
        if proc.poll() is not None:
            raise RuntimeError(f"{name} exited with code {proc.returncode}")
        return re.search(pattern, log.read_text(encoding="utf-8", errors="replace"))

    stack.callback(stop)
    return wait(started, f"{name} did not start").groups()


def request(addr, path="status", body=None, expected=200, method=None):
    conn = HTTPConnection(addr, timeout=15)
    try:
        if method is None:
            method = "GET" if body is None else "POST"
        payload = json.dumps(body) if body is not None else None
        conn.request(method, "/api/" + path, payload, {"Content-Type": "application/json"})
        response = conn.getresponse()
        if response.status != expected:
            raise AssertionError(f"{method} {path} expected {expected}, got {response.status}")
        return json.load(response)
    finally:
        conn.close()


def online(a, b):
    left, right = request(a), request(b)
    for node, other in [(left, right), (right, left)]:
        network, = node["networks"]
        peers = network["peers"]
        if len(peers) != 1 or not peers[0]["online"]:
            return False
        assert network["running"] and network["serverState"] == "connected"
        assert peers[0]["fp"] == other["fingerprint"]
        assert peers[0]["virtualIp"] == other["networks"][0]["virtualIp"]
        assert peers[0]["virtualIp"] != network["virtualIp"]
        assert peers[0]["handshakeAgeSec"] >= 0
    return True


def start_server(stack, work, password=None, port="0", allow_create=False):
    args = ["-data", "server", "-port", port, "-status", "off"]
    if allow_create:
        args.append("-allow-create")
    return start(
        stack, work, "server", SERVER, args,
        r"TCP/UDP=\S+:(\d+) SHA256=([0-9a-f]{64})", password,
    )


def start_client(stack, work, name):
    addr, = start(
        stack, work, name, CLIENT,
        ["-config", name, "-fake", "-no-window", "-ui", "127.0.0.1:0"],
        r"ui=http://(127\.0\.0\.1:\d+) fake=true",
    )
    assert request(addr)["fake"]
    assert any(e["msg"] == "NetBridge 已启动" for e in request(addr, "logs"))
    return addr


def legacy_join(work, server, password, pin):
    # Reuse the temporary identities after the clean clients have left and exited.
    saved = {}
    with ExitStack() as clients:
        addrs = []
        for name in ("a", "b"):
            path = work / name / "config.json"
            config = json.loads(path.read_bytes())
            old = {
                "name": "legacy-" + name, "token": secrets.token_hex(32),
                "server": server if name == "a" else "127.0.0.1:1",
                "enabled": name == "a", "sharedSubnets": ["192.168.15.0/24"],
            }
            config["networks"] = [old]
            original = json.dumps(config).encode()
            path.write_bytes(original)
            addr = start_client(clients, work, name)
            before = request(addr)
            network, = before["networks"]
            assert network["legacy"] and not network["running"]
            assert network["server"] == old["server"]
            # Same request as a fresh join, including a changed address for B.
            selected = old["sharedSubnets"] if name == "a" else []
            req = {"server": server, "password": "incorrect", "subnets": selected}
            assert request(addr, "networks", req, 409)["pin"] == pin
            assert path.read_bytes() == original
            req["pin"] = pin
            assert "口令错误" in request(addr, "networks", req, 400)["error"]
            assert path.read_bytes() == original
            assert request(addr)["networks"] == before["networks"]
            req["password"] = password
            assert request(addr, "networks", req)["ok"]
            after = request(addr)
            active, = after["networks"]
            assert active["enabled"] and active["running"] and not active["legacy"]
            assert active["server"] == server and not active["autoShare"]
            assert (active["selected"] or []) == selected
            assert after["fingerprint"] == before["fingerprint"]
            current = json.loads(path.read_bytes())
            assert current["archived"] == [old]
            assert current["privateKey"] == config["privateKey"]
            assert current["nodeName"] == config["nodeName"]
            nc, = current["networks"]
            assert nc["version"] == 2 and nc["pin"] == pin and nc["server"] == server
            assert nc["token"] != old["token"] and password not in path.read_text(encoding="utf-8")
            saved[name] = (after["fingerprint"], active["virtualIp"], current["archived"])
            addrs.append(addr)
        wait(lambda: online(*addrs), "handshake after automatic migration failed")

    # Restart both processes with only their own saved files. No join, password or pin.
    with ExitStack() as clients:
        addrs = [start_client(clients, work, name) for name in saved]
        wait(lambda: online(*addrs), "automatic reconnect after migration failed")
        for name, addr in zip(saved, addrs):
            status = request(addr)
            active, = status["networks"]
            config = json.loads((work / name / "config.json").read_bytes())
            assert (status["fingerprint"], active["virtualIp"], config["archived"]) == saved[name]


def independent_join(work):
    names = ("owner", "guest", "other", "original")
    password = secrets.token_urlsafe(32)

    def join(addr, **fields):
        req = {"server": server, "subnets": [], **fields}
        assert request(addr, "networks", req, 409)["pin"] == pin
        assert not request(addr)["networks"]
        req["pin"] = pin
        assert request(addr, "networks", req)["ok"]

    def verify(clients):
        wait(lambda: online(*clients[:2]), "invited peers did not complete a mutual handshake")
        identities = []
        identity = json.loads((work / "server" / "identity.json").read_bytes())
        sensitive = [password, code, identity["Key"], identity["Verifier"]]
        output = [p.read_text(encoding="utf-8", errors="replace") for p in work.glob("*.log")]
        for name, addr in zip(names, clients):
            status = request(addr)
            network, = status["networks"]
            assert network["running"] and network["serverState"] == "connected"
            assert network.get("independent", False) == (name != "original")
            if name in ("other", "original"):
                assert not network["peers"], f"{name} can see another network"
            identities.append((status["fingerprint"], network["virtualIp"]))
            saved = (work / name / "config.json").read_text(encoding="utf-8")
            assert code not in saved and password not in saved
            config = json.loads(saved)
            sensitive.extend([config["privateKey"], config["networks"][0]["token"]])
            output.extend([json.dumps(status), json.dumps(request(addr, "logs"))])
        assert all(value not in text for text in output for value in sensitive), "secret in status or logs"
        return identities

    with ExitStack() as stack:
        port, pin = start_server(stack, work, password, allow_create=True)
        server = "127.0.0.1:" + port
        clients = [start_client(stack, work, name) for name in names]
        a, b, c, d = clients
        join(a, create=True)
        invite = request(a, "networks/main/invite", {})
        code = invite["code"]
        assert re.fullmatch(r"NB(-[A-HJ-NP-Z2-9]{4}){4}", code)
        assert "token" not in invite
        assert invite["expiresIn"] == 600 and invite["server"] == server
        assert request(a)["networks"][0]["invitePending"]
        join(b, invite=code.lower())
        wait(lambda: not request(a)["networks"][0]["invitePending"], "spent invitation still pending")
        replay = {"server": server, "invite": code, "pin": pin, "subnets": []}
        error = request(c, "networks", replay, 400)
        assert error["code"] == "invite" and code not in json.dumps(error)
        assert not request(c)["networks"]
        join(c, create=True)
        join(d, password=password)
        assert request(d, "networks/main/invite", {}, 400)["error"]
        identities = verify(clients)

    # Restart the server and all clients from disk, without a password or another invitation.
    with ExitStack() as stack:
        assert start_server(stack, work, port=port, allow_create=True) == (port, pin)
        clients = [start_client(stack, work, name) for name in names]
        assert verify(clients) == identities


def main():
    if not __debug__ or sys.platform not in ("win32", "linux"):
        raise SystemExit("Run on Windows or Linux without -O")
    if os.name == "nt":
        assert subsystem(CLIENT) == 2, "Windows client must be a GUI executable"
        assert subsystem(SERVER) == 3, "Server must keep its console"
        print("PASS Windows GUI client and console server")
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        work = Path(tmp)
        password = secrets.token_urlsafe(32)
        port, pin = start_server(stack, work, password)
        initial = stack.enter_context(ExitStack())
        clients = []
        for name in ("a", "b"):
            addr = start_client(initial, work, name)
            req = {"server": "127.0.0.1:" + port, "password": "incorrect"}
            if name == "a":
                create = {"server": req["server"], "pin": pin, "create": True, "subnets": []}
                assert request(addr, "networks", create, 400)["code"] == "create_disabled"
                assert not request(addr)["networks"]
            assert request(addr, "networks", req, 409)["pin"] == pin
            req["pin"] = pin
            assert "口令错误" in request(addr, "networks", req, 400)["error"]
            assert not request(addr)["networks"]
            req["password"] = password
            assert request(addr, "networks", req)["ok"]
            assert "只能加入一个网络" in request(addr, "networks", req, 400)["error"]
            clients.append(addr)
        wait(lambda: online(*clients), "mutual WireGuard handshake failed")
        a, b = clients
        assert request(a, "networks/main/enabled", {"enabled": False})["ok"]
        assert not request(a)["networks"][0]["running"]
        wait(lambda: not request(b)["networks"][0]["peers"], "peer not removed")
        for addr in clients:
            assert request(addr, "networks/main", method="DELETE")["ok"]
            assert not request(addr)["networks"]
        initial.close()
        legacy_join(work, "127.0.0.1:" + port, password, pin)
    print("PASS in-app logs. Fake TUN: pin, wrong password, single network, mutual handshake, disable and leave")
    print("PASS automatic migration, changed server, failed join rollback, identity and sharing choices, restart and mutual reconnect")
    with tempfile.TemporaryDirectory() as tmp:
        independent_join(Path(tmp))
    print("PASS single-use invitation, network isolation, mutual handshake, server and client restart, secret checks")


if __name__ == "__main__":
    main()
