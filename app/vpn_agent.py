"""Talk to a Stew VPN node agent.

The control plane is only honest if a peer it hands out is a peer the node
actually knows. Every peer is applied to the node before the caller gets a
config, and removed when it is revoked.
"""
import httpx
from . import config


class NodeError(RuntimeError):
    pass


def _base(node: dict) -> str:
    host = node.get("host")
    port = int(node.get("agent_port") or 9100)
    if not host:
        raise NodeError("node has no host recorded")
    return f"http://{host}:{port}"


def _headers() -> dict:
    return {"x-node-token": config.NODE_TOKEN}


def add_peer(node: dict, pubkey: str, psk: str, address: str, timeout: float = 10.0) -> dict:
    try:
        with httpx.Client(timeout=timeout) as c:
            r = c.post(_base(node) + "/peers",
                       json={"pubkey": pubkey, "psk": psk, "address": address},
                       headers=_headers())
    except Exception as e:  # noqa: BLE001
        raise NodeError(f"node agent unreachable ({type(e).__name__})") from e
    if r.status_code != 200:
        raise NodeError(f"node refused the peer: {r.text[:160]}")
    return r.json()


def remove_peer(node: dict, pubkey: str, timeout: float = 10.0) -> dict:
    try:
        with httpx.Client(timeout=timeout) as c:
            r = c.delete(_base(node) + "/peers/" + pubkey, headers=_headers())
    except Exception as e:  # noqa: BLE001
        raise NodeError(f"node agent unreachable ({type(e).__name__})") from e
    if r.status_code != 200:
        raise NodeError(f"node refused the removal: {r.text[:160]}")
    return r.json()


def list_peers(node: dict, timeout: float = 10.0) -> dict:
    try:
        with httpx.Client(timeout=timeout) as c:
            r = c.get(_base(node) + "/peers", headers=_headers())
    except Exception as e:  # noqa: BLE001
        raise NodeError(f"node agent unreachable ({type(e).__name__})") from e
    if r.status_code != 200:
        raise NodeError(f"node said {r.status_code}")
    return r.json()
