"""One pod resolver for every page that groups components (CS, UAG, vCenter) by pod.

Order: 1) the poll - the pod a Connection Server belongs to in its CPA federation (/rest/monitor local pod / federation pods),
or the only pod whose infra lists the server, or the pod polling found on a 'From this Connection Server' row; 2) the pod picked
when the component was onboarded; 3) a case-insensitive host match against the onboarded rows. Names are compared without case
and FQDN and short host are the same server, so 'CS01' and 'cs01.example.test' resolve alike."""
from collections import defaultdict

KIND = {"connectionserver": "cs", "broker": "cs", "cs": "cs", "uag": "uag", "gateway": "uag", "vcenter": "vcenter", "virtualcenter": "vcenter"}


def _kind(k):
    k = str(k or "").strip().lower()
    return KIND.get(k, k)


def _keys(v):
    v = str(v or "").strip().rstrip(".").lower()
    if not v:
        return []
    for p in ("https://", "http://"):
        if v.startswith(p):
            v = v[len(p):]
    v = v.split("/")[0].split(":")[0]
    return [v, v.split(".")[0]] if "." in v and not v.replace(".", "").isdigit() else [v]


class PodIndex:
    def __init__(self):
        self.poll, self.onboarded, self.by_host = {}, {}, {}

    def get(self, kind, name):
        k = _kind(kind)
        for tier in (self.poll, self.onboarded, self.by_host):
            for v in _keys(name):
                p = tier.get((k, v))
                if p:
                    return p
        return None


def build(components=None, snapshot=None):
    """components: MonitoredComponentStore-like (list(), optional federation_pods()); snapshot: has pods() with infra sections."""
    idx = PodIndex()
    rows, fed, pods = [], [], []
    try:
        rows = components.list() if components is not None else []
    except Exception:  # noqa: BLE001
        rows = []
    try:
        fed = components.federation_pods() if components is not None and hasattr(components, "federation_pods") else []
    except Exception:  # noqa: BLE001
        fed = []
    try:
        pods = snapshot.pods() if snapshot is not None else []
    except Exception:  # noqa: BLE001
        pods = []
    # 1) poll: federation (each CS's own pod), then the single pod whose infra lists the server, then podFound
    for p in fed:
        for cs in p.get("connectionServers") or []:
            for v in _keys(cs.get("name")) + _keys(cs.get("address")):
                idx.poll.setdefault(("cs", v), p.get("name"))
    from .infra import K_CS, K_GW, K_VC
    seen = defaultdict(set)
    for p in pods:
        for sec in (p.get("infra") or {}).get("sections") or []:
            k = {K_CS: "cs", K_VC: "vcenter", K_GW: "uag"}.get(sec.get("kind"))
            if not k:
                continue
            for r in sec.get("rows") or []:
                local = r.get("pod") or r.get("podName")
                for v in _keys(r.get("name")) + _keys(r.get("id")):
                    if local:
                        idx.poll.setdefault((k, v), local)
                    if p.get("podName"):
                        seen[(k, v)].add(p.get("podName"))
    for key, names in seen.items():
        if len(names) == 1:
            idx.poll.setdefault(key, next(iter(names)))
    for r in rows:
        k = _kind(r.get("kind"))
        if r.get("podFound"):
            for v in _keys(r.get("name")) + _keys(r.get("host")):
                idx.poll.setdefault((k, v), r["podFound"])
    # 2) onboarded pod by name, 3) by host
    for r in rows:
        k, pod = _kind(r.get("kind")), r.get("pod") or r.get("podFound")
        if not pod:
            continue
        for v in _keys(r.get("name")):
            idx.onboarded.setdefault((k, v), pod)
        for v in _keys(r.get("host")) + _keys(r.get("url")):
            idx.by_host.setdefault((k, v), pod)
    return idx
