from __future__ import annotations

from collections import deque
from typing import Any


def compute_attack_graph_metrics(artifacts: list[Any]) -> dict[str, Any]:
    """Compute entity graph degree/betweenness centrality and multi-hop lateral movement chains."""
    nodes: dict[str, dict[str, Any]] = {}
    dir_adj: dict[str, set[str]] = {}
    undir_adj: dict[str, set[str]] = {}
    edge_labels: dict[tuple[str, str], str] = {}

    def _add_node(nid: str, label: str, group: str) -> None:
        if nid not in nodes:
            nodes[nid] = {"id": nid, "label": label, "group": group}
            dir_adj.setdefault(nid, set())
            undir_adj.setdefault(nid, set())

    def _add_edge(src: str, dst: str, rel: str) -> None:
        if src == dst or src not in nodes or dst not in nodes:
            return
        dir_adj[src].add(dst)
        undir_adj[src].add(dst)
        undir_adj[dst].add(src)
        edge_labels.setdefault((src, dst), rel)

    for raw in artifacts or []:
        if hasattr(raw, "model_dump"):
            a = raw.model_dump()
        elif isinstance(raw, dict):
            a = raw
        else:
            continue

        host = str(a.get("host") or "").strip()
        user = str(a.get("user") or "").strip()
        ioc = str(a.get("ioc_detected") or "").strip()
        stype = str(a.get("source_type") or "EVENT").strip()

        valid_host = bool(host and host not in ("UNKNOWN", "SCAN"))
        valid_user = bool(user and user not in ("UNKNOWN", "SYSTEM", "NETWORK"))

        if valid_host:
            _add_node(f"host:{host}", host, "Host")
        if valid_user:
            _add_node(f"user:{user}", user, "User")
            if valid_host:
                _add_edge(f"host:{host}", f"user:{user}", "Session")
        if ioc:
            ioc_id = f"ioc:{ioc}"
            _add_node(ioc_id, ioc, "IOC")
            if valid_user:
                _add_edge(f"user:{user}", ioc_id, stype)
            elif valid_host:
                _add_edge(f"host:{host}", ioc_id, stype)
            else:
                _add_node("scan:global", "Global Scan", "Scan")
                _add_edge("scan:global", ioc_id, stype)

    node_ids = list(nodes.keys())
    n_cnt = len(node_ids)
    if n_cnt == 0:
        return {"node_count": 0, "edge_count": 0, "top_pivots": [], "attack_chains": []}

    # Brandes exact unweighted shortest-path betweenness centrality
    betweenness: dict[str, float] = {v: 0.0 for v in node_ids}
    for s in node_ids:
        stack: list[str] = []
        pred: dict[str, list[str]] = {w: [] for w in node_ids}
        sigma: dict[str, float] = {w: 0.0 for w in node_ids}
        dist: dict[str, int] = {w: -1 for w in node_ids}
        sigma[s] = 1.0
        dist[s] = 0
        q: deque[str] = deque([s])
        while q:
            v = q.popleft()
            stack.append(v)
            for w in sorted(undir_adj.get(v, set())):
                if dist[w] < 0:
                    q.append(w)
                    dist[w] = dist[v] + 1
                if dist[w] == dist[v] + 1:
                    sigma[w] += sigma[v]
                    pred[w].append(v)
        delta: dict[str, float] = {w: 0.0 for w in node_ids}
        while stack:
            w = stack.pop()
            for v in pred[w]:
                if sigma[w] > 0:
                    delta[v] += (sigma[v] / sigma[w]) * (1.0 + delta[w])
            if w != s:
                betweenness[w] += delta[w]

    norm_factor = max(1.0, (n_cnt - 1) * (n_cnt - 2))
    pivot_rows: list[dict[str, Any]] = []
    for nid, info in nodes.items():
        deg = len(undir_adj.get(nid, set()))
        btw = round(betweenness[nid] / norm_factor, 4) if n_cnt > 2 else 0.0
        pivot_rows.append({
            "id": nid,
            "label": info["label"],
            "group": info["group"],
            "degree": deg,
            "betweenness": btw,
        })
    pivot_rows.sort(key=lambda r: (-r["betweenness"], -r["degree"], r["label"]))

    # Multi-hop chains: Host -> User -> IOC AND Cross-Host shared User/IOC lateral chains
    chains: list[dict[str, Any]] = []
    seen_chains: set[tuple[str, ...]] = set()

    for nid in sorted(node_ids):
        if not nid.startswith("host:"):
            continue
        for mid in sorted(dir_adj.get(nid, set())):
            for leaf in sorted(dir_adj.get(mid, set())):
                if leaf == nid:
                    continue
                tup = (nid, mid, leaf)
                if tup not in seen_chains:
                    seen_chains.add(tup)
                    chains.append({
                        "hops": [nodes[nid]["label"], nodes[mid]["label"], nodes[leaf]["label"]],
                        "node_ids": list(tup),
                        "relations": [edge_labels.get((nid, mid), "rel"), edge_labels.get((mid, leaf), "rel")],
                        "kind": "Host->User->IOC" if mid.startswith("user:") else "Multi-Hop",
                    })
                # Lateral pivot to a second host sharing the same middle/leaf indicator
                for peer in sorted(undir_adj.get(leaf, set())):
                    if peer != nid and peer.startswith("host:"):
                        ltup = (nid, mid, leaf, peer)
                        if ltup not in seen_chains:
                            seen_chains.add(ltup)
                            chains.append({
                                "hops": [nodes[nid]["label"], nodes[mid]["label"], nodes[leaf]["label"], nodes[peer]["label"]],
                                "node_ids": list(ltup),
                                "relations": [edge_labels.get((nid, mid), "rel"), edge_labels.get((mid, leaf), "rel"), "Shared IOC"],
                                "kind": "Cross-Host Pivot",
                            })

    # Also detect direct 2-host lateral pivot sharing an IOC/User directly (Host A -> X <- Host B)
    for bridge in sorted(node_ids):
        if bridge.startswith("host:"):
            continue
        hosts_linked = sorted(h for h in undir_adj.get(bridge, set()) if h.startswith("host:"))
        if len(hosts_linked) >= 2:
            for i in range(min(len(hosts_linked), 4)):
                for j in range(i + 1, min(len(hosts_linked), 5)):
                    h1, h2 = hosts_linked[i], hosts_linked[j]
                    tup = (h1, bridge, h2)
                    if tup not in seen_chains:
                        seen_chains.add(tup)
                        chains.append({
                            "hops": [nodes[h1]["label"], nodes[bridge]["label"], nodes[h2]["label"]],
                            "node_ids": list(tup),
                            "relations": [edge_labels.get((h1, bridge), "linked"), edge_labels.get((h2, bridge), "linked")],
                            "kind": "Lateral Pivot",
                        })

    chains.sort(key=lambda c: (-len(c["hops"]), c["kind"], str(c["hops"])))
    return {
        "node_count": n_cnt,
        "edge_count": len(edge_labels),
        "top_pivots": pivot_rows[:6],
        "attack_chains": chains[:10],
    }
