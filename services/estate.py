"""The estate: everything collectors have found in an organization, what is wrong with it, and who is fixing it.

Findings are worked out when someone looks (core/cryptorules.py), never stored, so they always follow the newest rules
and today's date."""

import datetime
import json
import logging
import uuid

from fastapi import Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field

from api import app, audit, db_cursor, limiter, require, system_cursor
from core import brand, cryptorules, standards
from core.rbac import Perm, can
from services.accounts import not_demo

logger = logging.getLogger("quantumguard")
RULES, WEIGHT = cryptorules.RULES, cryptorules.WEIGHT


def load(cur, org_id: str, gone: bool = False) -> list[dict]:
    cur.execute(f"""SELECT i.id, i.source, i.kind, i.place, i.key, i.port, i.data, i.first_seen, i.last_seen, i.gone_at, i.alerted, c.name AS collector FROM crypto_items i JOIN collectors c ON c.id = i.collector_id
                    WHERE i.org_id = %s AND i.gone_at IS {'NOT NULL' if gone else 'NULL'} ORDER BY i.id LIMIT 50000""", (org_id,))
    items = [dict(r) for r in cur.fetchall()]
    for item in items:
        item["findings"] = cryptorules.findings(item)
    return items


def name_of(item: dict) -> str:
    d, kind = item["data"], item["kind"]
    if kind in ("tls", "ssh", "port"):
        return f"{item['place']}:{item['port']}"
    return str({"certificate": str(d.get("subject") or "").removeprefix("CN=") or (d.get("names") or [""])[0] or d.get("sha256", "")[:16], "library": f"{d.get('name')} {d.get('version')}", "setting": d.get("name"), "key_file": d.get("path"), "ssh_key": d.get("path"),
                "cloud_key": d.get("id"), "cloud_certificate": d.get("name") or d.get("id"), "cloud_tls": d.get("name")}.get(kind) or item["key"])


def groups(items: list[dict], tasks: dict) -> list[dict]:
    """One entry per rule: the unit of work. `places` says where."""
    found: dict[str, list] = {}
    for item in items:
        for f in item["findings"]:
            found.setdefault(f["rule"], []).append((item, f))
    out = []
    for rule in {*found, *tasks}:
        if rule not in RULES:
            continue
        severity, when, title, meaning, fix, group = RULES[rule]
        places, task = found.get(rule, []), tasks.get(rule)
        most = max(len(places), task["most"] if task else 0)
        out.append({"rule": rule, "severity": severity, "when": when, "title": title, "meaning": meaning, "fix": fix, "count": len(places), "most": most, "standards": standards.of(group),
                    "places": [{"id": i["id"], "name": name_of(i), "place": i["place"], "detail": f["detail"]} for i, f in places[:50]],
                    "task": {k: task[k] for k in ("status", "owner_email", "owner_name", "due_on", "note", "accept_reason", "accept_until", "accepted_name", "ticket_url")} if task else None})
    return sorted(out, key=lambda g: (not g["count"], g["when"] != "now", WEIGHT[g["severity"]], -g["count"]))


def load_tasks(cur, org_id: str) -> dict:
    cur.execute("SELECT t.*, u.email AS owner_email, u.name AS owner_name FROM estate_tasks t LEFT JOIN users u ON u.id = t.owner_id WHERE t.org_id = %s", (org_id,))
    return {r["rule"]: dict(r) for r in cur.fetchall()}


def certificates(items: list[dict]) -> list[dict]:
    """One line per certificate, however many places use it. Soonest end first."""
    out: dict[str, dict] = {}
    for i in items:
        if i["kind"] not in ("certificate", "cloud_certificate") or i["data"].get("ca"):
            continue
        d, key = i["data"], i["data"].get("sha256") or i["key"]
        ends = cryptorules._date(d.get("not_after"))
        entry = out.setdefault(key, {"id": i["id"], "name": name_of(i), "names": d.get("names", []), "issuer": d.get("issuer", ""), "key": f"{d.get('key', '')} {d.get('bits') or ''}".strip(), "signature": d.get("signature", ""), "not_after": ends, "self_signed": bool(d.get("self_signed")),
                                     "days": (ends - datetime.datetime.now(datetime.timezone.utc)).days if ends else None, "places": [], "findings": i["findings"]})
        entry["places"].append(d.get("where") if i["source"] == "network" else f"{i['place']}: {d.get('where') or d.get('region', '')}")
    return sorted(out.values(), key=lambda c: (c["days"] is None, c["days"] if c["days"] is not None else 0))


def figures(items: list[dict]) -> dict:
    kinds = {}
    for i in items:
        kinds[i["kind"]] = kinds.get(i["kind"], 0) + 1
    severity = {s: 0 for s in WEIGHT}
    for i in items:
        for f in i["findings"]:
            severity[f["severity"]] += 1
    certs = certificates(items)
    return {"kinds": kinds, "severity": severity, "hosts": len({i["place"] for i in items if i["source"] in ("network", "computer")}), "places": len({i["place"] for i in items}), "items": len(items),
            "now": sum(f["when"] == "now" for i in items for f in i["findings"]), "quantum": sum(f["when"] == "quantum" for i in items for f in i["findings"]),
            "certificates": len(certs), "expired": sum(c["days"] is not None and c["days"] < 0 for c in certs), "soon": sum(c["days"] is not None and 0 <= c["days"] <= 30 for c in certs)}


@app.get("/estate", tags=["Estate"])
def overview(ctx: dict = Depends(require(Perm.SCAN_READ))):
    org_id = ctx["org"]["id"]
    with db_cursor() as cur:
        items, tasks = load(cur, org_id), load_tasks(cur, org_id)
        cur.execute("SELECT day, data FROM estate_days WHERE org_id = %s AND day > NOW() - INTERVAL '1 year' ORDER BY day", (org_id,))
        days = [{"day": r["day"], **r["data"]} for r in cur.fetchall()]
        cur.execute("SELECT COUNT(*) FILTER (WHERE status = 'active') AS active, COUNT(*) FILTER (WHERE status = 'active' AND last_seen > NOW() - INTERVAL '5 minutes') AS online FROM collectors WHERE org_id = %s", (org_id,))
        collectors = dict(cur.fetchone())
        cur.execute("SELECT MAX(ended_at) AS at FROM collector_runs WHERE org_id = %s AND status = 'done'", (org_id,))
        last = cur.fetchone()["at"]
        cur.execute("SELECT COUNT(*) AS n FROM collector_runs r WHERE org_id = %s AND status IN ('failed', 'stopped') AND started_at > COALESCE((SELECT MAX(ended_at) FROM collector_runs d WHERE d.scan_id = r.scan_id AND d.status = 'done'), 'epoch')", (org_id,))
        broken = cur.fetchone()["n"]
    work = groups(items, tasks)
    planned = [g for g in work if g["task"]]
    most, left = sum(g["most"] for g in planned), sum(g["count"] for g in planned)
    return {"figures": figures(items), "readiness": cryptorules.readiness(items), "work": work, "days": days, "collectors": collectors, "last_scan": last, "unfinished_scans": broken,
            "progress": {"tasks": len(planned), "most": most, "left": left, "overdue": sum(bool(g["count"] and g["task"]["status"] != "accepted" and g["task"]["due_on"] and g["task"]["due_on"] < datetime.date.today()) for g in planned)}}


@app.get("/estate/items", tags=["Estate"])
def list_items(kind: str = Query("", max_length=20), rule: str = Query("", max_length=40), search: str = Query("", max_length=100), severity: str = Query("", pattern="^(|CRITICAL|HIGH|MEDIUM|LOW)$"), gone: bool = False,
               offset: int = Query(0, ge=0), limit: int = Query(100, ge=1, le=5000), ctx: dict = Depends(require(Perm.SCAN_READ))):
    with db_cursor() as cur:
        items = load(cur, ctx["org"]["id"], gone)
    text = search.strip().lower()
    kept = [i for i in items if (not kind or i["kind"] == kind) and (not rule or any(f["rule"] == rule for f in i["findings"])) and (not severity or any(f["severity"] == severity for f in i["findings"]))
            and (not text or text in f"{name_of(i)} {i['place']} {json.dumps(i['data'])}".lower())]
    kept.sort(key=lambda i: (min([WEIGHT[f["severity"]] for f in i["findings"]], default=9), i["place"], i["id"]))
    counts = {}
    for i in items:
        counts[i["kind"]] = counts.get(i["kind"], 0) + 1
    return {"items": [{**{k: i[k] for k in ("id", "kind", "place", "source", "data", "findings", "first_seen", "last_seen", "gone_at", "collector")}, "name": name_of(i)} for i in kept[offset:offset + limit]], "total": len(kept), "kinds": counts}


@app.get("/estate/certificates", tags=["Estate"])
def list_certificates(ctx: dict = Depends(require(Perm.SCAN_READ))):
    with db_cursor() as cur:
        return {"certificates": certificates(load(cur, ctx["org"]["id"]))}


class Work(BaseModel):
    status: str | None = Field(None, pattern="^(open|in_progress|accepted)$")
    owner_email: str | None = Field(None, max_length=254)
    due_on: datetime.date | None = None
    clear_due: bool = False
    note: str | None = Field(None, max_length=2000)
    accept_reason: str | None = Field(None, max_length=1000)
    accept_until: datetime.date | None = None


@app.patch("/estate/work/{rule}", tags=["Estate"])
@limiter.limit("300/hour")
def change_work(request: Request, rule: str, body: Work, ctx: dict = Depends(require(Perm.SCAN_RUN))):
    """Plan the repair of one kind of finding. It counts as finished only when a scan no longer finds it."""
    not_demo(ctx["user"])
    if rule not in RULES:
        raise HTTPException(status_code=404, detail="There is no such finding.")
    org_id = ctx["org"]["id"]
    if body.status == "accepted":
        if not can(ctx["role"], Perm.RISK_ACCEPT):
            raise HTTPException(status_code=403, detail="Only the owner and admins can accept a risk.")
        today = datetime.date.today()
        if not (body.accept_reason or "").strip() or not body.accept_until or not today < body.accept_until <= today + datetime.timedelta(days=366):
            raise HTTPException(status_code=400, detail="Accepting a risk needs a reason and a review date within one year.")
    with db_cursor() as cur:
        count = sum(any(f["rule"] == rule for f in i["findings"]) for i in load(cur, org_id))
        cur.execute("INSERT INTO estate_tasks (org_id, rule, most) VALUES (%s, %s, %s) ON CONFLICT (org_id, rule) DO UPDATE SET most = GREATEST(estate_tasks.most, EXCLUDED.most)", (org_id, rule, count))
        change, args = ["updated_at = NOW()"], []
        if body.status:
            change += ["status = %s", "accept_reason = %s", "accept_until = %s", "accepted_name = %s"]
            taken = body.status == "accepted"
            args += [body.status, body.accept_reason.strip() if taken else "", body.accept_until if taken else None, (ctx["user"].get("name") or ctx["user"]["email"]) if taken else ""]
        if body.owner_email is not None:
            owner = None
            if body.owner_email:
                cur.execute("SELECT user_id FROM org_members WHERE org_id = %s AND user_email = %s UNION SELECT u.id FROM users u JOIN organizations o ON o.owner_id = u.id WHERE o.id = %s AND u.email = %s", (org_id, body.owner_email, org_id, body.owner_email))
                row = cur.fetchone()
                if not row:
                    raise HTTPException(status_code=400, detail="That person is not in your organization.")
                owner = row["user_id"]
            change.append("owner_id = %s")
            args.append(owner)
        if body.due_on or body.clear_due:
            change.append("due_on = %s")
            args.append(None if body.clear_due else body.due_on)
        if body.note is not None:
            change.append("note = %s")
            args.append(body.note)
        cur.execute(f"UPDATE estate_tasks SET {', '.join(change)} WHERE org_id = %s AND rule = %s", (*args, org_id, rule))
    if body.status == "accepted":
        audit(request, "risk.accept", ctx["user"], org_id, f"estate:{rule} until {body.accept_until}")
    return {"message": "Saved."}


@app.delete("/estate/work/{rule}", tags=["Estate"])
def remove_work(request: Request, rule: str, ctx: dict = Depends(require(Perm.SCAN_RUN))):
    not_demo(ctx["user"])
    with db_cursor() as cur:
        cur.execute("DELETE FROM estate_tasks WHERE org_id = %s AND rule = %s", (ctx["org"]["id"], rule))
        if not cur.rowcount:
            raise HTTPException(status_code=404, detail="This is not in the plan.")
    return {"message": "Removed from the plan."}


@app.get("/estate/evidence", tags=["Estate"])
def evidence(ctx: dict = Depends(require(Perm.SCAN_READ))):
    """What the scans can contribute to each requirement. It never says that a requirement is met."""
    org_id = ctx["org"]["id"]
    with db_cursor() as cur:
        items, tasks = load(cur, org_id), load_tasks(cur, org_id)
        cur.execute("""SELECT s.kind, s.networks, s.provider, s.every, s.authorized_name, r.started_at, r.ended_at, r.status, r.found, c.name AS collector FROM collector_runs r JOIN collector_scans s ON s.id = r.scan_id JOIN collectors c ON c.id = r.collector_id
                       WHERE r.org_id = %s ORDER BY r.started_at DESC LIMIT 200""", (org_id,))
        runs = [dict(r) for r in cur.fetchall()]
    work, kinds = groups(items, tasks), figures(items)["kinds"]
    out = []
    for ref, (name, about) in standards.NAMES.items():
        related = [r for r, v in RULES.items() if ref in standards.GROUPS[v[5]]]
        found = [g for g in work if g["rule"] in related and g["count"]]
        inventory = ref in standards.INVENTORY
        out.append({"id": ref, "name": name, "about": about, "inventory": inventory, "checks": [{"rule": r, "title": RULES[r][2]} for r in related],
                    "findings": [{"rule": g["rule"], "title": g["title"], "severity": g["severity"], "count": g["count"], "planned": bool(g["task"])} for g in found], "open": sum(g["count"] for g in found)})
    return {"standards": out, "runs": runs, "kinds": kinds, "made_at": datetime.datetime.now(datetime.timezone.utc), "organization": ctx["org"]["name"]}


@app.get("/estate/cbom", tags=["Estate"])
def estate_cbom(ctx: dict = Depends(require(Perm.SCAN_READ))):
    with db_cursor() as cur:
        items = load(cur, ctx["org"]["id"])
    return cbom(items, ctx["org"]["name"])


def cbom(items: list[dict], name: str) -> dict:
    """CycloneDX 1.6. Same format as the one for source code, so tools can join both."""
    prop = lambda k, v: {"name": f"quantumguard:{k}", "value": str(v)}  # noqa: E731
    components, ids, issues, seen = [], {}, [], {}
    for i in items:
        d, kind, ref = i["data"], i["kind"], f"item-{i['id']}"
        place = {"evidence": {"occurrences": [{"location": f"{i['place']} {d.get('where') or d.get('path') or i['port'] or ''}".strip()}]}, "properties": [prop("collector", i["collector"]), prop("last-seen", i["last_seen"].isoformat())]}
        if kind in ("certificate", "cloud_certificate"):
            mark = d.get("sha256") or i["key"]
            if mark in seen:
                seen[mark]["evidence"]["occurrences"] += place["evidence"]["occurrences"]
                ids[i["id"]] = seen[mark]["bom-ref"]
                continue
            details = {"certificateFormat": "X.509", **{a: d[b] for a, b in (("subjectName", "subject"), ("issuerName", "issuer"), ("notValidBefore", "not_before"), ("notValidAfter", "not_after")) if d.get(b) and (b[:3] != "not" or cryptorules._date(d[b]))}}
            part = seen[mark] = {"type": "cryptographic-asset", "bom-ref": ref, "name": name_of(i), "cryptoProperties": {"assetType": "certificate", "certificateProperties": details}, **place}
            part["properties"] += [prop("key", f"{d.get('key', '')} {d.get('bits') or ''}".strip()), prop("signature", d.get("signature", ""))]
        elif kind in ("tls", "ssh"):
            version = {"version": d["versions"][0].split()[-1]} if kind == "tls" and d.get("versions") else {}
            part = {"type": "cryptographic-asset", "bom-ref": ref, "name": f"{kind.upper()} at {name_of(i)}", "cryptoProperties": {"assetType": "protocol", "protocolProperties": {"type": kind, **version}}, **place}
            part["properties"] += [prop(k.replace("_", "-"), ", ".join(v) if isinstance(v, list) else v) for k, v in d.items() if v and not isinstance(v, dict) and k in ("versions", "weak", "post_quantum", "group", "key_exchange", "host_keys", "ciphers", "macs", "software")]
        elif kind in ("cloud_key", "ssh_key", "key_file"):
            part = {"type": "cryptographic-asset", "bom-ref": ref, "name": name_of(i), "cryptoProperties": {"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": {"type": "public-key" if kind == "ssh_key" else "private-key" if kind == "key_file" else "key"}}, **place}
            part["properties"].append(prop("key", d.get("spec") or f"{d.get('type')} {d.get('bits') or ''}".strip()))
        elif kind == "library":
            part = {"type": "library", "bom-ref": ref, "name": d["name"], "version": d["version"], **place}
        else:
            continue
        ids[i["id"]] = ref
        components.append(part)
    for i in items:
        for f in i["findings"]:
            if i["id"] in ids:
                issues.append({"bom-ref": f"finding-{len(issues) + 1}", "id": f["rule"], "source": {"name": "QuantumGuard", "url": brand.SITE}, "ratings": [{"severity": f["severity"].lower(), "method": "other"}],
                               "description": RULES[f["rule"]][3], "recommendation": RULES[f["rule"]][4], "affects": [{"ref": ids[i["id"]]}]})
    return {"$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json", "bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
            "metadata": {"timestamp": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "tools": {"components": [{"type": "application", "name": "QuantumGuard", "version": "4.0.0", "supplier": {"name": brand.COMPANY}}]},
                         "component": {"type": "application", "name": name, "bom-ref": "organization"}}, "components": components, "vulnerabilities": issues}


def after_scan(org_id: str) -> None:
    """After each scan: remember the day for the trend, and tell people and connected tools about new serious findings."""
    from services import integrations
    with system_cursor() as cur:
        items = load(cur, org_id)
        now = figures(items)
        cur.execute("INSERT INTO estate_days (org_id, day, data) VALUES (%s, CURRENT_DATE, %s) ON CONFLICT (org_id, day) DO UPDATE SET data = EXCLUDED.data",
                    (org_id, json.dumps({"score": cryptorules.readiness(items)["score"], "now": now["now"], "quantum": now["quantum"], "items": now["items"]})))
        fresh = []
        for item in items:
            new = [f for f in item["findings"] if f["rule"] not in item["alerted"]]
            if set(item["alerted"]) != {f["rule"] for f in item["findings"]}:       # a finding that went away may alert again
                cur.execute("UPDATE crypto_items SET alerted = %s WHERE id = %s", ([f["rule"] for f in item["findings"]], item["id"]))
            fresh += [(item, f) for f in new]
        serious = [(i, f) for i, f in fresh if f["severity"] in ("CRITICAL", "HIGH")]
        if serious:
            titles = {}
            for _, f in serious:
                titles[f["title"]] = titles.get(f["title"], 0) + 1
            cur.execute("INSERT INTO notifications (org_id, kind, title, body, link) VALUES (%s, 'estate', %s, %s, '/app/estate')", (org_id, f"{len(serious)} new serious finding{'s' if len(serious) > 1 else ''} in your network", ". ".join(f"{t}: {n}" for t, n in list(titles.items())[:5])))
        integrations.queue(cur, org_id, fresh)
    integrations.deliver()


def tidy() -> None:
    """Certificates come closer to their end without any scan, so look again once a day."""
    with system_cursor() as cur:
        cur.execute("SELECT DISTINCT org_id FROM crypto_items i WHERE gone_at IS NULL AND NOT EXISTS (SELECT 1 FROM estate_days d WHERE d.org_id = i.org_id AND d.day = CURRENT_DATE)")
        orgs = [r["org_id"] for r in cur.fetchall()]
    for org_id in orgs:
        after_scan(org_id)
