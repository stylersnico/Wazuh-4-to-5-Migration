#!/usr/bin/env python3
"""Hand-made Wazuh 5.0 content (decoders, rules, silencers) kept in one Python
file and pushed through the content manager API of the indexer.

For what the migration tool could not convert (decoders with a stock parent,
rules whose stock parent is gone), the 4.x level 0 silencers and the 4.x
rules 5.0 has no counterpart for. Extracted from the script used on the
reference migration; see content.example.py for a definitions file.

Usage (as root, on the Wazuh 5.0 server):
  wazuh5content.py --defs FILE create         create or update in the draft space
  wazuh5content.py --defs FILE logtest [SPACE] run the samples (default space: draft)
  wazuh5content.py --defs FILE promote SPACE  promote draft -> test, or test -> custom
  wazuh5content.py --defs FILE detectors      one Security Analytics detector per integration
  wazuh5content.py --defs FILE filters        the single post-filter (standard space: live at once)
  wazuh5content.py --defs FILE status         print the state file

Content flow: create (draft) -> logtest -> promote draft -> promote test ->
detectors. Only what this tool created (its state file) is promoted.

Authentication: the indexer admin user, password read from
/etc/wazuh-indexer/export/credentials.env (written by the 5.0 installer).
"""
import argparse, base64, importlib.util, json, os, ssl, sys, urllib.error, urllib.request

BASE = os.environ.get("WAZUH5_INDEXER", "https://127.0.0.1:9200")
CM = "/_plugins/_content_manager"
CREDS = os.environ.get("WAZUH5_CREDENTIALS", "/etc/wazuh-indexer/export/credentials.env")
CA = os.environ.get("WAZUH5_CA", "/etc/wazuh-indexer/export/ca.pem")

# Set by the definitions file (see content.example.py)
AUTHOR = "manual (Wazuh 4.x migration)"
STATE = "/root/wazuh5-content/state.json"


# --- helpers for definitions files ------------------------------------------
def rx(pattern):
    """A regex as a quoted engine helper argument: backslashes doubled."""
    assert "'" not in pattern
    return "'%s'" % pattern.replace("\\", "\\\\")


def rm(field, pattern):
    """regex_match on a field, for filter checks; the pattern written as a plain regex."""
    return 'regex_match($%s, "%s")' % (field, pattern.replace("\\", "\\\\").replace('"', '\\"'))


def tag(t):
    """Normalize map value that adds a tag (conditions go from decoders to rules as tags)."""
    return "array_append_unique('%s')" % t


def meta(title, desc):
    return {"author": AUTHOR, "description": desc, "documentation": "", "references": [], "title": title}


def rule(product, rid, level, title, detection, groups=(), src=None, first=None, note=""):
    """A rule document. product = the integration title (logsource.product).
    rid: the 4.x rule id it replaces, kept as tag wazuh4.rule.<rid> (mails,
    dashboards and monitors find it by that tag). level: informational, low,
    medium, high or critical. Titles must be unique in a space (409 otherwise).
    first: a tag put before wazuh4.rule.<rid>, for a second rule of the same
    4.x id (the first tag is the rule's key in the state file)."""
    if src is None:
        m = meta("%s (rule %s)" % (title, rid), "Rule %s, by hand for Wazuh 5.0.%s" % (rid, note))
    else:
        m = meta("%s (4.x rule %s)" % (title, rid), "Wazuh 4.x rule %s (%s), rebuilt by hand.%s" % (rid, src, note))
    return {
        "detection": detection,
        "enabled": True,
        "level": level,
        "logsource": {"product": product},
        "metadata": m,
        "status": "experimental",
        "tags": ([first] if first else []) + ["wazuh4.rule.%s" % rid] + ["wazuh4.group.%s" % g for g in groups],
    }


# --- API --------------------------------------------------------------------
_AUTH = None


def auth():
    global _AUTH
    if _AUTH is None:
        pw = None
        with open(CREDS) as f:
            for line in f:
                if line.startswith("WAZUH_INDEXER_ADMIN_PASSWORD="):
                    pw = line.split("=", 1)[1].strip().strip("'\"")
        if not pw:
            sys.exit("no WAZUH_INDEXER_ADMIN_PASSWORD in %s" % CREDS)
        _AUTH = "Basic " + base64.b64encode(("admin:%s" % pw).encode()).decode()
    return _AUTH


def call(method, path, body=None):
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(BASE + path, data=data, method=method)
    req.add_header("Authorization", auth())
    req.add_header("Content-Type", "application/json")
    ctx = ssl.create_default_context(cafile=CA)
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=300) as r:
            raw = r.read()
            return r.status, (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, {"raw": raw.decode(errors="replace")[:2000]}


def must(status, body, what):
    if status >= 300:
        print("FAILED %s: %s %s" % (what, status, json.dumps(body)[:1500]))
        sys.exit(1)
    return body


def load_state():
    try:
        with open(STATE) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {"integrations": {}, "decoders": {}, "rules": {}}


def save_state(st):
    os.makedirs(os.path.dirname(STATE), mode=0o700, exist_ok=True)
    tmp = STATE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(st, f, indent=1)
    os.replace(tmp, STATE)


# --- commands ---------------------------------------------------------------
def create(d):
    st = load_state()
    for integ in d.INTEGRATIONS:
        title = integ["title"]
        res = {"category": integ["category"], "enabled": True, "metadata": meta(title, integ["description"])}
        iid = st["integrations"].get(title)
        if not iid:
            body = must(*call("POST", CM + "/integrations", {"resource": res}), "create integration " + title)
            iid = body.get("message")
            st["integrations"][title] = iid
            save_state(st)
            print("integration", title, iid)
        for dec in integ.get("decoders", []):
            did = st["decoders"].get(dec["name"])
            if did:
                must(*call("PUT", CM + "/decoders/" + did, {"resource": dec}), "update decoder " + dec["name"])
                print("decoder updated", dec["name"])
            else:
                body = must(*call("POST", CM + "/decoders", {"integration": iid, "resource": dec}), "create decoder " + dec["name"])
                st["decoders"][dec["name"]] = body.get("message")
                save_state(st)
                print("decoder", dec["name"], body.get("message"))
        for r in integ.get("rules", []):
            key = r["tags"][0]
            rid = st["rules"].get(key)
            if rid:
                must(*call("PUT", CM + "/rules/" + rid, {"resource": r}), "update rule " + key)
                print("rule updated", key)
            else:
                body = must(*call("POST", CM + "/rules", {"integration": iid, "resource": r}), "create rule " + key)
                st["rules"][key] = body.get("message")
                save_state(st)
                print("rule", key, body.get("message"))


def logtest(d, space):
    for sample in d.SAMPLES:
        loc, ev = sample[0], sample[1]
        queue = sample[2] if len(sample) > 2 else 1     # 1 = log file; Windows event channel: 102
        s, b = call("POST", CM + "/logtest/normalization",
                    {"space": space, "queue": queue, "location": loc, "event": ev, "trace_level": "ALL"})
        m = b.get("message") if isinstance(b, dict) else None
        if not isinstance(m, dict):
            print(s, json.dumps(b)[:600])
            continue
        o = m.get("output") or {}
        w = (o.get("wazuh") or {}).get("integration") or {}
        print("--", ev[:100])
        print("   integration=%s decoder tags=%s event.action=%s" % (
            w.get("name"), o.get("tags"), (o.get("event") or {}).get("action")))
        for t in m.get("asset_traces") or []:
            a = t.get("asset", "")
            if a.startswith("filter/"):
                print("   %s: %s" % (a, "kept" if t.get("success") else "DISCARDED"))
            elif not t.get("success") and any(a == x["name"] for i in d.INTEGRATIONS for x in i.get("decoders", [])):
                print("   trace", json.dumps(t)[:400])


def own_ids(st):
    return set(st["integrations"].values()) | set(st["decoders"].values()) | set(st["rules"].values())


def promote(src):
    st = load_state()
    ids = own_ids(st)
    s, ch = call("GET", CM + "/promote?space=" + src)
    must(s, ch, "promote preview " + src)
    changes = ch.get("changes") or ch
    sel, foreign = {}, []
    for k, ops in changes.items():
        if not isinstance(ops, list):
            continue
        if k == "policy":
            sel[k] = ops
            continue
        sel[k] = [o for o in ops if o.get("id") in ids]
        foreign += ["%s:%s:%s" % (k, o.get("operation"), o.get("id")) for o in ops if o.get("id") not in ids]
    print("promote %s: %s" % (src, {k: len(v) for k, v in sel.items()}))
    if foreign:
        print("NOT promoted (not created by this tool):", foreign[:20])
    s, b = call("POST", CM + "/promote", {"space": src, "changes": sel})
    print(s, json.dumps(b)[:800])


def detectors(d):
    """One detector per integration, on its events index, every minute.
    OpenSearch allows 10 detectors by default (plugins.security_analytics.max_detectors)."""
    st = load_state()
    for integ in d.INTEGRATIONS:
        title, cat = integ["title"], integ["category"]
        if not integ.get("rules"):
            continue
        name = title + "-1"
        q = {"size": 10, "query": {"nested": {"path": "detector", "query": {"match_phrase": {"detector.name": name}}}}}
        s, b = call("POST", "/_plugins/_security_analytics/detectors/_search", q)
        found = [h for h in (b.get("hits") or {}).get("hits") or []
                 if ((h.get("_source") or {}).get("detector") or h.get("_source") or {}).get("name") == name]
        rids = [st["rules"][r["tags"][0]] for r in integ["rules"]]
        body = {"type": "detector", "detector_type": title, "name": name, "enabled": True,
                "schedule": {"period": {"interval": 1, "unit": "MINUTES"}},
                "inputs": [{"detector_input": {"description": "Hand-made content (Wazuh 4.x migration)",
                                               "indices": ["wazuh-events-v5-%s" % cat],
                                               "custom_rules": [{"id": r} for r in rids], "pre_packaged_rules": []}}],
                "triggers": []}
        if found:
            s, b = call("PUT", "/_plugins/_security_analytics/detectors/" + found[0]["_id"], body)
        else:
            s, b = call("POST", "/_plugins/_security_analytics/detectors", body)
        print(name, s, json.dumps(b)[:300])


def filters(d):
    """Create or update the post-filter of the standard space (user overrides):
    live as soon as it is written. The engine runs one post-filter per policy,
    so every silencer is one "NOT (...)" term of a single check; an event that
    fails the check is discarded before indexing."""
    st = load_state()
    check = " AND ".join("(%s)" % c for _, _, c in d.FILTERS)
    desc = "Silencers (Wazuh 4.x level 0 rules) as one engine post-filter: " + "; ".join(
        "%s %s" % (k, title) for k, title, _ in d.FILTERS)
    res = {"name": getattr(d, "FILTER_NAME", "filter/wazuh4-silencers/0"), "type": "post-filter",
           "check": check, "enabled": True, "metadata": meta("Wazuh 4.x silencers", desc)}
    fid = st.get("filter")
    if fid:
        must(*call("PUT", CM + "/filters/" + fid, {"space": "standard", "resource": res}), "update filter")
        print("filter updated", fid)
    else:
        body = must(*call("POST", CM + "/filters", {"space": "standard", "resource": res}), "create filter")
        st["filter"] = body.get("message")
        print("filter", st["filter"])
    save_state(st)


def main():
    global AUTHOR, STATE
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--defs", required=True, help="definitions file (see content.example.py)")
    ap.add_argument("command", choices=["create", "logtest", "promote", "detectors", "filters", "status"])
    ap.add_argument("space", nargs="?")
    a = ap.parse_args()
    sys.modules.setdefault("wazuh5content", sys.modules[__name__])
    spec = importlib.util.spec_from_file_location("wazuh5_defs", a.defs)
    d = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(d)
    STATE = getattr(d, "STATE", STATE)
    if a.command == "create":
        create(d)
    elif a.command == "logtest":
        logtest(d, a.space or "draft")
    elif a.command == "promote":
        if a.space not in ("draft", "test"):
            sys.exit("promote draft (to test) or promote test (to custom)")
        promote(a.space)
    elif a.command == "detectors":
        detectors(d)
    elif a.command == "filters":
        filters(d)
    else:
        print(json.dumps(load_state(), indent=1))


if __name__ == "__main__":
    main()
