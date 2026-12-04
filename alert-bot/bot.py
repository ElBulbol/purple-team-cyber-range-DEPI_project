from dotenv import load_dotenv; load_dotenv()
#!/usr/bin/env python3
"""SIEM alert bot (free-license version).

Polls the Elastic Security alerts index every POLL_SECONDS and posts each new alert
to Discord as an embed. The card layout depends on the alert type (read from the
rule's tags): Suricata IPS, Honeypot, Honeytoken, Windows / AD, Web, or generic.
Fields with no value are hidden. Critical alerts ping @here (PING_SEVERITY).
Alerts are tracked by _id, so late-indexed alerts are never skipped.
Buttons: the alert in Security, the triggering event in Discover, the alert queue.
A single status message is edited (online/offline) instead of posting a new one each start.
"""
import asyncio
import base64
import json
import os
import signal
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import quote

import aiohttp
import discord

TOKEN = os.environ["DISCORD_TOKEN"]
CHANNEL_ID = int(os.environ["CHANNEL_ID"])
ES_URL = os.environ.get("ES_URL", "https://localhost:9200").rstrip("/")
ES_USER = os.environ["ES_USER"]
ES_PASS = os.environ["ES_PASS"]
ES_VERIFY = os.environ.get("ES_VERIFY", "0") == "1"
KIBANA_URL = os.environ.get("KIBANA_URL", "").rstrip("/")
DISCOVER_DV = os.environ.get("DISCOVER_DATA_VIEW", "").strip()  # Suricata data view id; empty = ES|QL link
DISCOVER_INDEX = os.environ.get("DISCOVER_INDEX", "logs-*_eve-*")
POLL = int(os.environ.get("POLL_SECONDS", "5") or 5)
LOOKBACK_MIN = int(os.environ.get("LOOKBACK_MINUTES", "15"))
MIN_SEV = os.environ.get("MIN_SEVERITY", "low").lower()
MAX_BURST = int(os.environ.get("MAX_BURST", "15"))
PING_SEV = os.environ.get("PING_SEVERITY", "critical").lower()  # @here at this severity or above; "off" disables

AUTH = "Basic " + base64.b64encode(f"{ES_USER}:{ES_PASS}".encode()).decode()
ALERTS_URL = f"{ES_URL}/.alerts-security.alerts-default/_search"
ALLOWED = discord.AllowedMentions(everyone=True)

BASE = Path(__file__).resolve().parent
STATE = BASE / "state.json"
STATUS = BASE / "status.json"
LOG = BASE / "alerts.jsonl"

SEV_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}
SEV_META = {
    "critical": (0xE74C3C, "🔴"),
    "high": (0xE67E22, "🟠"),
    "medium": (0xF1C40F, "🟡"),
    "low": (0x3498DB, "🔵"),
}
# alert type -> header label (picked from the rule's tags, see alert_kind)
KINDS = {
    "suricata": "🛡️ Suricata IPS",
    "honeypot": "🍯 Honeypot",
    "honeypot_host": "🔑 Honeypot host SSH",
    "honeytoken": "🪤 Honeytoken",
    "windows": "🪟 Windows / AD",
    "web": "🌐 Web server",
    "generic": "🚨 Security alert",
}


# ---------- helpers ----------
MISSING = object()


def _dig(node, path):
    """Find a dotted path in flat, nested or mixed documents."""
    if not isinstance(node, dict):
        return MISSING
    if path in node:
        return node[path]
    parts = path.split(".")
    for i in range(1, len(parts)):
        head = ".".join(parts[:i])
        if head in node:
            r = _dig(node[head], ".".join(parts[i:]))
            if r is not MISSING:
                return r
    return MISSING


def raw(doc, path, default=None):
    """The value exactly as stored (lists and objects are not simplified)."""
    v = _dig(doc, path)
    return default if v is MISSING or v is None else v


def get(doc, path, default="-"):
    """Read a dotted field; a list gives its first item."""
    v = _dig(doc, path)
    if v is MISSING:
        return default
    if isinstance(v, list):
        v = v[0] if v else default
    return default if v is None else v


def first(doc, *paths):
    """First of several fields that has a plain value, else None."""
    for p in paths:
        v = get(doc, p, None)
        if v in (None, "", "-") or isinstance(v, dict):
            continue
        return v
    return None


def clip(s, n=200):
    s = str(s).replace("`", "'").replace("\n", " ")
    return s if len(s) <= n else s[: n - 1] + "…"


def code(v, n=200):
    return f"`{clip(v, n)}`" if v not in (None, "", "-") else None


def add(fields, name, value, inline=True):
    if value not in (None, "", "-"):
        fields.append((name, value, inline))


def load_json(path, default):
    try:
        return json.loads(path.read_text())
    except (FileNotFoundError, ValueError):
        return default


def write_json(path, data):
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data))
    tmp.replace(path)


def prune(seen):
    cutoff = time.time() - LOOKBACK_MIN * 60 * 2
    return {k: v for k, v in seen.items() if v >= cutoff}


def severity(a):
    return str(get(a, "kibana.alert.severity", "low")).lower()


def parse_time(s):
    try:
        return datetime.fromisoformat(str(s).replace("Z", "+00:00"))
    except ValueError:
        return None


def endpoint(a, side):
    ip = get(a, f"{side}.ip")
    port = get(a, f"{side}.port", None)
    return f"`{ip}:{port}`" if port not in (None, "-") else f"`{ip}`"


# ---------- alert type ----------
def tags(a):
    t = raw(a, "kibana.alert.rule.tags", [])
    return {str(x).lower() for x in (t if isinstance(t, list) else [t])}


def alert_kind(a):
    t = tags(a)
    if "honeytoken" in t:
        return "honeytoken"
    if "honeypot" in t:
        return "honeypot_host" if "ssh" in t else "honeypot"
    if "windows" in t:
        return "windows"
    if "web" in t:
        return "web"
    if t & {"suricata", "ips"}:
        return "suricata"
    return "generic"


def thr(a):
    """Threshold rules: {'count': N, 'terms': [{'field':..., 'value':...}]}."""
    v = raw(a, "kibana.alert.threshold_result", None)
    return v if isinstance(v, dict) else {}


def thr_term(a, field):
    for t in thr(a).get("terms") or []:
        if isinstance(t, dict) and t.get("field") == field:
            return t.get("value")
    return None


def matches_field(a, fields):
    c = thr(a).get("count")
    if c:
        add(fields, "Matches", f"**{c}** in window")


def src_endpoint(a):
    ip = first(a, "source.ip", "src_ip") or thr_term(a, "source.ip") or thr_term(a, "src_ip")
    if not ip:
        return None
    ip = str(ip)
    try:
        port = int(first(a, "source.port", "src_port") or 0)
    except (TypeError, ValueError):
        port = 0
    if port:
        return f"`[{ip}]:{port}`" if ":" in ip else f"`{ip}:{port}`"
    return f"`{ip}`"


# ---------- links ----------
def alert_link(alert_id, index, a):
    if not KIBANA_URL:
        return None
    ts = quote(str(get(a, "@timestamp", "")))
    return (f"{KIBANA_URL}/app/security/alerts/redirect/{quote(alert_id)}"
            f"?index={quote(index)}&timestamp={ts}")


RISON_SAFE = "(),:'!*"


def rison_str(s):
    return "'" + str(s).replace("!", "!!").replace("'", "!'") + "'"


def source_event(a):
    """The original event (id, index) that triggered the alert."""
    anc = raw(a, "kibana.alert.ancestors")
    if isinstance(anc, dict):
        anc = [anc]
    if not anc:
        return None, None
    first_anc = min(anc, key=lambda x: x.get("depth", 0))
    return first_anc.get("id"), first_anc.get("index")


def discover_link(a, seen_at, kind):
    """Discover opened on exactly the event that triggered the alert (±2 min window)."""
    ev_id, _ = source_event(a)
    if not KIBANA_URL or not ev_id or not seen_at:
        return None
    t = seen_at.astimezone(timezone.utc)
    fmt = "%Y-%m-%dT%H:%M:%S.000Z"
    g = (f"(time:(from:{rison_str((t - timedelta(minutes=2)).strftime(fmt))},"
         f"to:{rison_str((t + timedelta(minutes=2)).strftime(fmt))}))")
    if DISCOVER_DV and kind == "suricata":   # the IPS data view only covers Suricata events
        kql = f'_id:"{ev_id}"'
        a_ = (f"(dataSource:(dataViewId:{rison_str(DISCOVER_DV)},type:dataView),"
              f"query:(language:kuery,query:{rison_str(kql)}))")
    else:
        idx = DISCOVER_INDEX if kind == "suricata" else "logs-*"
        esql = f'FROM {idx} METADATA _id, _index | WHERE _id == "{ev_id}"'
        a_ = f"(dataSource:(type:esql),query:(esql:{rison_str(esql)}))"
    return (f"{KIBANA_URL}/app/discover#/?_g={quote(g, safe=RISON_SAFE)}"
            f"&_a={quote(a_, safe=RISON_SAFE)}")


def link_view(link=None, event_link=None):
    if not KIBANA_URL:
        return None
    view = discord.ui.View(timeout=None)
    if link:
        view.add_item(discord.ui.Button(label="Alert in Kibana", url=link, emoji="🔎"))
    if event_link:
        view.add_item(discord.ui.Button(label="Event in Discover", url=event_link, emoji="🧾"))
    view.add_item(discord.ui.Button(label="All alerts", url=f"{KIBANA_URL}/app/security/alerts", emoji="📋"))
    return view


# ---------- fields per alert type ----------
def fields_suricata(a):
    fw = get(a, "observer.name")
    zone = get(a, "labels.zone", None)
    f = [
        ("Source", endpoint(a, "source"), True),
        ("Destination", endpoint(a, "destination"), True),
        ("Protocol", str(get(a, "network.transport", get(a, "suricata.eve.proto"))).upper(), True),
        ("Firewall", f"`{fw}`" + (f"  ({zone})" if zone else ""), True),
        ("Signature ID", f"`{get(a, 'rule.id')}`", True),
    ]
    return f


def fields_honeypot(a):
    f = []
    add(f, "Source", src_endpoint(a))
    add(f, "User", code(first(a, "user.name", "username")))
    add(f, "Password tried", code(first(a, "password"), 60))
    add(f, "Session", code(first(a, "session") or thr_term(a, "session")))
    matches_field(a, f)
    add(f, "Command", code(first(a, "process.command_line", "input"), 300), inline=False)
    add(f, "URL", code(first(a, "url.original", "url"), 300), inline=False)
    return f


def fields_host_ssh(a):
    f = []
    add(f, "Source", src_endpoint(a))
    add(f, "User", code(first(a, "user.name")))
    matches_field(a, f)
    return f


def fields_windows(a, decoy=False):
    f = []
    acct = first(a, "winlog.event_data.TargetUserName", "winlog.event_data.SubjectUserName", "user.name")
    add(f, "Decoy account" if decoy else "Account", code(acct))
    add(f, "Service", code(first(a, "winlog.event_data.ServiceName")))
    add(f, "Source", src_endpoint(a))
    add(f, "Host", code(first(a, "host.name")))
    add(f, "Event ID", code(first(a, "event.code")))
    add(f, "Logon type", code(first(a, "winlog.event_data.LogonType")))
    matches_field(a, f)
    return f


def fields_web(a):
    f = []
    add(f, "Source", src_endpoint(a))
    method = first(a, "http.request.method")
    url = first(a, "url.original")
    add(f, "Request", code(f"{method or ''} {url or ''}".strip()))
    add(f, "Status", code(first(a, "http.response.status_code")))
    add(f, "Host", code(first(a, "host.name")))
    matches_field(a, f)
    return f


def fields_generic(a):
    f = []
    add(f, "Source", src_endpoint(a))
    add(f, "Host", code(first(a, "host.name")))
    add(f, "User", code(first(a, "user.name")))
    matches_field(a, f)
    return f


def build_fields(a, kind):
    if kind == "suricata":
        return fields_suricata(a)
    if kind == "honeypot":
        return fields_honeypot(a)
    if kind == "honeypot_host":
        return fields_host_ssh(a)
    if kind == "honeytoken":
        return fields_windows(a, decoy=True)
    if kind == "windows":
        return fields_windows(a)
    if kind == "web":
        return fields_web(a)
    return fields_generic(a)


# ---------- message ----------
def make_message(alert_id, index, a):
    sev = severity(a)
    kind = alert_kind(a)
    color, icon = SEV_META.get(sev, (0x95A5A6, "⚪"))
    rule_name = get(a, "kibana.alert.rule.name")
    seen_at = parse_time(get(a, "kibana.alert.original_time", get(a, "@timestamp")))
    link = alert_link(alert_id, index, a)

    desc = f"{icon} **{sev.upper()}** severity"
    risk = get(a, "kibana.alert.risk_score", None)
    if risk not in (None, "-"):
        desc += f"  ·  risk score **{risk}**"
    if kind == "suricata":
        title = get(a, "suricata.eve.alert.signature", get(a, "rule.name", rule_name))
        note = get(a, "rule.category", None)
        header = f"{KINDS[kind]}  •  {get(a, 'observer.name')}"
        footer = f"{rule_name}  •  alert {alert_id[:10]}"
    else:
        title = rule_name
        note = get(a, "kibana.alert.rule.parameters.description", None)
        host = first(a, "host.name")
        header = KINDS[kind] + (f"  •  {host}" if host else "")
        footer = f"{KINDS[kind]}  •  alert {alert_id[:10]}"
    if note not in (None, "-", ""):
        desc += f"\n> {clip(note, 300)}"

    emb = discord.Embed(title=str(title)[:256], url=link, description=desc,
                        color=color, timestamp=seen_at)
    emb.set_author(name=header[:256])
    for name, value, inline in build_fields(a, kind):
        emb.add_field(name=name, value=str(value)[:1024], inline=inline)
    if seen_at:
        emb.add_field(name="Detected", value=f"<t:{int(seen_at.timestamp())}:R>", inline=True)
    emb.set_footer(text=footer)
    return emb, link_view(link, discover_link(a, seen_at, kind))


def ping_text(a):
    """'@here' plus the rule name for alerts at or above PING_SEVERITY (shows in the phone notification)."""
    if PING_SEV not in SEV_RANK:
        return None
    sev = severity(a)
    if SEV_RANK.get(sev, 0) < SEV_RANK[PING_SEV]:
        return None
    return f"@here {SEV_META.get(sev, (0, '⚪'))[1]} **{clip(get(a, 'kibana.alert.rule.name'), 200)}**"


# ---------- status message ----------
async def set_status(bot, online):
    ts = int(time.time())
    text = (f"🟢 **SIEM alert bot online** since <t:{ts}:f>" if online
            else f"🔴 **SIEM alert bot offline** since <t:{ts}:f>")
    mid = load_json(STATUS, {}).get("message_id")
    if mid:
        try:
            msg = await bot.channel.fetch_message(mid)
            await msg.edit(content=text)
            return
        except discord.HTTPException:
            pass  # deleted or not found: post a fresh one
    if online:
        msg = await bot.channel.send(text)
        write_json(STATUS, {"message_id": msg.id})


# ---------- polling ----------
async def fetch_window(session):
    body = {"size": 500, "sort": [{"@timestamp": "asc"}],
            "query": {"range": {"@timestamp": {"gte": f"now-{LOOKBACK_MIN}m"}}}}
    async with session.post(ALERTS_URL, json=body, headers={"Authorization": AUTH},
                            ssl=True if ES_VERIFY else False) as r:
        if r.status != 200:
            raise RuntimeError(f"Elasticsearch {r.status}: {(await r.text())[:300]}")
        data = await r.json()
    return [(h["_id"], h["_index"], h["_source"]) for h in data["hits"]["hits"]]


async def worker(bot):
    await bot.wait_until_ready()
    bot.channel = bot.get_channel(CHANNEL_ID) or await bot.fetch_channel(CHANNEL_ID)
    await set_status(bot, True)

    seen = load_json(STATE, None)
    first_run = seen is None
    seen = seen or {}
    print(f"polling every {POLL}s, lookback {LOOKBACK_MIN}m, min severity {MIN_SEV}", flush=True)

    while True:
        try:
            hits = await fetch_window(bot.session)
            new = [h for h in hits if h[0] not in seen]
            now = time.time()

            if first_run:
                print(f"first run: {len(new)} existing alerts marked as seen", flush=True)
                for alert_id, _, _ in new:
                    seen[alert_id] = now
                new = []
                first_run = False

            if new:
                with LOG.open("a") as f:
                    for _, _, a in new:
                        f.write(json.dumps(a) + "\n")

            to_post = []
            for alert_id, index, a in new:
                if SEV_RANK.get(severity(a), 0) >= SEV_RANK.get(MIN_SEV, 0):
                    to_post.append((alert_id, index, a))
                else:
                    seen[alert_id] = now  # filtered out, never post

            # most severe first, so a burst never delays a critical alert behind noise
            to_post.sort(key=lambda h: -SEV_RANK.get(severity(h[2]), 0))

            for alert_id, index, a in to_post[:MAX_BURST]:
                try:
                    emb, view = make_message(alert_id, index, a)
                    await bot.channel.send(content=ping_text(a), embed=emb, view=view,
                                           allowed_mentions=ALLOWED)
                except Exception as e:   # one bad card must not block the others or repeat forever
                    print(f"error: card for alert {alert_id[:10]} failed: {e!r}", flush=True)
                seen[alert_id] = time.time()
                await asyncio.sleep(0.6)

            extra = to_post[MAX_BURST:]
            if extra:
                emb = discord.Embed(title=f"…and {len(extra)} more alerts",
                                    description="Too many to post one by one. Open the alert queue in Kibana.",
                                    color=0x95A5A6)
                await bot.channel.send(embed=emb, view=link_view())
                for alert_id, _, _ in extra:
                    seen[alert_id] = time.time()

            if new:
                print(f"{len(new)} new alerts, posted {min(len(to_post), MAX_BURST)}", flush=True)
            seen = prune(seen)
            write_json(STATE, seen)
        except Exception as e:
            print("error:", repr(e), flush=True)
        await asyncio.sleep(POLL)


class Bot(discord.Client):
    async def setup_hook(self):
        self.session = aiohttp.ClientSession()
        self.channel = None
        try:  # systemd stop sends SIGTERM: shut down cleanly so the status says offline
            asyncio.get_running_loop().add_signal_handler(
                signal.SIGTERM, lambda: asyncio.create_task(self.close()))
        except NotImplementedError:
            pass
        asyncio.create_task(worker(self))

    async def close(self):
        if self.channel is not None:
            try:
                await asyncio.wait_for(set_status(self, False), timeout=5)
            except Exception:
                pass
        if not self.session.closed:
            await self.session.close()
        await super().close()


if __name__ == "__main__":
    Bot(intents=discord.Intents.default()).run(TOKEN)
