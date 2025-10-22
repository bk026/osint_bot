#!/usr/bin/env python3
"""
osint_bot.py
Async Telegram OSINT bot (single-file).
Supports:
 - HIBP (email breach checks)
 - Shodan (host info)
 - Censys (host info, v2)
 - IntelligenceX (generic search)
 - Sherlock (local CLI username search)
Features:
 - Async aiohttp requests with timeouts
 - Simple in-memory TTL cache
 - Per-service rate-limiting via Semaphores
 - Chunked replies for long outputs
 - Allowed-users whitelist
"""

import os
import asyncio
import logging
import time
import base64
import shlex
import json
from typing import Optional, Tuple, Dict, Any
from dataclasses import dataclass
from dotenv import load_dotenv

import aiohttp
from aiohttp import ClientTimeout
from telegram import Update
from telegram.ext import ApplicationBuilder, ContextTypes, CommandHandler, MessageHandler, filters

# Load .env
load_dotenv()

# Logging
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
logger = logging.getLogger("osint-bot")

# Config from env
TELEGRAM_TOKEN = os.environ.get("TELEGRAM_TOKEN")
if not TELEGRAM_TOKEN:
    raise SystemExit("Set TELEGRAM_TOKEN in .env")

ALLOWED_USERS = os.environ.get("ALLOWED_USERS", "")  # comma-separated IDs
ALLOWED_USERS = set(int(x.strip()) for x in ALLOWED_USERS.split(",") if x.strip().isdigit())

HIBP_API_KEY = os.environ.get("HIBP_API_KEY")
SHODAN_API_KEY = os.environ.get("SHODAN_API_KEY")
CENSYS_API_ID = os.environ.get("CENSYS_API_ID")
CENSYS_API_SECRET = os.environ.get("CENSYS_API_SECRET")
INTX_API_KEY = os.environ.get("INTX_API_KEY")
SHERLOCK_PATH = os.environ.get("SHERLOCK_PATH", "sherlock")  # CLI command or path

# Bot limits
TELEGRAM_CHUNK_SIZE = 3800  # safe margin under Telegram's 4096
HTTP_TIMEOUT = 15  # seconds

# Rate limiting semaphores (tweak counts as needed)
hibp_sem = asyncio.Semaphore(1)    # HIBP policy limits -> keep low
shodan_sem = asyncio.Semaphore(2)
censys_sem = asyncio.Semaphore(2)
intx_sem = asyncio.Semaphore(2)
sherlock_sem = asyncio.Semaphore(1)

# Simple in-memory TTL cache
@dataclass
class CacheItem:
    value: Any
    expires_at: float

_cache: Dict[str, CacheItem] = {}
CACHE_DEFAULT_TTL = 300  # 5 minutes

def cache_get(key: str):
    item = _cache.get(key)
    if not item: return None
    if item.expires_at < time.time():
        _cache.pop(key, None)
        return None
    return item.value

def cache_set(key: str, value: Any, ttl: int = CACHE_DEFAULT_TTL):
    _cache[key] = CacheItem(value=value, expires_at=time.time() + ttl)

# Utility: chunk text
def chunks(text: str, size: int = TELEGRAM_CHUNK_SIZE):
    for i in range(0, len(text), size):
        yield text[i:i+size]

# Helper: check allowed user
def allowed_user(user_id: int) -> bool:
    if not ALLOWED_USERS:
        return True  # if empty, allow everyone (you may enforce)
    return user_id in ALLOWED_USERS

# HTTP session (shared)
_session: Optional[aiohttp.ClientSession] = None

def get_session():
    global _session
    if _session is None or _session.closed:
        timeout = ClientTimeout(total=HTTP_TIMEOUT)
        _session = aiohttp.ClientSession(timeout=timeout)
    return _session

# ========== Service functions ==========

async def fetch_hibp(email: str) -> str:
    """HIBP breachedaccount lookup (API v3). Returns human-friendly string."""
    if not HIBP_API_KEY:
        return "HIBP API key not configured."

    cache_key = f"hibp:{email}"
    cached = cache_get(cache_key)
    if cached:
        return f"(cached) {cached}"

    url = f"https://haveibeenpwned.com/api/v3/breachedaccount/{email}"
    headers = {
        "hibp-api-key": HIBP_API_KEY,
        "user-agent": "osint-bot/1.0"
    }
    async with hibp_sem:
        session = get_session()
        try:
            async with session.get(url, headers=headers, params={"truncateResponse": "false"}) as resp:
                if resp.status == 404:
                    out = f"No breaches found for {email}."
                elif resp.status == 200:
                    data = await resp.json()
                    breaches = []
                    for b in data:
                        name = b.get("Name") or b.get("Title") or b.get("name")
                        domain = b.get("Domain") or b.get("domain", "")
                        date = b.get("BreachDate") or b.get("added_date", "")
                        breaches.append(f"- {name} ({domain}) — {date}")
                    out = f"Breaches for {email}:\n" + "\n".join(breaches)
                elif resp.status == 401:
                    out = "HIBP: Unauthorized — check API key."
                else:
                    text = await resp.text()
                    out = f"HIBP unexpected status {resp.status}: {text[:400]}"
        except Exception as e:
            logger.exception("HIBP request failed")
            out = f"HIBP request failed: {e}"

    cache_set(cache_key, out, ttl=600)
    return out

async def fetch_shodan(query: str) -> str:
    """Shodan: query can be an IP or search query (we'll try host info first)."""
    if not SHODAN_API_KEY:
        return "Shodan API key not configured."

    cache_key = f"shodan:{query}"
    cached = cache_get(cache_key)
    if cached:
        return f"(cached) {cached}"

    session = get_session()
    async with shodan_sem:
        # Try IP host lookup
        if query.replace(".", "").isdigit():
            url = f"https://api.shodan.io/shodan/host/{query}?key={SHODAN_API_KEY}"
            try:
                async with session.get(url) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        parts = [
                            f"IP: {data.get('ip_str')}",
                            f"Org: {data.get('org')}",
                            f"ISP: {data.get('isp')}",
                            f"OS: {data.get('os')}",
                            f"Ports: {', '.join(map(str, data.get('ports', [])))}",
                            "---- Services ----"
                        ]
                        for s in data.get("data", [])[:10]:
                            banner = s.get("data", "").strip().replace("\n", " ")[:300]
                            parts.append(f"- {s.get('port')} / {s.get('transport')} : {banner}")
                        out = "\n".join(parts)
                    elif resp.status == 404:
                        out = f"Shodan: no data for {query}"
                    else:
                        text = await resp.text()
                        out = f"Shodan unexpected {resp.status}: {text[:300]}"
            except Exception as e:
                logger.exception("Shodan host lookup failed")
                out = f"Shodan host lookup failed: {e}"
        else:
            # Search endpoint (simple)
            url = f"https://api.shodan.io/shodan/host/search?key={SHODAN_API_KEY}&query={aiohttp.helpers.quote(query)}"
            try:
                async with session.get(url) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        total = data.get("total", 0)
                        out_lines = [f"Shodan search results for '{query}': {total} hits (top 10)"]
                        for match in data.get("matches", [])[:10]:
                            ip = match.get("ip_str")
                            port = match.get("port")
                            banner = match.get("data", "").replace("\n", " ")[:200]
                            out_lines.append(f"- {ip}:{port} — {banner}")
                        out = "\n".join(out_lines)
                    else:
                        text = await resp.text()
                        out = f"Shodan search failed {resp.status}: {text[:300]}"
            except Exception as e:
                logger.exception("Shodan search failed")
                out = f"Shodan search failed: {e}"

    cache_set(cache_key, out, ttl=300)
    return out

async def fetch_censys(host: str) -> str:
    """Censys v2 host lookup. host can be IP or domain."""
    if not (CENSYS_API_ID and CENSYS_API_SECRET):
        return "Censys API credentials not configured."

    cache_key = f"censys:{host}"
    cached = cache_get(cache_key)
    if cached:
        return f"(cached) {cached}"

    auth = aiohttp.BasicAuth(login=CENSYS_API_ID, password=CENSYS_API_SECRET)
    url = f"https://search.censys.io/api/v2/hosts/{host}"
    session = get_session()
    async with censys_sem:
        try:
            async with session.get(url, auth=auth) as resp:
                if resp.status == 200:
                    data = await resp.json()
                    result = data.get("result", {})
                    ip = result.get("ip", host)
                    services = result.get("services", [])[:10]
                    parts = [f"Censys host overview for {ip}"]
                    if result.get("autonomous_system"):
                        parts.append(f"ASN: {result['autonomous_system'].get('name')} ({result['autonomous_system'].get('asn')})")
                    if services:
                        parts.append("Services (top 10):")
                        for s in services:
                            parts.append(f"- {s.get('service_name')} on port {s.get('port')}")
                    else:
                        parts.append("No services found.")
                    out = "\n".join(parts)
                elif resp.status == 404:
                    out = f"Censys: no data for {host}"
                else:
                    text = await resp.text()
                    out = f"Censys unexpected {resp.status}: {text[:300]}"
        except Exception as e:
            logger.exception("Censys request failed")
            out = f"Censys request failed: {e}"

    cache_set(cache_key, out, ttl=300)
    return out

async def fetch_intelligencex(query: str) -> str:
    """Simple IntelligenceX usage example (public API endpoint may vary)."""
    if not INTX_API_KEY:
        return "IntelligenceX API key not configured."

    cache_key = f"intx:{query}"
    cached = cache_get(cache_key)
    if cached:
        return f"(cached) {cached}"

    session = get_session()
    async with intx_sem:
        # This is a generic example - real params depend on your account & API docs
        url = "https://intelligencex.com/api/v1/search"  # placeholder; confirm with provider
        params = {"q": query, "limit": 5, "api_key": INTX_API_KEY}
        try:
            async with session.get(url, params=params) as resp:
                if resp.status == 200:
                    data = await resp.json()
                    hits = data.get("results", [])[:10]
                    out_lines = [f"IntelligenceX results for '{query}': {len(hits)} hits (top 5)"]
                    for h in hits:
                        title = h.get("title") or h.get("id") or h.get("name", "")
                        snippet = (h.get("snippet") or "")[:300]
                        out_lines.append(f"- {title} — {snippet}")
                    out = "\n".join(out_lines)
                else:
                    text = await resp.text()
                    out = f"IntelligenceX lookup failed {resp.status}: {text[:300]}"
        except Exception as e:
            logger.exception("IntelligenceX failed")
            out = f"IntelligenceX request failed: {e}"

    cache_set(cache_key, out, ttl=300)
    return out

async def run_sherlock(username: str, full_output: bool = False) -> str:
    """Run local Sherlock CLI for username. Requires sherlock installed & on PATH."""
    cache_key = f"sherlock:{username}"
    cached = cache_get(cache_key)
    if cached:
        return f"(cached) {cached}"

    # Build command
    cmd = [SHERLOCK_PATH, username, "--timeout", "10"]
    # Optionally --print-found or --output formats; keep basic to capture stdout
    try:
        async with sherlock_sem:
            # Use asyncio.create_subprocess_exec for async capture
            proc = await asyncio.create_subprocess_exec(*cmd,
                                                        stdout=asyncio.subprocess.PIPE,
                                                        stderr=asyncio.subprocess.PIPE)
            try:
                stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=40)
            except asyncio.TimeoutError:
                proc.kill()
                await proc.wait()
                return "Sherlock timed out or is unresponsive."

            out_text = stdout.decode(errors="ignore").strip()
            err_text = stderr.decode(errors="ignore").strip()
            if proc.returncode != 0 and not out_text:
                result = f"Sherlock returned error (code {proc.returncode}):\n{err_text[:800]}"
            else:
                # Optionally parse found lines vs not found
                if not full_output:
                    # compress to lines that indicate found sites
                    lines = [ln for ln in out_text.splitlines() if "Found" in ln or "AVAILABLE" in ln or "Not Found" in ln or " - " in ln]
                    # If sherlock uses format: site: url or "Found"
                    if lines:
                        result = "\n".join(lines)[:4000]
                    else:
                        result = out_text[:4000] or "No output from Sherlock."
                else:
                    result = out_text[:4000]

            # include stderr snippet if present
            if err_text:
                result += "\n\n[Sherlock stderr snippet]\n" + err_text[:400]
    except FileNotFoundError:
        result = "Sherlock executable not found. Install it (https://github.com/sherlock-project/sherlock) or set SHELLOCK_PATH."
    except Exception as e:
        logger.exception("Sherlock failed")
        result = f"Sherlock execution failed: {e}"

    cache_set(cache_key, result, ttl=3600)
    return result

# ========== Telegram handlers ==========

async def start(update: Update, context: ContextTypes.DEFAULT_TYPE):
    uid = update.effective_user.id
    if not allowed_user(uid):
        await update.message.reply_text("You are not authorized to use this bot.")
        return
    text = (
        "OSINT Bot ready.\n\n"
        "Commands:\n"
        "/hibp <email> — check breaches\n"
        "/shodan <ip|query> — shodan host or search\n"
        "/censys <ip|host> — censys host lookup\n"
        "/intx <query> — IntelligenceX search\n"
        "/sherlock <username> — local Sherlock username check (requires sherlock CLI)\n"
        "/help — this message\n"
    )
    await update.message.reply_text(text)

async def help_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE):
    await start(update, context)

async def hibp_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE):
    uid = update.effective_user.id
    if not allowed_user(uid):
        await update.message.reply_text("Not authorized.")
        return
    if not context.args:
        await update.message.reply_text("Usage: /hibp someone@example.com")
        return
    email = context.args[0].strip()
    await update.message.reply_text(f"Checking HIBP for `{email}`...", parse_mode="Markdown")
    res = await fetch_hibp(email)
    for part in chunks(res):
        await update.message.reply_text(part)

async def shodan_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE):
    uid = update.effective_user.id
    if not allowed_user(uid):
        await update.message.reply_text("Not authorized.")
        return
    if not context.args:
        await update.message.reply_text("Usage: /shodan <ip or query>")
        return
    query = " ".join(context.args).strip()
    await update.message.reply_text(f"Searching Shodan for `{query}` ...", parse_mode="Markdown")
    res = await fetch_shodan(query)
    for part in chunks(res):
        await update.message.reply_text(part)

async def censys_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE):
    uid = update.effective_user.id
    if not allowed_user(uid):
        await update.message.reply_text("Not authorized.")
        return
    if not context.args:
        await update.message.reply_text("Usage: /censys <ip or hostname>")
        return
    host = context.args[0].strip()
    await update.message.reply_text(f"Querying Censys for `{host}` ...", parse_mode="Markdown")
    res = await fetch_censys(host)
    for part in chunks(res):
        await update.message.reply_text(part)

async def intx_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE):
    uid = update.effective_user.id
    if not allowed_user(uid):
        await update.message.reply_text("Not authorized.")
        return
    if not context.args:
        await update.message.reply_text("Usage: /intx <query>")
        return
    q = " ".join(context.args).strip()
    await update.message.reply_text(f"Querying IntelligenceX for `{q}` ...", parse_mode="Markdown")
    res = await fetch_intelligencex(q)
    for part in chunks(res):
        await update.message.reply_text(part)

async def sherlock_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE):
    uid = update.effective_user.id
    if not allowed_user(uid):
        await update.message.reply_text("Not authorized.")
        return
    if not context.args:
        await update.message.reply_text("Usage: /sherlock <username>")
        return
    username = context.args[0].strip()
    await update.message.reply_text(f"Running Sherlock for username `{username}` ...", parse_mode="Markdown")
    res = await run_sherlock(username)
    for part in chunks(res):
        await update.message.reply_text(part)

async def unknown(update: Update, context: ContextTypes.DEFAULT_TYPE):
    await update.message.reply_text("Unknown command. /help")

# ========== Application startup / graceful shutdown ==========

async def on_startup(app):
    logger.info("Bot starting up...")

async def on_shutdown(app):
    logger.info("Bot shutting down...")
    global _session
    if _session and not _session.closed:
        await _session.close()

def main():
    app = ApplicationBuilder().token(TELEGRAM_TOKEN).build()

    app.add_handler(CommandHandler("start", start))
    app.add_handler(CommandHandler("help", help_cmd))
    app.add_handler(CommandHandler("hibp", hibp_cmd))
    app.add_handler(CommandHandler("shodan", shodan_cmd))
    app.add_handler(CommandHandler("censys", censys_cmd))
    app.add_handler(CommandHandler("intx", intx_cmd))
    app.add_handler(CommandHandler("sherlock", sherlock_cmd))

    app.add_handler(MessageHandler(filters.COMMAND, unknown))

    app.post_init = on_startup
    app.post_run = on_shutdown

    logger.info("Starting polling...")
    app.run_polling()

if __name__ == "__main__":
    main()
