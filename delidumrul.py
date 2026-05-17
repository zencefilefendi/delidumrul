#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Delidumrul - JavaScript Intelligence Engine (v1.0)

Modern SPA/web uygulamalarinin yayinlanmis JS bundle'larindan gizli istihbarati
cikarir: API endpoint'leri, hardcoded secret'lar, source map ile orijinal kod
rekonstruksiyonu, webpack chunk haritalama, dahili URL keşfi.

Kopruyu kuran ve gecenleri vuran Deli Dumrul gibi: senin JS'inin altindan kim
ne sizdirmis, hep o gorur.

KULLANIM: izinli sistemlerde, bug bounty (kapsam dahili) ve mavi-takim
self-audit icin tasarlandi. Izinsiz tarama suctur.
"""

from __future__ import annotations

import argparse
import base64
import concurrent.futures
import csv
import dataclasses
import gzip
import html
import io
import json
import logging
import math
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple

try:
    from rich.console import Console
    from rich.logging import RichHandler
    from rich.panel import Panel
    from rich.progress import BarColumn, Progress, SpinnerColumn, TextColumn
    from rich.table import Table
except ImportError:
    print("[!] Kritik kutuphane eksik: 'rich'. Yuklemek icin: pip install rich")
    sys.exit(1)


__version__ = "1.0"

BANNER = r"""[bold red]
   ____       ___    _   __                __
  / __ \___  / (_)__/ | / /__  ____ ______/ /
 / / / / _ \/ / / __/  |/ / _ \/ __ `/ ___/ /
/ /_/ /  __/ / / /_/ /|  /  __/ /_/ (__  )_/
\____/\___/_/_/\__/_/ |_/\___/\__, /____(_)
                              /____/
[/bold red][bold cyan]> Delidumrul v1.0 | JavaScript Intelligence Engine
> Endpoints • Secrets • Source Maps • Webpack Chunks • URL Discovery[/bold cyan]"""


# =============================================================================
# LOGGING
# =============================================================================
def build_logger(verbosity: int, quiet: bool, no_color: bool) -> Tuple[Console, logging.Logger]:
    console = Console(no_color=no_color, force_terminal=not no_color)
    if quiet:
        level = logging.ERROR
    elif verbosity >= 2:
        level = logging.DEBUG
    elif verbosity == 1:
        level = logging.INFO
    else:
        level = logging.WARNING
    handler = RichHandler(
        console=console,
        show_time=verbosity >= 1,
        show_path=verbosity >= 2,
        rich_tracebacks=True,
        markup=True,
    )
    logging.basicConfig(level=level, handlers=[handler], format="%(message)s", force=True)
    return console, logging.getLogger("delidumrul")


# =============================================================================
# DATA MODEL
# =============================================================================
@dataclass
class JSAsset:
    url: str
    size: int = 0
    status: int = 0
    fetch_ms: float = 0.0
    has_sourcemap: bool = False
    sourcemap_url: str = ""
    inline: bool = False
    cross_origin: bool = False
    content: str = field(default="", repr=False)


@dataclass
class Endpoint:
    path: str
    method: str = ""
    source_url: str = ""
    pattern: str = ""

    def key(self) -> str:
        return f"{self.method or '?'}::{self.path}"


@dataclass
class Secret:
    pattern_id: str
    label: str
    severity: str
    value_preview: str
    full_value_hash: str
    entropy: float
    source_url: str
    line_no: int = 0


@dataclass
class SourceMapFile:
    original_path: str
    line_count: int
    char_count: int
    content: str = field(default="", repr=False)


@dataclass
class WebpackChunk:
    chunk_id: str
    url: str = ""
    discovered_in: str = ""


@dataclass
class Report:
    target: str
    started_at: str
    finished_at: str = ""
    duration_sec: float = 0.0
    assets: List[JSAsset] = field(default_factory=list)
    endpoints: List[Endpoint] = field(default_factory=list)
    secrets: List[Secret] = field(default_factory=list)
    sourcemaps: List[SourceMapFile] = field(default_factory=list)
    chunks: List[WebpackChunk] = field(default_factory=list)
    external_urls: List[str] = field(default_factory=list)
    stats: Dict[str, Any] = field(default_factory=dict)
    version: str = __version__


# =============================================================================
# UTILS
# =============================================================================
def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq: Dict[str, int] = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


def sha256_short(s: str) -> str:
    import hashlib
    return hashlib.sha256(s.encode("utf-8", errors="ignore")).hexdigest()[:16]


def absolute_url(base: str, ref: str) -> str:
    if not ref:
        return ""
    return urllib.parse.urljoin(base, ref)


def same_host(a: str, b: str) -> bool:
    try:
        return urllib.parse.urlparse(a).hostname == urllib.parse.urlparse(b).hostname
    except Exception:  # noqa: BLE001
        return False


# =============================================================================
# HTML PARSER (script src + inline + link href)
# =============================================================================
class _ScriptCollector(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.script_srcs: List[str] = []
        self.inline_scripts: List[str] = []
        self.links: List[str] = []
        self._in_script = False
        self._cur_script_src: Optional[str] = None
        self._buf: List[str] = []

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        ad = dict(attrs)
        if tag == "script":
            self._in_script = True
            self._cur_script_src = ad.get("src")
            if self._cur_script_src:
                self.script_srcs.append(self._cur_script_src)
        elif tag == "link":
            href = ad.get("href")
            if href and (ad.get("rel") in {"preload", "modulepreload"} or href.endswith(".js")):
                self.script_srcs.append(href)
        elif tag == "a":
            href = ad.get("href")
            if href:
                self.links.append(href)

    def handle_endtag(self, tag: str) -> None:
        if tag == "script":
            if self._in_script and not self._cur_script_src and self._buf:
                self.inline_scripts.append("".join(self._buf))
            self._in_script = False
            self._cur_script_src = None
            self._buf = []

    def handle_data(self, data: str) -> None:
        if self._in_script and not self._cur_script_src:
            self._buf.append(data)


def parse_html(content: str) -> _ScriptCollector:
    p = _ScriptCollector()
    try:
        p.feed(content)
    except Exception:  # noqa: BLE001
        pass
    return p


# =============================================================================
# FETCHER (threadpool + urllib + decompression + retry)
# =============================================================================
DEFAULT_UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36 Delidumrul/1.0"


class Fetcher:
    def __init__(
        self,
        timeout: float,
        max_workers: int,
        user_agent: str,
        headers: Dict[str, str],
        cookies: str,
        proxy: Optional[str],
        log: logging.Logger,
        max_size_mb: float = 8.0,
    ):
        self.timeout = timeout
        self.max_workers = max_workers
        self.headers = dict(headers or {})
        self.headers.setdefault("User-Agent", user_agent or DEFAULT_UA)
        self.headers.setdefault("Accept", "*/*")
        self.headers.setdefault("Accept-Encoding", "gzip, deflate")
        if cookies:
            self.headers["Cookie"] = cookies
        self.proxy = proxy
        self.log = log
        self.max_size = int(max_size_mb * 1024 * 1024)
        # SSL: olabilirse dogrula; degilse atla (default: dogrulamasiz - hedef self-signed olabilir)
        import ssl
        self.ssl_ctx = ssl.create_default_context()
        self.ssl_ctx.check_hostname = False
        self.ssl_ctx.verify_mode = ssl.CERT_NONE
        # Proxy opener
        if proxy:
            handler = urllib.request.ProxyHandler({"http": proxy, "https": proxy})
            self.opener = urllib.request.build_opener(handler, urllib.request.HTTPSHandler(context=self.ssl_ctx))
        else:
            self.opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=self.ssl_ctx))

    def fetch(self, url: str) -> Tuple[int, str, Dict[str, str], float]:
        t0 = time.monotonic()
        req = urllib.request.Request(url, headers=self.headers, method="GET")
        try:
            with self.opener.open(req, timeout=self.timeout) as resp:
                raw = resp.read(self.max_size + 1)
                if len(raw) > self.max_size:
                    self.log.debug("Fetched body cut at %d bytes: %s", self.max_size, url)
                    raw = raw[: self.max_size]
                enc = resp.headers.get("Content-Encoding", "").lower()
                if "gzip" in enc:
                    try:
                        raw = gzip.decompress(raw)
                    except OSError:
                        pass
                elif "deflate" in enc:
                    import zlib
                    try:
                        raw = zlib.decompress(raw)
                    except zlib.error:
                        pass
                text = raw.decode("utf-8", errors="ignore")
                hdrs = {k.title(): v for k, v in resp.headers.items()}
                return resp.status, text, hdrs, (time.monotonic() - t0) * 1000
        except urllib.error.HTTPError as e:
            try:
                body = e.read().decode("utf-8", errors="ignore") if e.fp else ""
            except Exception:  # noqa: BLE001
                body = ""
            return e.code, body, dict(e.headers or {}), (time.monotonic() - t0) * 1000
        except (urllib.error.URLError, OSError, TimeoutError) as exc:
            self.log.debug("Fetch error %s -> %s", url, exc)
            return 0, "", {}, (time.monotonic() - t0) * 1000

    def fetch_all(self, urls: Iterable[str], progress_cb: Optional[Callable[[], None]] = None
                  ) -> List[Tuple[str, int, str, Dict[str, str], float]]:
        urls = list(urls)
        results: List[Tuple[str, int, str, Dict[str, str], float]] = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.max_workers) as ex:
            futures = {ex.submit(self.fetch, u): u for u in urls}
            for fut in concurrent.futures.as_completed(futures):
                u = futures[fut]
                try:
                    s, t, h, ms = fut.result()
                except Exception as exc:  # noqa: BLE001
                    self.log.debug("Fetch task error %s: %s", u, exc)
                    s, t, h, ms = 0, "", {}, 0.0
                results.append((u, s, t, h, ms))
                if progress_cb:
                    progress_cb()
        return results


# =============================================================================
# SECRET SCANNER (regex DB + entropy)
# =============================================================================
DEFAULT_SECRETS: Dict[str, Any] = {
    "patterns": [
        {"id": "aws_access_key", "regex": r"(?<![A-Z0-9])AKIA[0-9A-Z]{16}(?![A-Z0-9])",
         "severity": "critical", "label": "AWS Access Key ID"},
        {"id": "github_pat", "regex": r"ghp_[A-Za-z0-9]{36}",
         "severity": "critical", "label": "GitHub Personal Access Token"},
        {"id": "slack_bot", "regex": r"xoxb-[0-9]+-[0-9]+-[A-Za-z0-9]+",
         "severity": "critical", "label": "Slack Bot Token"},
        {"id": "jwt", "regex": r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
         "severity": "medium", "label": "JWT"},
    ]
}


class SecretScanner:
    def __init__(self, patterns: List[Dict[str, Any]], log: logging.Logger):
        self.log = log
        self.compiled: List[Tuple[Dict[str, Any], re.Pattern[str]]] = []
        for p in patterns:
            try:
                self.compiled.append((p, re.compile(p["regex"])))
            except (re.error, KeyError) as exc:
                self.log.warning("Pattern hatasi atlandi (%s): %s", p.get("id", "?"), exc)
        self.log.info("Secret scanner: %d imza yuklendi", len(self.compiled))

    @classmethod
    def load(cls, path: Optional[str], log: logging.Logger) -> "SecretScanner":
        if path:
            p = Path(path)
            if p.exists():
                try:
                    data = json.loads(p.read_text(encoding="utf-8"))
                    return cls(data.get("patterns", []), log)
                except (OSError, json.JSONDecodeError) as exc:
                    log.error("Secrets DB okunamadi: %s - varsayilana donuluyor", exc)
        sibling = Path(__file__).parent / "secrets_patterns.json"
        if sibling.exists():
            try:
                data = json.loads(sibling.read_text(encoding="utf-8"))
                return cls(data.get("patterns", []), log)
            except (OSError, json.JSONDecodeError) as exc:
                log.warning("secrets_patterns.json okunamadi: %s", exc)
        return cls(DEFAULT_SECRETS["patterns"], log)

    def scan(self, content: str, source_url: str) -> List[Secret]:
        hits: List[Secret] = []
        seen: Set[str] = set()
        # Satir numarasi icin satir basi offset'lerini onceden hesapla
        line_offsets = [0]
        for i, ch in enumerate(content):
            if ch == "\n":
                line_offsets.append(i + 1)

        def line_of(pos: int) -> int:
            # binary search
            lo, hi = 0, len(line_offsets) - 1
            while lo < hi:
                mid = (lo + hi + 1) // 2
                if line_offsets[mid] <= pos:
                    lo = mid
                else:
                    hi = mid - 1
            return lo + 1

        for meta, pat in self.compiled:
            for m in pat.finditer(content):
                value = m.group(meta.get("group", 0)) if meta.get("group") else m.group(0)
                if not value:
                    continue
                min_ent = meta.get("min_entropy", 0)
                ent = shannon_entropy(value)
                if min_ent and ent < min_ent:
                    continue
                vhash = sha256_short(value)
                dedup_key = f"{meta['id']}::{vhash}"
                if dedup_key in seen:
                    continue
                seen.add(dedup_key)
                # Preview: ilk 6 + ... + son 4
                preview = value if len(value) <= 14 else f"{value[:6]}...{value[-4:]}"
                hits.append(Secret(
                    pattern_id=meta["id"],
                    label=meta.get("label", meta["id"]),
                    severity=meta.get("severity", "info"),
                    value_preview=preview,
                    full_value_hash=vhash,
                    entropy=round(ent, 2),
                    source_url=source_url,
                    line_no=line_of(m.start()),
                ))
        return hits


# =============================================================================
# ENDPOINT EXTRACTOR
# =============================================================================
ENDPOINT_PATTERNS: List[Tuple[str, str, str]] = [
    # (pattern_id, regex, method_group)
    ("axios",       r"axios\s*\.\s*(get|post|put|patch|delete|head|options)\s*\(\s*[\"'`]([^\"'`]+)[\"'`]", "1:2"),
    ("axios_obj",   r"axios\s*\(\s*\{[^}]*url\s*:\s*[\"'`]([^\"'`]+)[\"'`][^}]*method\s*:\s*[\"'`](\w+)[\"'`]", "2:1"),
    ("fetch",       r"fetch\s*\(\s*[\"'`]([^\"'`]+)[\"'`]", ":1"),
    ("xhr_open",    r"\.open\s*\(\s*[\"'`](GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)[\"'`]\s*,\s*[\"'`]([^\"'`]+)[\"'`]", "1:2"),
    ("jq_ajax",     r"\$\.(get|post|ajax|getJSON)\s*\(\s*[\"'`]([^\"'`]+)[\"'`]", "1:2"),
    ("apollo",      r"(query|mutation)\s*[A-Za-z0-9_]*\s*[({][^}]{0,400}", ""),  # GraphQL hint
    ("api_literal", r"[\"'`](/(?:api|v\d+|rest|graphql|admin|internal|public|private)/[A-Za-z0-9._\-/{}?=&%]+)[\"'`]", ":1"),
    ("url_field",   r"(?:url|endpoint|baseURL|baseUrl|API_URL|api_url|host)\s*[:=]\s*[\"'`]([^\"'`]+)[\"'`]", ":1"),
    ("route",       r"\.route\s*\(\s*[\"'`]([^\"'`]+)[\"'`]", ":1"),
    ("router_path", r"path\s*:\s*[\"'`](/[^\"'`]+)[\"'`]", ":1"),
]
URL_PATTERN = re.compile(r"https?://[A-Za-z0-9._-]+(?::\d+)?(?:/[A-Za-z0-9._~!\$&'()*+,;=:@/%?#\-]*)?")


class EndpointExtractor:
    def __init__(self, log: logging.Logger):
        self.log = log
        self.compiled: List[Tuple[str, re.Pattern[str], str]] = []
        for pid, rx, mg in ENDPOINT_PATTERNS:
            try:
                self.compiled.append((pid, re.compile(rx), mg))
            except re.error as exc:
                self.log.warning("Endpoint pattern hatasi (%s): %s", pid, exc)

    def extract(self, content: str, source_url: str) -> Tuple[List[Endpoint], Set[str]]:
        endpoints: Dict[str, Endpoint] = {}
        urls: Set[str] = set()
        for pid, pat, mg in self.compiled:
            for m in pat.finditer(content):
                if not mg:
                    continue
                method_idx, path_idx = mg.split(":")
                try:
                    path = m.group(int(path_idx))
                except (IndexError, ValueError):
                    continue
                method = ""
                if method_idx:
                    try:
                        method = m.group(int(method_idx)).upper()
                    except (IndexError, ValueError):
                        method = ""
                ep = Endpoint(path=path[:300], method=method, source_url=source_url, pattern=pid)
                endpoints.setdefault(ep.key(), ep)

        for m in URL_PATTERN.finditer(content):
            urls.add(m.group(0)[:300])
        return list(endpoints.values()), urls


# =============================================================================
# SOURCE MAP DECODER
# =============================================================================
class SourceMapDecoder:
    """Source Map V3 cozucu. sourcesContent varsa orijinal kodu rekonstruct eder.

    VLQ mappings'i decode etmiyor; cunku sourcesContent zaten orijinal kodu icerir
    ve modern bundler'lar (webpack/vite/rollup) bunu standart yayinlar.
    """

    DATA_URI = re.compile(r"data:application/json[^,]*,(.+)", re.IGNORECASE)
    DATA_URI_B64 = re.compile(r"data:application/json[^,]*;base64,(.+)", re.IGNORECASE)

    def __init__(self, fetcher: Fetcher, log: logging.Logger):
        self.fetcher = fetcher
        self.log = log

    def find_url(self, js_content: str) -> str:
        # Son satirlardan '//# sourceMappingURL=' ifadesini ara
        tail = js_content[-2048:]
        m = re.search(r"//[#@]\s*sourceMappingURL\s*=\s*(\S+)", tail)
        return m.group(1).strip() if m else ""

    def decode(self, sourcemap_url: str, base_url: str, js_content: str) -> List[SourceMapFile]:
        raw = ""
        # Inline data URI?
        m = self.DATA_URI_B64.match(sourcemap_url)
        if m:
            try:
                raw = base64.b64decode(m.group(1)).decode("utf-8", errors="ignore")
            except Exception:  # noqa: BLE001
                return []
        elif self.DATA_URI.match(sourcemap_url):
            raw = urllib.parse.unquote(self.DATA_URI.match(sourcemap_url).group(1))
        else:
            abs_url = absolute_url(base_url, sourcemap_url)
            status, text, _, _ = self.fetcher.fetch(abs_url)
            if status != 200 or not text:
                # heuristic: '.map' suffix denemesi
                guess = base_url + ".map"
                status, text, _, _ = self.fetcher.fetch(guess)
                if status != 200:
                    return []
            raw = text

        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            return []
        sources = data.get("sources") or []
        contents = data.get("sourcesContent") or []
        out: List[SourceMapFile] = []
        for i, src in enumerate(sources):
            body = contents[i] if i < len(contents) and contents[i] else ""
            if not body:
                continue
            out.append(SourceMapFile(
                original_path=str(src)[:200],
                line_count=body.count("\n") + 1,
                char_count=len(body),
                content=body,
            ))
        return out


# =============================================================================
# WEBPACK CHUNK PARSER
# =============================================================================
class WebpackChunkParser:
    """Webpack runtime'ında tanimli chunk ID -> hash haritalarini cikarir."""

    PUSH = re.compile(r"webpackChunk[A-Za-z0-9_]*\s*\.\s*push\s*\(\s*\[\s*\[\s*([\"'`])([^\"'`\]]+)\1")
    CHUNK_MAP = re.compile(r"(?:chunkId|e)\s*\)\s*\+\s*[\"']\.([0-9a-f]{6,})[\"']")
    MINI_MAP = re.compile(r"\{([^}]{20,2000})\}\s*\[\s*chunkId\s*\]")
    URL_BUILD = re.compile(r"[\"'`](static/js/[^\"'`]+\.chunk\.js)[\"'`]")

    def __init__(self, log: logging.Logger):
        self.log = log

    def parse(self, content: str, source_url: str) -> List[WebpackChunk]:
        out: List[WebpackChunk] = []
        seen: Set[str] = set()
        for m in self.PUSH.finditer(content):
            cid = m.group(2)
            if cid not in seen:
                seen.add(cid)
                out.append(WebpackChunk(chunk_id=cid, discovered_in=source_url))
        for m in self.URL_BUILD.finditer(content):
            url = m.group(1)
            if url not in seen:
                seen.add(url)
                out.append(WebpackChunk(chunk_id=url, url=url, discovered_in=source_url))
        return out


# =============================================================================
# CRAWLER / ORCHESTRATOR
# =============================================================================
class Engine:
    def __init__(
        self,
        fetcher: Fetcher,
        scanner: SecretScanner,
        ee: EndpointExtractor,
        smap: SourceMapDecoder,
        wp: WebpackChunkParser,
        log: logging.Logger,
        *,
        cross_origin: bool = False,
        max_js: int = 200,
        enable_sourcemap: bool = True,
        enable_chunks: bool = True,
    ):
        self.fetcher = fetcher
        self.scanner = scanner
        self.ee = ee
        self.smap = smap
        self.wp = wp
        self.log = log
        self.cross_origin = cross_origin
        self.max_js = max_js
        self.enable_sourcemap = enable_sourcemap
        self.enable_chunks = enable_chunks

    def run(self, target_url: str, progress, task_html, task_js) -> Report:
        report = Report(target=target_url, started_at=datetime.now(timezone.utc).isoformat())
        t0 = time.monotonic()

        # 1) Hedef HTML
        status, html_text, hdrs, ms = self.fetcher.fetch(target_url)
        progress.update(task_html, advance=1)
        if status != 200 or not html_text:
            self.log.error("Hedef cekilemedi (HTTP %d): %s", status, target_url)
            report.duration_sec = round(time.monotonic() - t0, 2)
            return report
        self.log.info("HTML cekildi: %d byte, %.0fms, Server=%s",
                      len(html_text), ms, hdrs.get("Server", ""))

        # 2) Script kesfi (src + inline)
        parsed = parse_html(html_text)
        inline_assets: List[JSAsset] = []
        for inline in parsed.inline_scripts:
            if len(inline.strip()) < 20:
                continue
            inline_assets.append(JSAsset(
                url=f"{target_url}#inline-{sha256_short(inline)[:8]}",
                size=len(inline),
                status=200,
                inline=True,
                content=inline,
            ))

        # Mutlak URL'e cevir + same-host filtreleme + uniq
        seen: Set[str] = set()
        js_urls: List[str] = []
        for src in parsed.script_srcs:
            absu = absolute_url(target_url, src)
            if not absu or not absu.startswith(("http://", "https://")):
                continue
            if absu in seen:
                continue
            seen.add(absu)
            if not self.cross_origin and not same_host(absu, target_url):
                continue
            js_urls.append(absu)

        # Sayfada referenced 3rd-party JS (CDN'ler) raporlama icin tut
        third_party = []
        for src in parsed.script_srcs:
            absu = absolute_url(target_url, src)
            if absu and not same_host(absu, target_url):
                third_party.append(absu)

        if len(js_urls) > self.max_js:
            self.log.warning("JS URL sayisi (%d) max_js limiti (%d) ile kirpiliyor", len(js_urls), self.max_js)
            js_urls = js_urls[: self.max_js]

        self.log.info("Tespit edilen JS: %d harici, %d inline (3rd-party referans: %d)",
                      len(js_urls), len(inline_assets), len(third_party))
        progress.update(task_js, total=max(1, len(js_urls)))

        # 3) Tum JS'leri paralel cek
        external_assets: List[JSAsset] = []
        if js_urls:
            results = self.fetcher.fetch_all(js_urls, progress_cb=lambda: progress.update(task_js, advance=1))
            for url, status, text, hdrs2, ms2 in results:
                external_assets.append(JSAsset(
                    url=url,
                    size=len(text),
                    status=status,
                    fetch_ms=round(ms2, 1),
                    cross_origin=not same_host(url, target_url),
                    content=text,
                ))

        all_assets = inline_assets + external_assets
        report.assets = [JSAsset(**{k: v for k, v in asdict(a).items() if k != "content"}) for a in all_assets]
        # 'content'i raporda atla ama isleme almak icin all_assets'te tutuyoruz

        # 4) Her asset'i analiz et: endpoints, secrets, source maps, chunks
        all_urls: Set[str] = set()
        endpoint_keys: Set[str] = set()
        for asset in all_assets:
            if not asset.content or asset.status >= 400:
                continue
            # Endpoints + URLs
            eps, urls = self.ee.extract(asset.content, asset.url)
            for ep in eps:
                if ep.key() not in endpoint_keys:
                    endpoint_keys.add(ep.key())
                    report.endpoints.append(ep)
            all_urls.update(urls)
            # Secrets
            secrets = self.scanner.scan(asset.content, asset.url)
            report.secrets.extend(secrets)
            # Source map
            if self.enable_sourcemap and not asset.inline:
                smap_url = self.smap.find_url(asset.content)
                if smap_url:
                    asset.has_sourcemap = True
                    asset.sourcemap_url = smap_url
                    # Raporda da isaretle
                    for rep_a in report.assets:
                        if rep_a.url == asset.url:
                            rep_a.has_sourcemap = True
                            rep_a.sourcemap_url = smap_url
                    smap_files = self.smap.decode(smap_url, asset.url, asset.content)
                    report.sourcemaps.extend(smap_files)
                    self.log.info("Source map: %s -> %d orijinal dosya", asset.url, len(smap_files))
            # Webpack chunks
            if self.enable_chunks:
                report.chunks.extend(self.wp.parse(asset.content, asset.url))

        # 5) External URL filtrele: hedef host disindakileri ayri tut
        for u in all_urls:
            if not same_host(u, target_url):
                report.external_urls.append(u)
        report.external_urls = sorted(set(report.external_urls))[:500]

        report.duration_sec = round(time.monotonic() - t0, 2)
        report.finished_at = datetime.now(timezone.utc).isoformat()
        report.stats = {
            "JS dosyasi (toplam)": len(all_assets),
            "JS dosyasi (inline)": len(inline_assets),
            "JS dosyasi (harici)": len(external_assets),
            "Source map (decoded)": len(report.sourcemaps),
            "Endpoint (uniq)": len(report.endpoints),
            "Secret (uniq)": len(report.secrets),
            "Webpack chunk": len(report.chunks),
            "Harici URL": len(report.external_urls),
            "3rd-party JS referansi": len(third_party),
            "Toplam byte": sum(a.size for a in all_assets),
        }
        return report


# =============================================================================
# REPORTERS
# =============================================================================
SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "": 5}
SEVERITY_COLOR = {"critical": "red", "high": "bright_red", "medium": "yellow", "low": "cyan", "info": "white"}


def render_console(report: Report, console: Console) -> None:
    # Stats panel
    stat_lines = "  ".join(f"[bold cyan]{k}[/bold cyan]=[white]{v}[/white]" for k, v in report.stats.items())
    console.print(Panel(stat_lines, title=f"[bold red]Delidumrul[/bold red]  ::  {report.target}",
                        border_style="red"))

    # Secrets (en kritik)
    if report.secrets:
        tbl = Table(title="Tespit Edilen Secret'lar", border_style="red", show_lines=False)
        tbl.add_column("Sev", style="bold red")
        tbl.add_column("Type", style="cyan")
        tbl.add_column("Preview", style="yellow")
        tbl.add_column("Entropy", style="white", justify="right")
        tbl.add_column("Source", style="dim", max_width=60)
        for s in sorted(report.secrets, key=lambda x: SEVERITY_RANK.get(x.severity, 9)):
            color = SEVERITY_COLOR.get(s.severity, "white")
            tbl.add_row(
                f"[{color}]{s.severity.upper()}[/{color}]",
                s.label,
                s.value_preview,
                f"{s.entropy:.1f}",
                f"{s.source_url}:{s.line_no}",
            )
        console.print(tbl)
    else:
        console.print("[bold green][+] Secret tespit edilmedi.[/bold green]")

    # Endpoints
    if report.endpoints:
        tbl = Table(title=f"Tespit Edilen Endpoint'ler ({len(report.endpoints)})",
                    border_style="cyan", show_lines=False)
        tbl.add_column("Method", style="bold yellow", width=8)
        tbl.add_column("Path", style="white", max_width=70)
        tbl.add_column("Pattern", style="dim")
        for ep in sorted(report.endpoints, key=lambda x: (x.method or "ZZ", x.path))[:80]:
            tbl.add_row(ep.method or "—", ep.path[:80], ep.pattern)
        if len(report.endpoints) > 80:
            tbl.add_row("...", f"({len(report.endpoints) - 80} adet daha)", "—")
        console.print(tbl)

    # Source maps
    if report.sourcemaps:
        tbl = Table(title=f"Source Map ile Rekonstruct Edilen Orijinal Dosyalar ({len(report.sourcemaps)})",
                    border_style="green")
        tbl.add_column("Orijinal Path", style="cyan", max_width=80)
        tbl.add_column("Satir", style="white", justify="right")
        tbl.add_column("Karakter", style="white", justify="right")
        for sm in sorted(report.sourcemaps, key=lambda x: -x.char_count)[:30]:
            tbl.add_row(sm.original_path, str(sm.line_count), str(sm.char_count))
        if len(report.sourcemaps) > 30:
            tbl.add_row(f"... +{len(report.sourcemaps) - 30}", "", "")
        console.print(tbl)


def write_json(report: Report, path: Path) -> None:
    path.write_text(json.dumps(asdict(report), indent=2, ensure_ascii=False), encoding="utf-8")


def write_csv(report: Report, path: Path) -> None:
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["kind", "severity", "label", "value_or_path", "method", "source_url", "extra"])
        for s in report.secrets:
            w.writerow(["secret", s.severity, s.label, s.value_preview, "", s.source_url,
                        f"entropy={s.entropy} hash={s.full_value_hash} line={s.line_no}"])
        for ep in report.endpoints:
            w.writerow(["endpoint", "", ep.pattern, ep.path, ep.method, ep.source_url, ""])
        for sm in report.sourcemaps:
            w.writerow(["sourcemap", "", "reconstructed", sm.original_path, "", "",
                        f"lines={sm.line_count} chars={sm.char_count}"])
        for u in report.external_urls:
            w.writerow(["external_url", "", "url", u, "", "", ""])


def write_html(report: Report, path: Path) -> None:
    css = """
    body{font-family:'JetBrains Mono',Consolas,monospace;background:#0e0e10;color:#e6e1cf;margin:0;padding:24px}
    h1{color:#ff3333;border-bottom:2px solid #333;padding-bottom:8px;margin-bottom:4px}
    h2{color:#39bae6;margin-top:32px;border-left:3px solid #ff3333;padding-left:8px}
    .meta{color:#5c6773;margin-bottom:24px}
    table{width:100%;border-collapse:collapse;font-size:13px;margin-top:8px}
    th{background:#1f2430;color:#ffd580;text-align:left;padding:8px;border-bottom:2px solid #ff3333}
    td{padding:8px;border-bottom:1px solid #1f2430;vertical-align:top}
    tr.sev-critical{background:rgba(255,51,51,.18)}
    tr.sev-high{background:rgba(255,128,64,.12)}
    tr.sev-medium{background:rgba(255,214,102,.10)}
    tr.sev-low{background:rgba(102,217,239,.06)}
    .sev{font-weight:bold;padding:2px 8px;border-radius:3px}
    .sev.critical{background:#ff3333;color:#fff}
    .sev.high{background:#ff7733;color:#fff}
    .sev.medium{background:#ffd580;color:#000}
    .sev.low{background:#66d9ef;color:#000}
    .sev.info{background:#5c6773;color:#fff}
    .mono{font-family:monospace;color:#39bae6;word-break:break-all}
    .dim{color:#5c6773;font-size:12px}
    .stat{display:inline-block;background:#1f2430;padding:8px 16px;margin:4px;border-radius:6px;border-left:3px solid #ff3333}
    .stat b{color:#ffd580;font-size:18px;display:block}
    details{background:#1a1a1d;padding:8px 12px;margin:4px 0;border-radius:4px}
    summary{cursor:pointer;color:#39bae6}
    pre{background:#000;padding:12px;border-radius:4px;overflow:auto;max-height:400px;color:#9ece6a;font-size:11px}
    """
    parts = []
    parts.append(f"<!doctype html><html><head><meta charset='utf-8'>"
                 f"<title>Delidumrul - {html.escape(report.target)}</title><style>{css}</style></head><body>")
    parts.append(f"<h1>Delidumrul Intelligence Report</h1>")
    parts.append(f"<div class='meta'><b>Hedef:</b> <span class='mono'>{html.escape(report.target)}</span> &nbsp;|&nbsp; "
                 f"<b>Baslangic:</b> {html.escape(report.started_at)} &nbsp;|&nbsp; "
                 f"<b>Sure:</b> {report.duration_sec:.2f}s &nbsp;|&nbsp; "
                 f"<b>v{html.escape(report.version)}</b></div>")
    parts.append("<div>" + "".join(
        f"<div class='stat'>{html.escape(k)}<b>{html.escape(str(v))}</b></div>"
        for k, v in report.stats.items()) + "</div>")

    # SECRETS
    parts.append(f"<h2>Secrets ({len(report.secrets)})</h2>")
    if report.secrets:
        parts.append("<table><thead><tr><th>Severity</th><th>Label</th><th>Preview</th>"
                     "<th>Entropy</th><th>Source</th></tr></thead><tbody>")
        for s in sorted(report.secrets, key=lambda x: SEVERITY_RANK.get(x.severity, 9)):
            parts.append(f"<tr class='sev-{s.severity}'>"
                         f"<td><span class='sev {s.severity}'>{html.escape(s.severity.upper())}</span></td>"
                         f"<td>{html.escape(s.label)}</td>"
                         f"<td class='mono'>{html.escape(s.value_preview)}</td>"
                         f"<td>{s.entropy:.1f}</td>"
                         f"<td class='mono dim'>{html.escape(s.source_url)}:{s.line_no}</td></tr>")
        parts.append("</tbody></table>")
    else:
        parts.append("<p class='dim'>Tespit yok.</p>")

    # ENDPOINTS
    parts.append(f"<h2>Endpoints ({len(report.endpoints)})</h2>")
    if report.endpoints:
        parts.append("<table><thead><tr><th>Method</th><th>Path</th><th>Pattern</th>"
                     "<th>Source</th></tr></thead><tbody>")
        for ep in sorted(report.endpoints, key=lambda x: (x.method or "ZZ", x.path)):
            parts.append(f"<tr><td>{html.escape(ep.method or '—')}</td>"
                         f"<td class='mono'>{html.escape(ep.path)}</td>"
                         f"<td>{html.escape(ep.pattern)}</td>"
                         f"<td class='mono dim'>{html.escape(ep.source_url)}</td></tr>")
        parts.append("</tbody></table>")

    # SOURCE MAPS
    if report.sourcemaps:
        parts.append(f"<h2>Source Map Reconstruction ({len(report.sourcemaps)})</h2>")
        for sm in sorted(report.sourcemaps, key=lambda x: -x.char_count)[:40]:
            parts.append(f"<details><summary>{html.escape(sm.original_path)} "
                         f"<span class='dim'>({sm.line_count} satir, {sm.char_count} char)</span></summary>"
                         f"<pre>{html.escape(sm.content[:8000])}{'...' if len(sm.content) > 8000 else ''}</pre>"
                         f"</details>")

    # EXTERNAL URLS
    if report.external_urls:
        parts.append(f"<h2>3rd-party URL'ler ({len(report.external_urls)})</h2><ul>")
        for u in report.external_urls[:200]:
            parts.append(f"<li class='mono'>{html.escape(u)}</li>")
        if len(report.external_urls) > 200:
            parts.append(f"<li class='dim'>... +{len(report.external_urls) - 200}</li>")
        parts.append("</ul>")

    # WEBPACK CHUNKS
    if report.chunks:
        parts.append(f"<h2>Webpack Chunks ({len(report.chunks)})</h2><ul>")
        for c in report.chunks[:100]:
            ev = f" <span class='dim'>← {html.escape(c.discovered_in)}</span>"
            parts.append(f"<li class='mono'>{html.escape(c.chunk_id)}{ev}</li>")
        parts.append("</ul>")

    parts.append("</body></html>")
    path.write_text("".join(parts), encoding="utf-8")


def dump_sourcemaps(report: Report, out_dir: Path, log: logging.Logger) -> None:
    """Source map orijinal dosyalarini diske yaz (path normalize edilir)."""
    out_dir.mkdir(parents=True, exist_ok=True)
    written = 0
    for sm in report.sourcemaps:
        # webpack:///./src/foo.js gibi -> src/foo.js
        clean = re.sub(r"^webpack:///?(\./)?", "", sm.original_path)
        clean = clean.lstrip("/").replace("..", "_dot_")
        if not clean or clean.startswith("node_modules/"):
            continue
        target = out_dir / clean
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(sm.content, encoding="utf-8")
            written += 1
        except OSError as exc:
            log.debug("Yazilamadi (%s): %s", target, exc)
    log.warning("Source map dosyalari yazildi: %d adet -> %s", written, out_dir)


# =============================================================================
# CLI / MAIN
# =============================================================================
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="delidumrul",
        description=f"Delidumrul v{__version__} - JavaScript Intelligence Engine",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
        epilog="Yasal: yalniz izinli sistemlerde kullanin (bug bounty / kapsam dahili / kendi varliklariniz).",
    )
    tgt = p.add_argument_group("Hedef")
    tgt.add_argument("-u", "--url", required=False, help="Hedef URL (https://app.target.com)")
    tgt.add_argument("--cross-origin", action="store_true",
                     help="Hedef host disindaki JS'leri de cek (default: same-host)")
    tgt.add_argument("--max-js", type=int, default=200, help="Max harici JS sayisi")

    http = p.add_argument_group("HTTP")
    http.add_argument("--timeout", type=float, default=10.0, help="Soket zaman asimi (sn)")
    http.add_argument("-w", "--workers", type=int, default=12, help="Eszamanli HTTP iscisi")
    http.add_argument("-U", "--user-agent", default=DEFAULT_UA, help="User-Agent")
    http.add_argument("-c", "--cookie", default="", help="Cookie string ('a=1; b=2')")
    http.add_argument("-H", "--header", action="append", default=[], metavar="K:V",
                      help="Ekstra HTTP header (tekrarlanabilir)")
    http.add_argument("--proxy", help="HTTP/HTTPS proxy (http://127.0.0.1:8080)")
    http.add_argument("--max-size-mb", type=float, default=8.0, help="Maks JS body boyutu (MB)")

    feat = p.add_argument_group("Ozellik anahtarlari")
    feat.add_argument("--no-sourcemap", action="store_true", help="Source map cozmeyi atla")
    feat.add_argument("--no-chunks", action="store_true", help="Webpack chunk parser'i atla")
    feat.add_argument("--secrets-db", help="Harici secrets_patterns.json yolu")

    out = p.add_argument_group("Cikti")
    out.add_argument("-o", "--output", help="Cikti dosyasi (uzantiya gore .json/.csv/.html)")
    out.add_argument("--format", choices=["auto", "json", "csv", "html"], default="auto")
    out.add_argument("--dump-sources", metavar="DIR",
                     help="Source map orijinal dosyalarini diske yaz")

    log = p.add_argument_group("Loglama")
    log.add_argument("-v", "--verbose", action="count", default=0)
    log.add_argument("-q", "--quiet", action="store_true")
    log.add_argument("--no-color", action="store_true")
    log.add_argument("--no-banner", action="store_true")
    log.add_argument("-V", "--version", action="version", version=f"delidumrul {__version__}")
    return p


def resolve_format(args: argparse.Namespace) -> Optional[str]:
    if not args.output:
        return None
    if args.format != "auto":
        return args.format
    ext = Path(args.output).suffix.lower().lstrip(".")
    return ext if ext in {"json", "csv", "html"} else "json"


def parse_headers(items: List[str], log: logging.Logger) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for it in items:
        if ":" not in it:
            log.warning("Gecersiz header (atlandi): %s", it)
            continue
        k, v = it.split(":", 1)
        out[k.strip()] = v.strip()
    return out


def main() -> None:
    args = build_parser().parse_args()
    console, log = build_logger(args.verbose, args.quiet, args.no_color)

    if not args.no_banner and not args.quiet:
        console.print(Panel(BANNER, border_style="red"))

    if not args.url:
        log.error("Hedef belirtilmedi. Kullanim: -u https://target.com")
        sys.exit(1)

    if not args.url.startswith(("http://", "https://")):
        args.url = "https://" + args.url
        log.info("Sema yok - 'https://' eklendi: %s", args.url)

    fetcher = Fetcher(
        timeout=args.timeout,
        max_workers=args.workers,
        user_agent=args.user_agent,
        headers=parse_headers(args.header, log),
        cookies=args.cookie,
        proxy=args.proxy,
        log=log,
        max_size_mb=args.max_size_mb,
    )
    scanner = SecretScanner.load(args.secrets_db, log)
    ee = EndpointExtractor(log)
    smap = SourceMapDecoder(fetcher, log)
    wp = WebpackChunkParser(log)
    engine = Engine(
        fetcher, scanner, ee, smap, wp, log,
        cross_origin=args.cross_origin,
        max_js=args.max_js,
        enable_sourcemap=not args.no_sourcemap,
        enable_chunks=not args.no_chunks,
    )

    with Progress(
        SpinnerColumn(style="cyan"),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(style="red", complete_style="green"),
        TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
        TextColumn("[dim]({task.completed}/{task.total})[/dim]"),
        TextColumn("[bold cyan]{task.elapsed:.1f}s[/bold cyan]"),
        console=console,
        transient=False,
        disable=args.quiet,
    ) as progress:
        t_html = progress.add_task("[bold yellow]Hedef HTML cekiliyor", total=1)
        t_js = progress.add_task("[bold cyan]JS bundle'lar isleniyor", total=1)
        try:
            report = engine.run(args.url, progress, t_html, t_js)
        except KeyboardInterrupt:
            log.warning("Kullanici komutuyla kesildi")
            sys.exit(130)

    if not args.quiet:
        render_console(report, console)

    fmt = resolve_format(args)
    if fmt and args.output:
        out_path = Path(args.output)
        try:
            {"json": write_json, "csv": write_csv, "html": write_html}[fmt](report, out_path)
            log.warning("Rapor yazildi: %s (%s)", out_path, fmt)
        except OSError as exc:
            log.error("Cikti yazilamadi: %s", exc)
            sys.exit(3)

    if args.dump_sources and report.sourcemaps:
        dump_sourcemaps(report, Path(args.dump_sources), log)


if __name__ == "__main__":
    main()
