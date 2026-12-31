"""
Looks up the newest version of a mod and downloads its patch.

Only GitHub releases and GameBanana are contacted. Every request and redirect must be https to a
host on that source's list, and a download is kept only when its published checksum matches.
"""
from __future__ import annotations

import hashlib
import html
import json
import os
import re
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass
from pathlib import Path, PurePosixPath
from typing import Any, Callable, Optional
from urllib.parse import urlparse

from app_paths import APP_VERSION
from mods.catalogue import SOURCE_GAMEBANANA, SOURCE_GITHUB, Mod
from mods.patching import PATCH_EXTENSIONS, PatchError, Progress

HOSTS: dict[str, frozenset[str]] = {
    SOURCE_GITHUB: frozenset(
        {
            "api.github.com",
            "github.com",
            "objects.githubusercontent.com",
            "release-assets.githubusercontent.com",
        }
    ),
    SOURCE_GAMEBANANA: frozenset({"gamebanana.com", "files.gamebanana.com"}),
}
_MAX_DOWNLOAD = 8 * 1024**3
_MAX_JSON = 8 * 1024 * 1024
_ALLOWED_FILES = (*PATCH_EXTENSIONS, ".zip", ".7z")

SAVES_BREAK = "break"
SAVES_KEEP = "keep"
SAVES_UNKNOWN = "unknown"


class FetchError(PatchError):
    """The mod's site couldn't be used. The message says what to do instead."""


@dataclass(frozen=True)
class Release:
    version: str
    file_name: str
    url: str
    size: int
    # "md5" or "sha256"
    hash_name: str
    hash_value: str
    published: str = ""
    notes: str = ""

    def to_json(self) -> dict[str, Any]:
        return asdict(self)


def release_from_json(raw: dict[str, Any]) -> Release:
    return Release(**{k: raw[k] for k in Release.__dataclass_fields__ if k in raw})


def _check_url(url: str, hosts: frozenset[str]) -> str:
    parsed = urlparse(url)
    if parsed.scheme != "https" or parsed.username or parsed.port not in (None, 443):
        raise FetchError("The mod's site gave an unsafe link, so it was blocked.")
    if (parsed.hostname or "").lower() not in hosts:
        raise FetchError(f"The mod's site tried to send the download to {parsed.hostname}, so it was blocked.")
    return url


class _CheckedRedirects(urllib.request.HTTPRedirectHandler):
    def __init__(self, hosts: frozenset[str]) -> None:
        self._hosts = hosts

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        _check_url(newurl, self._hosts)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _open(url: str, hosts: frozenset[str], accept: str = "*/*"):
    _check_url(url, hosts)
    opener = urllib.request.build_opener(_CheckedRedirects(hosts))
    request = urllib.request.Request(url, headers={"User-Agent": f"GameVaultScout/{APP_VERSION}", "Accept": accept})
    try:
        return opener.open(request, timeout=30)
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            raise FetchError("The mod's page has no release there any more. Open its page to check.") from exc
        if exc.code in (403, 429):
            raise FetchError("The mod's site is limiting requests right now. Try again later.") from exc
        raise FetchError(f"The mod's site answered with an error ({exc.code}). Try again later.") from exc
    except (urllib.error.URLError, OSError) as exc:
        raise FetchError("Couldn't reach the mod's site. Check your connection.") from exc


def _get_json(url: str, hosts: frozenset[str]) -> Any:
    with _open(url, hosts, "application/json") as resp:
        raw = resp.read(_MAX_JSON + 1)
    try:
        if len(raw) > _MAX_JSON:
            raise ValueError
        return json.loads(raw.decode("utf-8"))
    except ValueError as exc:
        raise FetchError("The mod's site sent something unexpected. Open its page instead.") from exc


def _plain(text: str) -> str:
    text = re.sub(r"<(?:br|/p|/li|/h\d|/div)[^>]*>", "\n", text or "", flags=re.IGNORECASE)
    text = html.unescape(re.sub(r"<[^>]+>", "", text))
    return re.sub(r"\n\s*\n+", "\n\n", re.sub(r"[ \t\xa0]+", " ", text)).strip()[:20000]


def _version_in(text: str) -> str:
    match = re.search(r"(?<![\d.])[vV]?(\d+(?:[._]\d+)+[a-z]?)", text) or re.search(
        r"(?<![a-zA-Z\d])[vV](\d{1,2})(?![\d.])", text
    )
    return match.group(1).replace("_", ".") if match else ""


def parse_gamebanana(mod: Mod, data: dict[str, Any]) -> Release:
    wanted = re.compile(mod.source["file_regex"], re.IGNORECASE)
    files = [f for f in data.get("_aFiles") or [] if isinstance(f, dict) and wanted.search(str(f.get("_sFile", "")))]
    if not files:
        raise FetchError("The mod's page doesn't list a patch file this app recognises. Open its page instead.")
    newest = max(files, key=lambda f: int(f.get("_tsDateAdded") or 0))
    scan = str(newest.get("_sAvResult") or newest.get("_sAvastAvResult") or "").lower()
    if scan != "clean":
        raise FetchError("GameBanana hasn't marked the newest file as virus-free, so it won't be downloaded.")
    name = str(newest["_sFile"])
    return Release(
        version=str(newest.get("_sVersion") or data.get("_sVersion") or _version_in(name) or "unknown").lstrip("vV"),
        file_name=name,
        url=str(newest.get("_sDownloadUrl") or ""),
        size=int(newest.get("_nFilesize") or 0),
        hash_name="md5",
        hash_value=str(newest.get("_sMd5Checksum") or "").lower(),
        published=str(newest.get("_tsDateAdded") or ""),
        notes=_plain(str(data.get("_sText") or "")),
    )


def parse_github(mod: Mod, data: dict[str, Any]) -> Release:
    wanted = re.compile(mod.source["file_regex"], re.IGNORECASE)
    files = [a for a in data.get("assets") or [] if isinstance(a, dict) and wanted.search(str(a.get("name", "")))]
    if not files:
        raise FetchError("The newest release has no patch file this app recognises. Open its page instead.")
    asset = files[0]
    digest = str(asset.get("digest") or "")
    return Release(
        version=str(data.get("tag_name") or data.get("name") or "unknown").lstrip("vV"),
        file_name=str(asset["name"]),
        url=str(asset.get("browser_download_url") or ""),
        size=int(asset.get("size") or 0),
        hash_name="sha256",
        hash_value=digest.removeprefix("sha256:").lower() if digest.startswith("sha256:") else "",
        published=str(data.get("published_at") or ""),
        notes=_plain(str(data.get("body") or "")),
    )


def latest_release(mod: Mod) -> Release:
    if mod.source_type == SOURCE_GAMEBANANA:
        hosts = HOSTS[SOURCE_GAMEBANANA]
        data = _get_json(f"https://gamebanana.com/apiv11/Mod/{int(mod.source['mod_id'])}/ProfilePage", hosts)
        release = parse_gamebanana(mod, data)
    elif mod.source_type == SOURCE_GITHUB:
        hosts = HOSTS[SOURCE_GITHUB]
        data = _get_json(f"https://api.github.com/repos/{mod.source['repo']}/releases/latest", hosts)
        release = parse_github(mod, data)
    else:
        raise FetchError("This mod's site doesn't allow automatic checks. Open its page to look for a new version.")
    _check_url(release.url, hosts)
    return release


def download(
    mod: Mod, release: Release, dest: Path, progress: Optional[Progress] = None,
    opener: Callable[..., Any] = _open,
) -> Path:
    """Save the release's file into `dest`. A file whose checksum doesn't match is deleted."""
    name = PurePosixPath(release.file_name.replace("\\", "/")).name
    name = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", name).strip(" .")
    if not name.lower().endswith(_ALLOWED_FILES):
        raise FetchError("That download isn't a patch file, so it was blocked.")
    if not re.fullmatch(r"[0-9a-f]{32}|[0-9a-f]{64}", release.hash_value):
        raise FetchError("The mod's site published no checksum for this file. Download it from its page instead.")
    if release.size > _MAX_DOWNLOAD:
        raise FetchError("That download is far too large to be a patch, so it was blocked.")
    dest.mkdir(parents=True, exist_ok=True)
    target = dest / name
    part = dest / f"{name}.part"
    hasher = hashlib.new(release.hash_name)
    done = 0
    try:
        with opener(release.url, HOSTS[mod.source_type]) as resp, open(part, "wb") as out:
            total = int(resp.headers.get("Content-Length") or 0) or release.size
            while chunk := resp.read(1024 * 1024):
                done += len(chunk)
                if done > _MAX_DOWNLOAD:
                    raise FetchError("That download is far too large to be a patch, so it was stopped.")
                out.write(chunk)
                hasher.update(chunk)
                if progress:
                    progress(done, max(total, done))
        if hasher.hexdigest() != release.hash_value:
            raise FetchError("The download didn't match its published checksum, so it was deleted. Try again.")
        os.replace(part, target)
    except OSError as exc:
        raise FetchError("The download stopped before it finished. Try again.") from exc
    finally:
        part.unlink(missing_ok=True)
    return target


_SAVE_WORD = r"(?:saves?|save[ -]?files?|save[ -]?games?|save[ -]?data|savestates?)"
_SAME_SENTENCE = r"(?:[^.\n]|\.(?=\d))"  # a dot inside a version number doesn't end the sentence
_BREAKS = re.compile(
    rf"(?:(?:old|existing|previous|earlier|older|prior|your)\s+(?:\w+\s+){{0,2}}{_SAVE_WORD}{_SAME_SENTENCE}{{0,60}}"
    rf"(?:not (?:be )?(?:compatible|work|carry|transfer|supported)|won'?t|incompatible|no longer|break|corrupt|lost)"
    rf"|(?:incompatible|not compatible){_SAME_SENTENCE}{{0,40}}{_SAVE_WORD}"
    rf"|(?:new|fresh)\s+(?:save|game)\s+(?:file\s+)?(?:is\s+)?(?:required|needed|necessary)"
    rf"|(?:must|need to|have to|should)\s+(?:start|begin|create|make)\s+(?:a\s+)?(?:new|fresh)\s+(?:save|game|file))",
    re.IGNORECASE,
)
_KEEPS = re.compile(
    rf"(?:{_SAVE_WORD}{_SAME_SENTENCE}{{0,60}}(?:(?:are|is|remain|still|fully)\s+(?:\w+\s+)?compatible|will (?:still )?(?:work|carry)|carry over)"
    rf"|(?<!in)(?<!not )compatible with{_SAME_SENTENCE}{{0,30}}{_SAVE_WORD})",
    re.IGNORECASE,
)


def save_outlook(notes: str) -> str:
    """What the mod's own notes say about old saves. Silence counts as unknown, never as safe."""
    if _BREAKS.search(notes):
        return SAVES_BREAK
    if _KEEPS.search(notes):
        return SAVES_KEEP
    return SAVES_UNKNOWN
