from __future__ import annotations

import base64
import json
import logging
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from playwright.sync_api import BrowserContext, Page, TimeoutError as PlaywrightTimeoutError, sync_playwright

logger = logging.getLogger(__name__)

DASH_BASE_URL = "https://dash.zampto.net"


@dataclass
class ServerResult:
    server_id: str
    renew_status: str = "未执行"
    expiry_text: str = ""
    power_status: str = "未检查"
    screenshots: list[str] = field(default_factory=list)
    error: str | None = None


@dataclass
class KeepAliveReport:
    account_name: str
    success: bool
    egress_ip: str
    servers: list[ServerResult] = field(default_factory=list)
    screenshots: list[str] = field(default_factory=list)
    error: str | None = None


def _parse_storage_state(raw_state: Any) -> dict[str, Any] | None:
    if not raw_state:
        return None
    if isinstance(raw_state, dict):
        return raw_state
    if isinstance(raw_state, str):
        stripped = raw_state.strip()
        if stripped.startswith("{"):
            return json.loads(stripped)
        decoded = base64.b64decode(stripped).decode("utf-8")
        return json.loads(decoded)
    return None


def _extract_server_ids(account: dict[str, Any]) -> list[str]:
    if "server_ids" in account and account["server_ids"]:
        return [str(sid).strip() for sid in account["server_ids"] if str(sid).strip()]
    if "server_id" in account and str(account["server_id"]).strip():
        return [str(account["server_id"]).strip()]
    raise ValueError(f"Account '{account.get('name', 'unknown')}' missing server_id / server_ids")


def _safe_screenshot(page: Page, path: Path, full_page: bool = False) -> str | None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        page.screenshot(path=str(path), full_page=full_page)
        return str(path)
    except Exception as exc:  # noqa: BLE001
        logger.warning("Failed to capture screenshot %s: %s", path, exc)
        return None


def _ensure_logged_in(page: Page, account: dict[str, Any], shot_dir: Path) -> None:
    """Verify existing session or perform email/password login."""
    page.goto(f"{DASH_BASE_URL}/servers", wait_until="domcontentloaded", timeout=45000)
    page.wait_for_timeout(3000)

    if "/auth/login" not in page.url:
        logger.info("Existing session is active for %s", account["name"])
        return

    email = account.get("email", "").strip()
    password = account.get("password", "").strip()
    if not email or not password:
        raise RuntimeError("Session 已失效且未配置 email/password，请更新 storage_state 或登录凭据")

    logger.info("Session not active; submitting login form for %s", account["name"])
    page.locator('input[type="email"], input[name="email"]').first.fill(email)
    page.locator('input[type="password"], input[name="password"]').first.fill(password)

    # Wait briefly in case Cloudflare Turnstile auto-completes normally
    page.wait_for_timeout(4000)
    login_btn = page.locator('button[type="submit"], button:has-text("Login")').first
    login_btn.click()

    try:
        page.wait_for_url(lambda url: "/auth/login" not in url, timeout=30000)
    except PlaywrightTimeoutError as exc:
        _safe_screenshot(page, shot_dir / f"login_blocked_{account['name']}.png", full_page=True)
        raise RuntimeError(
            "登录未跳转，可能触发 Cloudflare Turnstile 人机验证或账号密码有误，请查看截图或改用有效的 storage_state"
        ) from exc


def _renew_server(page: Page, account_name: str, server_id: str, shot_dir: Path, result: ServerResult) -> None:
    url = f"{DASH_BASE_URL}/server?id={server_id}"
    logger.info("[%s] Opening server page: %s", account_name, url)
    page.goto(url, wait_until="domcontentloaded", timeout=45000)
    page.wait_for_timeout(3000)

    renew_btn = page.locator('button:has-text("Renew Server"), a:has-text("Renew Server")').first
    if renew_btn.count() > 0 and renew_btn.is_visible():
        if renew_btn.is_enabled():
            renew_btn.scroll_into_view_if_needed()
            renew_btn.click()
            page.wait_for_timeout(5000)
            result.renew_status = "已点击 Renew Server"
        else:
            result.renew_status = "Renew 按钮当前不可用（可能尚未到续期窗口）"
    else:
        result.renew_status = "未找到 Renew Server 按钮"

    # Try to read updated Expiry text
    body_text = page.inner_text("body")
    match = re.search(r"Expiry\s*\(Next Renewal\)\s*:\s*([^\n]+)", body_text, re.IGNORECASE)
    if match:
        result.expiry_text = match.group(1).strip()

    shot = _safe_screenshot(page, shot_dir / f"renew_{account_name}_{server_id}.png", full_page=True)
    if shot:
        result.screenshots.append(shot)


def _check_and_start_console(
    context: BrowserContext,
    page: Page,
    account_name: str,
    server_id: str,
    shot_dir: Path,
    result: ServerResult,
) -> None:
    logger.info("[%s] Checking console status for server #%s", account_name, server_id)
    page.goto(f"{DASH_BASE_URL}/servers", wait_until="domcontentloaded", timeout=45000)
    page.wait_for_timeout(3000)

    # Locate the server card containing #<server_id> and its Console button/link
    card = (
        page.locator(
            f'div:has-text("#{server_id}"), article:has-text("#{server_id}"), section:has-text("#{server_id}")'
        )
        .filter(has=page.locator('a:has-text("Console"), button:has-text("Console")'))
        .last
    )
    console_trigger = card.locator('a:has-text("Console"), button:has-text("Console")').first

    if console_trigger.count() == 0:
        result.power_status = "未在 Servers List 中找到 Console 入口"
        return

    console_page: Page = page
    opened_new_tab = False
    try:
        with context.expect_page(timeout=8000) as new_page_info:
            console_trigger.click()
        console_page = new_page_info.value
        opened_new_tab = True
    except PlaywrightTimeoutError:
        console_page = page

    try:
        console_page.wait_for_load_state("domcontentloaded", timeout=30000)
        console_page.wait_for_timeout(6000)

        page_text = console_page.inner_text("body")
        is_offline = bool(re.search(r"\bOffline\b", page_text, re.IGNORECASE))

        if is_offline:
            start_btn = console_page.locator('button:has-text("Start")').first
            if start_btn.count() > 0 and start_btn.is_visible() and start_btn.is_enabled():
                start_btn.click()
                console_page.wait_for_timeout(6000)
                result.power_status = "检测到 Offline，已点击 Start 启动"
            else:
                result.power_status = "检测到 Offline，但 Start 按钮不可点击"
        elif re.search(r"\b(Running|Online|Starting)\b", page_text, re.IGNORECASE):
            result.power_status = "服务器运行中（Online）"
        else:
            result.power_status = "已打开 Console（未能识别明确状态，请查看截图）"

        shot = _safe_screenshot(console_page, shot_dir / f"console_{account_name}_{server_id}.png", full_page=False)
        if shot:
            result.screenshots.append(shot)
    finally:
        if opened_new_tab and not console_page.is_closed():
            console_page.close()


def run_keepalive(
    account: dict[str, Any],
    proxy_url: str | None,
    egress_ip: str,
    screenshot_dir: str | Path,
    headless: bool = True,
) -> KeepAliveReport:
    account_name = str(account.get("name") or account.get("email") or "unnamed")
    server_ids = _extract_server_ids(account)
    shot_dir = Path(screenshot_dir)
    shot_dir.mkdir(parents=True, exist_ok=True)

    report = KeepAliveReport(
        account_name=account_name,
        success=True,
        egress_ip=egress_ip,
    )

    storage_state = _parse_storage_state(account.get("storage_state"))
    launch_kwargs: dict[str, Any] = {"headless": headless}
    if proxy_url:
        launch_kwargs["proxy"] = {"server": proxy_url}

    context_kwargs: dict[str, Any] = {
        "viewport": {"width": 1366, "height": 900},
        "timezone_id": account.get("timezone", "UTC"),
        "locale": account.get("locale", "en-US"),
    }
    if storage_state:
        context_kwargs["storage_state"] = storage_state

    with sync_playwright() as p:
        browser = p.chromium.launch(**launch_kwargs)
        context = browser.new_context(**context_kwargs)
        page = context.new_page()
        try:
            _ensure_logged_in(page, account, shot_dir)

            for sid in server_ids:
                srv_result = ServerResult(server_id=sid)
                try:
                    _renew_server(page, account_name, sid, shot_dir, srv_result)
                    _check_and_start_console(context, page, account_name, sid, shot_dir, srv_result)
                except Exception as exc:  # noqa: BLE001
                    logger.exception("[%s] Error processing server #%s", account_name, sid)
                    srv_result.error = str(exc)
                    report.success = False
                    err_shot = _safe_screenshot(page, shot_dir / f"error_{account_name}_{sid}.png", full_page=True)
                    if err_shot:
                        srv_result.screenshots.append(err_shot)
                report.servers.append(srv_result)
                report.screenshots.extend(srv_result.screenshots)
        except Exception as exc:  # noqa: BLE001
            logger.exception("[%s] Fatal keepalive error", account_name)
            report.success = False
            report.error = str(exc)
            blocked_shot = shot_dir / f"login_blocked_{account_name}.png"
            if blocked_shot.exists():
                report.screenshots.append(str(blocked_shot))
            else:
                err_shot = _safe_screenshot(page, shot_dir / f"fatal_{account_name}.png", full_page=True)
                if err_shot:
                    report.screenshots.append(err_shot)
        finally:
            context.close()
            browser.close()

    return report
