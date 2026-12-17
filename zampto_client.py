from __future__ import annotations

import base64
import json
import logging
import random
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlparse

import httpx
from playwright.sync_api import (
    BrowserContext,
    Frame,
    Locator,
    Page,
    Route,
    TimeoutError as PlaywrightTimeoutError,
    sync_playwright,
)

logger = logging.getLogger(__name__)

DASH_BASE_URL = "https://dash.zampto.net"

# 拦截 Google AdSense 广告与 #google_vignette 插页脚本（不拦截 Cloudflare / hCaptcha）
AD_BLOCK_DOMAINS = (
    "googlesyndication.com",
    "doubleclick.net",
    "googleadservices.com",
    "adservice.google.",
    "adtrafficquality.google",
    "fundingchoicesmessages.google.com",
    "googletagservices.com",
    "google-analytics.com",
)

# 注入反检测脚本 + 捕获 hcaptcha.render 注册的回调函数（支持匿名回调）
STEALTH_AND_HOOK_INIT_SCRIPT = r"""
(() => {
  try {
    Object.defineProperty(navigator, 'webdriver', { get: () => undefined });
  } catch (e) {}

  try {
    if (!window.chrome) {
      window.chrome = { runtime: {} };
    }
  } catch (e) {}

  try {
    Object.defineProperty(navigator, 'languages', { get: () => ['en-US', 'en'] });
  } catch (e) {}

  // Hook hcaptcha.render 以记录所有注册的 callback
  window.__hcaptcha_callbacks = [];
  const wrapHcaptcha = (obj) => {
    if (!obj || obj.__hooked_by_keeper) return obj;
    try {
      const origRender = obj.render;
      if (typeof origRender === 'function') {
        obj.render = function(container, params) {
          if (params && typeof params.callback === 'function') {
            window.__hcaptcha_callbacks.push(params.callback);
          }
          return origRender.apply(this, arguments);
        };
      }
      obj.__hooked_by_keeper = true;
    } catch (e) {}
    return obj;
  };

  let _hcaptcha = window.hcaptcha ? wrapHcaptcha(window.hcaptcha) : undefined;
  try {
    Object.defineProperty(window, 'hcaptcha', {
      configurable: true,
      get() { return _hcaptcha; },
      set(val) { _hcaptcha = wrapHcaptcha(val); }
    });
  } catch (e) {}
})();
"""


@dataclass
class ServerResult:
    server_id: str
    renew_status: str = "未执行"
    renew_ok: bool = False
    expiry_text: str = ""
    power_status: str = "未检查"
    console_ok: bool = False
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


def _sanitize_filename(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", text).strip("_") or "account"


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
    raise ValueError(f"Account '{account.get('name') or account.get('email') or 'unknown'}' missing server_id / server_ids")


def _safe_screenshot(page: Page, path: Path, full_page: bool = False) -> str | None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        page.screenshot(path=str(path), full_page=full_page)
        return str(path)
    except Exception as exc:  # noqa: BLE001
        logger.warning("Failed to capture screenshot %s: %s", path, exc)
        return None


def _block_ad_routes(route: Route) -> None:
    url = route.request.url.lower()
    if any(domain in url for domain in AD_BLOCK_DOMAINS):
        route.abort()
        return
    route.continue_()


def _dismiss_vignette_if_present(page: Page) -> bool:
    """If #google_vignette still appeared, navigate to the clean URL and return True."""
    if "#google_vignette" in page.url:
        clean_url = page.url.split("#google_vignette", 1)[0]
        logger.info("Detected #google_vignette overlay, navigating to clean URL: %s", clean_url)
        page.goto(clean_url, wait_until="domcontentloaded", timeout=45000)
        page.wait_for_timeout(2000)
        return True
    return False


def _human_click_point(page: Page, x: float, y: float) -> None:
    """Move mouse with human-like trajectory and slight jitter before clicking."""
    start_x = max(10.0, x - random.uniform(120, 260))
    start_y = max(10.0, y - random.uniform(60, 180))
    target_x = x + random.uniform(-3.0, 3.0)
    target_y = y + random.uniform(-3.0, 3.0)

    page.mouse.move(start_x, start_y)
    page.wait_for_timeout(random.randint(120, 280))
    page.mouse.move(target_x, target_y, steps=random.randint(12, 24))
    page.wait_for_timeout(random.randint(120, 300))
    page.mouse.down()
    page.wait_for_timeout(random.randint(50, 120))
    page.mouse.up()


def _solve_captcha_via_api(
    provider: str,
    api_key: str,
    captcha_type: str,
    website_url: str,
    sitekey: str,
    timeout_s: float = 120.0,
) -> str | None:
    """
    Solve hCaptcha or Turnstile via external captcha API.
    Supported providers: 'capsolver', 'yescaptcha', '2captcha'.
    """
    provider_norm = provider.strip().lower()
    if not provider_norm or not api_key:
        return None

    endpoints = {
        "capsolver": "https://api.capsolver.com",
        "yescaptcha": "https://api.yescaptcha.com",
        "2captcha": "https://api.2captcha.com",
    }
    base_url = endpoints.get(provider_norm)
    if not base_url:
        logger.warning("Unsupported CAPTCHA_PROVIDER '%s' (supported: capsolver, yescaptcha, 2captcha)", provider)
        return None

    if captcha_type == "hcaptcha":
        task_type = "HCaptchaTaskProxyLess" if provider_norm == "capsolver" else "HCaptchaTaskProxyless"
    elif captcha_type == "turnstile":
        task_type = "AntiTurnstileTaskProxyLess" if provider_norm == "capsolver" else "TurnstileTaskProxyless"
    else:
        raise ValueError(f"Unsupported captcha_type: {captcha_type}")

    logger.info("Requesting %s solution via %s (sitekey=%s)...", captcha_type, provider_norm, sitekey)
    create_payload = {
        "clientKey": api_key,
        "task": {
            "type": task_type,
            "websiteURL": website_url,
            "websiteKey": sitekey,
        },
    }

    try:
        with httpx.Client(timeout=30.0) as client:
            resp = client.post(f"{base_url}/createTask", json=create_payload)
            resp.raise_for_status()
            data = resp.json()
            if data.get("errorId", 0) != 0:
                logger.error("Captcha createTask failed (%s): %s", provider_norm, data)
                return None

            # Some providers return solution immediately
            if data.get("status") == "ready" and data.get("solution"):
                sol = data["solution"]
                return sol.get("gRecaptchaResponse") or sol.get("token")

            task_id = data.get("taskId")
            if not task_id:
                logger.error("Captcha createTask returned no taskId: %s", data)
                return None

            deadline = time.monotonic() + timeout_s
            while time.monotonic() < deadline:
                time.sleep(3.0)
                poll_resp = client.post(
                    f"{base_url}/getTaskResult",
                    json={"clientKey": api_key, "taskId": task_id},
                )
                poll_resp.raise_for_status()
                poll_data = poll_resp.json()
                if poll_data.get("errorId", 0) != 0:
                    logger.error("Captcha getTaskResult error (%s): %s", provider_norm, poll_data)
                    return None
                if poll_data.get("status") == "ready":
                    sol = poll_data.get("solution") or {}
                    token = sol.get("gRecaptchaResponse") or sol.get("token")
                    if token:
                        logger.info("Successfully solved %s via %s.", captcha_type, provider_norm)
                        return str(token)
                    logger.error("Captcha solution missing token field: %s", poll_data)
                    return None
            logger.error("Timed out waiting for %s solution from %s.", captcha_type, provider_norm)
            return None
    except Exception as exc:  # noqa: BLE001
        logger.error("Captcha API request failed (%s): %s", provider_norm, exc)
        return None


def _get_turnstile_token(page: Page) -> str:
    try:
        val = page.evaluate(
            """() => {
                const el = document.querySelector('input[name="cf-turnstile-response"], textarea[name="cf-turnstile-response"]');
                return el ? (el.value || '').trim() : '';
            }"""
        )
        return str(val or "")
    except Exception:  # noqa: BLE001
        return ""


def _handle_cloudflare_turnstile(
    page: Page,
    captcha_provider: str = "",
    captcha_api_key: str = "",
) -> bool:
    """Detect and solve Cloudflare Turnstile on login page."""
    logger.info("Checking for Cloudflare Turnstile...")
    has_widget = page.locator(
        '.cf-turnstile, iframe[src*="challenges.cloudflare.com"], input[name="cf-turnstile-response"]'
    ).count() > 0
    if not has_widget:
        return True

    # Wait briefly to see if Turnstile auto-completes
    for _ in range(5):
        if _get_turnstile_token(page):
            logger.info("Cloudflare Turnstile token auto-acquired.")
            return True
        page.wait_for_timeout(1000)

    # Attempt clicking the Turnstile checkbox
    target_box = None
    iframe_loc = page.locator('iframe[src*="challenges.cloudflare.com"]').first
    if iframe_loc.count() > 0:
        try:
            iframe_loc.scroll_into_view_if_needed(timeout=3000)
            target_box = iframe_loc.bounding_box()
        except Exception:  # noqa: BLE001
            target_box = None

    if not target_box:
        container_loc = page.locator(".cf-turnstile").first
        if container_loc.count() > 0:
            try:
                target_box = container_loc.bounding_box()
            except Exception:  # noqa: BLE001
                target_box = None

    if target_box and target_box["width"] > 20 and target_box["height"] > 20:
        click_x = target_box["x"] + min(32.0, target_box["width"] * 0.15)
        click_y = target_box["y"] + target_box["height"] / 2.0
        logger.info("Clicking Turnstile checkbox at (%.1f, %.1f)", click_x, click_y)
        _human_click_point(page, click_x, click_y)

        for _ in range(15):
            if _get_turnstile_token(page):
                logger.info("Cloudflare Turnstile token acquired.")
                return True
            page.wait_for_timeout(1000)

    # Optional API fallback if checkbox click didn't yield token
    if captcha_provider and captcha_api_key:
        sitekey = page.evaluate(
            """() => {
                const el = document.querySelector('.cf-turnstile[data-sitekey], [data-sitekey]');
                return el ? el.getAttribute('data-sitekey') : '';
            }"""
        )
        if sitekey:
            token = _solve_captcha_via_api(
                captcha_provider, captcha_api_key, "turnstile", page.url, str(sitekey)
            )
            if token:
                page.evaluate(
                    """(tok) => {
                        document.querySelectorAll('input[name="cf-turnstile-response"], textarea[name="cf-turnstile-response"]').forEach(el => {
                            el.value = tok;
                            el.dispatchEvent(new Event('input', { bubbles: true }));
                            el.dispatchEvent(new Event('change', { bubbles: true }));
                        });
                        const w = document.querySelector('.cf-turnstile[data-callback]');
                        if (w) {
                            const cbName = w.getAttribute('data-callback');
                            if (cbName && typeof window[cbName] === 'function') {
                                window[cbName](tok);
                            }
                        }
                    }""",
                    token,
                )
                return True

    return bool(_get_turnstile_token(page))


def _ensure_logged_in(
    page: Page,
    account: dict[str, Any],
    account_name: str,
    shot_dir: Path,
    captcha_provider: str = "",
    captcha_api_key: str = "",
) -> None:
    """Verify existing session or perform email/password login."""
    page.goto(f"{DASH_BASE_URL}/servers", wait_until="domcontentloaded", timeout=45000)
    page.wait_for_timeout(2500)
    _dismiss_vignette_if_present(page)

    if "/auth/login" not in page.url:
        logger.info("Existing session is active for %s", account_name)
        return

    email = str(account.get("email") or "").strip()
    password = str(account.get("password") or "").strip()
    if not email or not password:
        raise RuntimeError("Session 已失效且未配置 email/password，请更新 storage_state 或登录凭据")

    logger.info("Session not active; submitting login form for %s", account_name)
    page.locator('input[type="email"], input[name="email"]').first.fill(email)
    page.locator('input[type="password"], input[name="password"]').first.fill(password)

    _handle_cloudflare_turnstile(page, captcha_provider, captcha_api_key)

    login_btn = page.locator('button[type="submit"], button:has-text("Login"), button:has-text("Sign In")').first
    login_btn.click()

    try:
        page.wait_for_url(lambda url: "/auth/login" not in url, timeout=30000)
    except PlaywrightTimeoutError as exc:
        safe_name = _sanitize_filename(account_name)
        _safe_screenshot(page, shot_dir / f"login_blocked_{safe_name}.png", full_page=True)
        raise RuntimeError(
            "登录未跳转，可能触发 Cloudflare Turnstile 人机验证或账号密码有误，请查看截图或改用有效的 storage_state"
        ) from exc


def _extract_expiry(body_text: str) -> str:
    patterns = [
        r"Expiry\s*\(Next Renewal\)\s*:\s*([^\n]+)",
        r"Next Renewal\s*:\s*([^\n]+)",
        r"Expires?\s*(?:in|:)\s*([^\n]+)",
    ]
    for pat in patterns:
        match = re.search(pat, body_text, re.IGNORECASE)
        if match:
            return match.group(1).strip()
    return ""


def _get_hcaptcha_token(page: Page) -> str:
    try:
        token = page.evaluate(
            """() => {
                const selectors = [
                    'textarea[name="h-captcha-response"]',
                    'input[name="h-captcha-response"]',
                    'textarea[name="g-recaptcha-response"]'
                ];
                for (const sel of selectors) {
                    const els = document.querySelectorAll(sel);
                    for (const el of els) {
                        if (el.value && el.value.trim().length > 20) {
                            return el.value.trim();
                        }
                    }
                }
                try {
                    if (window.hcaptcha && typeof window.hcaptcha.getResponse === 'function') {
                        const r = window.hcaptcha.getResponse();
                        if (r && r.trim().length > 20) return r.trim();
                    }
                } catch (e) {}
                return '';
            }"""
        )
        return str(token or "")
    except Exception:  # noqa: BLE001
        return ""


def _extract_hcaptcha_sitekey(page: Page) -> str:
    try:
        sitekey = page.evaluate(
            """() => {
                const el = document.querySelector('.h-captcha[data-sitekey], [data-hcaptcha-widget-id][data-sitekey]');
                if (el) return el.getAttribute('data-sitekey') || '';
                const iframes = document.querySelectorAll('iframe[src*="hcaptcha.com"]');
                for (const ifr of iframes) {
                    const m = (ifr.src || '').match(/[#?&]sitekey=([0-9a-fA-F-]+)/);
                    if (m) return m[1];
                }
                return '';
            }"""
        )
        if sitekey:
            return str(sitekey)
    except Exception:  # noqa: BLE001
        pass

    for frame in page.frames:
        if "hcaptcha.com" in frame.url:
            m = re.search(r"[#?&]sitekey=([0-9a-fA-F-]+)", frame.url)
            if m:
                return m.group(1)
    return ""


def _is_hcaptcha_challenge_visible(page: Page) -> bool:
    """Check whether hCaptcha popped up an actually visible interactive image challenge."""
    try:
        return bool(
            page.evaluate(
                """() => {
                    const iframes = document.querySelectorAll('iframe[src*="hcaptcha.com"]');
                    for (const ifr of iframes) {
                        const src = ifr.src || '';
                        if (!src.includes('frame=challenge') && !src.includes('bframe')) continue;
                        const rect = ifr.getBoundingClientRect();
                        if (rect.width < 180 || rect.height < 180) continue;
                        let cur = ifr;
                        let visible = true;
                        while (cur && cur.nodeType === 1) {
                            const style = window.getComputedStyle(cur);
                            if (
                                style.display === 'none' ||
                                style.visibility === 'hidden' ||
                                parseFloat(style.opacity || '1') < 0.1
                            ) {
                                visible = false;
                                break;
                            }
                            cur = cur.parentElement;
                        }
                        if (visible) return true;
                    }
                    return false;
                }"""
            )
        )
    except Exception:  # noqa: BLE001
        return False


def _inject_hcaptcha_token_and_submit(page: Page, token: str) -> None:
    """Inject solved hCaptcha token into DOM, invoke callbacks, and click modal confirm if present."""
    page.evaluate(
        """(tok) => {
            const selectors = [
                'textarea[name="h-captcha-response"]',
                'input[name="h-captcha-response"]',
                'textarea[name="g-recaptcha-response"]',
                'input[name="g-recaptcha-response"]'
            ];
            for (const sel of selectors) {
                document.querySelectorAll(sel).forEach(el => {
                    el.value = tok;
                    el.dispatchEvent(new Event('input', { bubbles: true }));
                    el.dispatchEvent(new Event('change', { bubbles: true }));
                });
            }

            let invoked = false;
            if (Array.isArray(window.__hcaptcha_callbacks)) {
                for (const cb of window.__hcaptcha_callbacks) {
                    try {
                        cb(tok);
                        invoked = true;
                    } catch (e) {}
                }
            }

            if (!invoked) {
                document.querySelectorAll('.h-captcha[data-callback], [data-sitekey][data-callback]').forEach(el => {
                    const cbName = el.getAttribute('data-callback');
                    if (cbName && typeof window[cbName] === 'function') {
                        try { window[cbName](tok); } catch (e) {}
                    }
                });
            }
        }""",
        token,
    )
    page.wait_for_timeout(1500)

    # If the modal still has a visible confirm/submit button, click it
    submit_btn = page.locator(
        '.modal button[type="submit"], '
        '[role="dialog"] button[type="submit"], '
        '.modal button:has-text("Renew"), '
        '.modal button:has-text("Confirm"), '
        '.modal button:has-text("Submit"), '
        '[role="dialog"] button:has-text("Renew"), '
        '[role="dialog"] button:has-text("Confirm")'
    ).first
    try:
        if submit_btn.count() > 0 and submit_btn.is_visible() and submit_btn.is_enabled():
            submit_btn.click()
            page.wait_for_timeout(3000)
    except Exception:  # noqa: BLE001
        pass


def _handle_renew_hcaptcha(
    page: Page,
    captcha_provider: str = "",
    captcha_api_key: str = "",
) -> tuple[bool, str]:
    """
    Handle hCaptcha modal triggered by Renew Server.
    Returns (solved_ok, status_message).
    """
    checkbox_iframe = page.locator(
        'iframe[src*="hcaptcha.com"][src*="frame=checkbox"], iframe[title*="hCaptcha" i], iframe[src*="hcaptcha.com"]'
    ).first

    if checkbox_iframe.count() == 0:
        return True, "已点击 Renew Server（未触发 hCaptcha）"

    logger.info("Detected hCaptcha modal on Renew Server, attempting to solve...")
    try:
        checkbox_iframe.wait_for(state="visible", timeout=8000)
    except PlaywrightTimeoutError:
        return True, "已点击 Renew Server"

    # 1. Try clicking the checkbox first (may pass directly without image challenge)
    box = checkbox_iframe.bounding_box()
    if box and box["width"] > 20 and box["height"] > 20:
        click_x = box["x"] + min(28.0, box["width"] * 0.12)
        click_y = box["y"] + box["height"] / 2.0
        logger.info("Clicking hCaptcha checkbox at (%.1f, %.1f)", click_x, click_y)
        _human_click_point(page, click_x, click_y)

        # Wait up to 8s to see if it passes or opens an image challenge
        for _ in range(8):
            page.wait_for_timeout(1000)
            if _get_hcaptcha_token(page):
                logger.info("hCaptcha passed via checkbox click.")
                _inject_hcaptcha_token_and_submit(page, _get_hcaptcha_token(page))
                return True, "已通过 hCaptcha 并提交 Renew Server"
            if checkbox_iframe.count() == 0 or not checkbox_iframe.is_visible():
                logger.info("hCaptcha modal closed automatically after checkbox click.")
                return True, "已通过 hCaptcha 并完成 Renew Server"
            if _is_hcaptcha_challenge_visible(page):
                logger.warning("hCaptcha popped up an interactive image challenge.")
                break

    # 2. If interactive image challenge appeared (or token not obtained), try Captcha API
    if captcha_provider and captcha_api_key:
        sitekey = _extract_hcaptcha_sitekey(page)
        if not sitekey:
            return False, "触发 hCaptcha 图片验证，但未能提取到 sitekey"
        token = _solve_captcha_via_api(
            provider=captcha_provider,
            api_key=captcha_api_key,
            captcha_type="hcaptcha",
            website_url=page.url,
            sitekey=sitekey,
        )
        if token:
            _inject_hcaptcha_token_and_submit(page, token)
            page.wait_for_timeout(3000)
            return True, f"已通过 {captcha_provider} 自动完成 hCaptcha 并提交 Renew"
        return False, f"触发 hCaptcha 图片验证，且 {captcha_provider} 打码失败"

    return False, "触发 hCaptcha 图片验证（需配置 CAPTCHA_API_KEY 或人工处理）"


def _renew_server(
    page: Page,
    account_name: str,
    server_id: str,
    shot_dir: Path,
    result: ServerResult,
    captcha_provider: str = "",
    captcha_api_key: str = "",
) -> None:
    url = f"{DASH_BASE_URL}/server?id={server_id}"
    logger.info("[%s] Opening server page: %s", account_name, url)
    page.goto(url, wait_until="domcontentloaded", timeout=45000)
    page.wait_for_timeout(3000)
    _dismiss_vignette_if_present(page)

    expiry_before = _extract_expiry(page.inner_text("body"))

    renew_btn = page.locator('button:has-text("Renew Server"), a:has-text("Renew Server")').first
    if renew_btn.count() > 0 and renew_btn.is_visible():
        if renew_btn.is_enabled():
            renew_btn.scroll_into_view_if_needed()
            renew_btn.click()
            page.wait_for_timeout(3000)
            _dismiss_vignette_if_present(page)

            hcaptcha_present = (
                page.locator('iframe[src*="hcaptcha.com"], .h-captcha').count() > 0
            )
            if hcaptcha_present:
                solved_ok, status_msg = _handle_renew_hcaptcha(
                    page, captcha_provider=captcha_provider, captcha_api_key=captcha_api_key
                )
                result.renew_ok = solved_ok
                result.renew_status = status_msg
            else:
                page.wait_for_timeout(3000)
                result.renew_ok = True
                result.renew_status = "已点击 Renew Server"
        else:
            result.renew_ok = True
            result.renew_status = "Renew 按钮当前不可用（尚未到续期窗口）"
    else:
        result.renew_ok = False
        result.renew_status = "未找到 Renew Server 按钮"

    # Re-read updated Expiry text
    body_text = page.inner_text("body")
    expiry_after = _extract_expiry(body_text) or expiry_before
    if expiry_after:
        result.expiry_text = expiry_after
        if expiry_before and expiry_after != expiry_before and not result.renew_ok:
            result.renew_ok = True
            result.renew_status = f"续期成功（到期时间已更新: {expiry_before} -> {expiry_after}）"

    safe_name = _sanitize_filename(account_name)
    shot = _safe_screenshot(page, shot_dir / f"renew_{safe_name}_{server_id}.png", full_page=True)
    if shot:
        result.screenshots.append(shot)


def _is_dash_list_or_detail_url(url: str) -> bool:
    parsed = urlparse(url)
    if parsed.netloc.lower() != "dash.zampto.net":
        return False
    return parsed.path.rstrip("/") in {"", "/servers", "/server"}


def _locate_console_trigger_on_server_page(page: Page) -> Locator | None:
    """On /server?id=..., locate the Console or Control Panel button."""
    candidates = [
        page.locator('a:has-text("Console"), button:has-text("Console")').first,
        page.locator('a:has-text("Control Panel"), button:has-text("Control Panel")').first,
    ]
    for loc in candidates:
        try:
            if loc.count() > 0 and loc.is_visible():
                return loc
        except Exception:  # noqa: BLE001
            continue
    return None


def _locate_console_trigger_on_servers_list(page: Page, server_id: str) -> Locator | None:
    card = (
        page.locator(
            f'div:has-text("#{server_id}"), article:has-text("#{server_id}"), section:has-text("#{server_id}")'
        )
        .filter(has=page.locator('a:has-text("Console"), button:has-text("Console")'))
        .last
    )
    trigger = card.locator('a:has-text("Console"), button:has-text("Console")').first
    try:
        if trigger.count() > 0:
            return trigger
    except Exception:  # noqa: BLE001
        pass
    return None


def _open_console_page(
    context: BrowserContext,
    page: Page,
    server_id: str,
) -> tuple[Page | None, bool]:
    """
    Open the server's Console page reliably, avoiding #google_vignette traps.
    Returns (console_page, opened_new_tab).
    """
    # Strategy 1: Try Console / Control Panel directly on the already-open /server?id=... page
    # Strategy 2: Fall back to /servers list card
    sources = [
        ("server_detail", f"{DASH_BASE_URL}/server?id={server_id}"),
        ("servers_list", f"{DASH_BASE_URL}/servers"),
    ]

    for source_name, source_url in sources:
        for attempt in range(2):
            if not page.url.startswith(source_url):
                page.goto(source_url, wait_until="domcontentloaded", timeout=45000)
                page.wait_for_timeout(2500)
            _dismiss_vignette_if_present(page)

            if source_name == "server_detail":
                trigger = _locate_console_trigger_on_server_page(page)
            else:
                trigger = _locate_console_trigger_on_servers_list(page, server_id)

            if trigger is None:
                break

            # If trigger is an <a> with a direct external/console href, record it as fallback
            direct_href = ""
            try:
                href_val = trigger.get_attribute("href")
                if href_val and not href_val.startswith(("#", "javascript:")):
                    direct_href = urljoin(page.url, href_val)
            except Exception:  # noqa: BLE001
                pass

            console_page: Page = page
            opened_new_tab = False
            try:
                trigger.scroll_into_view_if_needed(timeout=3000)
                with context.expect_page(timeout=6000) as new_page_info:
                    trigger.click()
                console_page = new_page_info.value
                opened_new_tab = True
            except PlaywrightTimeoutError:
                console_page = page

            try:
                console_page.wait_for_load_state("domcontentloaded", timeout=25000)
            except PlaywrightTimeoutError:
                pass
            console_page.wait_for_timeout(3000)

            # If vignette intercepted the click, clear it and retry (or open direct_href)
            if "#google_vignette" in console_page.url:
                _dismiss_vignette_if_present(console_page)
                if direct_href and not _is_dash_list_or_detail_url(direct_href):
                    logger.info("Navigating directly to Console URL: %s", direct_href)
                    console_page.goto(direct_href, wait_until="domcontentloaded", timeout=30000)
                    console_page.wait_for_timeout(3000)
                else:
                    if opened_new_tab and not console_page.is_closed():
                        console_page.close()
                    logger.info("Vignette intercepted Console click (attempt %d), retrying...", attempt + 1)
                    continue

            # Verify we actually left dash.zampto.net/servers or /server
            if not _is_dash_list_or_detail_url(console_page.url):
                return console_page, opened_new_tab

            # If click didn't navigate away, try direct_href if available
            if direct_href and not _is_dash_list_or_detail_url(direct_href):
                logger.info("Click stayed on dashboard; navigating directly to %s", direct_href)
                console_page.goto(direct_href, wait_until="domcontentloaded", timeout=30000)
                console_page.wait_for_timeout(3000)
                if not _is_dash_list_or_detail_url(console_page.url):
                    return console_page, opened_new_tab

            if opened_new_tab and not console_page.is_closed():
                console_page.close()

    return None, False


def _detect_console_power_state(console_page: Page) -> str:
    """
    Detect power state on Pterodactyl / Zampto console page.
    Returns one of: 'online', 'offline', 'starting', 'login_required', 'unknown'.
    """
    current_url = console_page.url.lower()
    if "/auth/login" in current_url or "/login" in current_url:
        return "login_required"

    body_text = ""
    try:
        body_text = console_page.inner_text("body")
    except Exception:  # noqa: BLE001
        pass

    start_btn = console_page.locator('button:has-text("Start")').first
    stop_btn = console_page.locator('button:has-text("Stop"), button:has-text("Kill")').first
    restart_btn = console_page.locator('button:has-text("Restart")').first

    start_exists = start_btn.count() > 0 and start_btn.is_visible()
    stop_exists = stop_btn.count() > 0 and stop_btn.is_visible()
    restart_exists = restart_btn.count() > 0 and restart_btn.is_visible()

    start_enabled = start_exists and start_btn.is_enabled()
    stop_enabled = stop_exists and stop_btn.is_enabled()
    restart_enabled = restart_exists and restart_btn.is_enabled()

    # Pterodactyl classic button logic:
    # - Online/Running: Start is disabled, Stop/Restart are enabled
    # - Offline: Start is enabled, Stop is disabled
    if re.search(r"\bStarting\b", body_text, re.IGNORECASE):
        return "starting"
    if (stop_enabled or restart_enabled) and not start_enabled:
        return "online"
    if start_enabled and (not stop_enabled):
        return "offline"

    # Text fallback
    if re.search(r"\b(Running|Online)\b", body_text, re.IGNORECASE):
        return "online"
    if re.search(r"\bOffline\b", body_text, re.IGNORECASE):
        return "offline"

    return "unknown"


def _check_and_start_console(
    context: BrowserContext,
    page: Page,
    account_name: str,
    server_id: str,
    shot_dir: Path,
    result: ServerResult,
) -> None:
    logger.info("[%s] Checking console status for server #%s", account_name, server_id)
    console_page, opened_new_tab = _open_console_page(context, page, server_id)

    if console_page is None:
        result.console_ok = False
        result.power_status = "未能进入 Console 页面（未找到入口或跳转被拦截）"
        safe_name = _sanitize_filename(account_name)
        shot = _safe_screenshot(page, shot_dir / f"console_fail_{safe_name}_{server_id}.png", full_page=False)
        if shot:
            result.screenshots.append(shot)
        return

    try:
        logger.info("[%s] Entered console URL: %s", account_name, console_page.url)

        # Wait for power buttons / WebSocket status to render (up to 18s)
        state = "unknown"
        for _ in range(9):
            console_page.wait_for_timeout(2000)
            state = _detect_console_power_state(console_page)
            if state != "unknown":
                break

        # Extra wait to let Pterodactyl WebSocket settle if just connected
        if state in {"offline", "unknown"}:
            console_page.wait_for_timeout(3000)
            state = _detect_console_power_state(console_page)

        if state == "login_required":
            result.console_ok = False
            result.power_status = "Console 需要重新登录面板（SSO 未自动登录）"
        elif state == "offline":
            start_btn = console_page.locator('button:has-text("Start")').first
            if start_btn.count() > 0 and start_btn.is_visible() and start_btn.is_enabled():
                start_btn.click()
                console_page.wait_for_timeout(7000)
                after_state = _detect_console_power_state(console_page)
                result.console_ok = True
                if after_state in {"online", "starting"}:
                    result.power_status = f"检测到 Offline，已点击 Start 启动（当前: {after_state}）"
                else:
                    result.power_status = "检测到 Offline，已点击 Start 启动"
            else:
                result.console_ok = False
                result.power_status = "检测到 Offline，但 Start 按钮不可点击"
        elif state == "online":
            result.console_ok = True
            result.power_status = "服务器运行中（Online）"
        elif state == "starting":
            result.console_ok = True
            result.power_status = "服务器启动中（Starting）"
        else:
            result.console_ok = False
            result.power_status = f"已打开 Console，但未能识别运行状态（URL: {console_page.url}）"

        safe_name = _sanitize_filename(account_name)
        shot = _safe_screenshot(console_page, shot_dir / f"console_{safe_name}_{server_id}.png", full_page=False)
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
    captcha_provider: str = "",
    captcha_api_key: str = "",
) -> KeepAliveReport:
    account_name = str(account.get("name") or account.get("email") or "unnamed")
    server_ids = _extract_server_ids(account)
    shot_dir = Path(screenshot_dir)
    shot_dir.mkdir(parents=True, exist_ok=True)

    # Allow per-account captcha config to override global env
    eff_captcha_provider = str(account.get("captcha_provider") or captcha_provider or "").strip()
    eff_captcha_api_key = str(account.get("captcha_api_key") or captcha_api_key or "").strip()

    report = KeepAliveReport(
        account_name=account_name,
        success=True,
        egress_ip=egress_ip,
    )

    storage_state = _parse_storage_state(account.get("storage_state"))
    launch_kwargs: dict[str, Any] = {
        "headless": headless,
        "args": [
            "--disable-blink-features=AutomationControlled",
            "--no-sandbox",
            "--disable-dev-shm-usage",
            "--disable-infobars",
            "--window-size=1366,900",
        ],
    }
    if proxy_url:
        launch_kwargs["proxy"] = {"server": proxy_url}

    with sync_playwright() as p:
        browser = p.chromium.launch(**launch_kwargs)
        chrome_ver = browser.version or "131.0.0.0"
        user_agent = (
            f"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
            f"(KHTML, like Gecko) Chrome/{chrome_ver} Safari/537.36"
        )

        context_kwargs: dict[str, Any] = {
            "viewport": {"width": 1366, "height": 900},
            "user_agent": user_agent,
            "timezone_id": account.get("timezone", "UTC"),
            "locale": account.get("locale", "en-US"),
        }
        if storage_state:
            context_kwargs["storage_state"] = storage_state

        context = browser.new_context(**context_kwargs)
        context.add_init_script(STEALTH_AND_HOOK_INIT_SCRIPT)
        context.route("**/*", _block_ad_routes)

        page = context.new_page()
        try:
            _ensure_logged_in(
                page=page,
                account=account,
                account_name=account_name,
                shot_dir=shot_dir,
                captcha_provider=eff_captcha_provider,
                captcha_api_key=eff_captcha_api_key,
            )

            for sid in server_ids:
                srv_result = ServerResult(server_id=sid)
                try:
                    _renew_server(
                        page=page,
                        account_name=account_name,
                        server_id=sid,
                        shot_dir=shot_dir,
                        result=srv_result,
                        captcha_provider=eff_captcha_provider,
                        captcha_api_key=eff_captcha_api_key,
                    )
                    _check_and_start_console(
                        context=context,
                        page=page,
                        account_name=account_name,
                        server_id=sid,
                        shot_dir=shot_dir,
                        result=srv_result,
                    )
                    if not srv_result.renew_ok or not srv_result.console_ok:
                        report.success = False
                except Exception as exc:  # noqa: BLE001
                    logger.exception("[%s] Error processing server #%s", account_name, sid)
                    srv_result.error = str(exc)
                    report.success = False
                    safe_name = _sanitize_filename(account_name)
                    err_shot = _safe_screenshot(page, shot_dir / f"error_{safe_name}_{sid}.png", full_page=True)
                    if err_shot:
                        srv_result.screenshots.append(err_shot)
                report.servers.append(srv_result)
                report.screenshots.extend(srv_result.screenshots)
        except Exception as exc:  # noqa: BLE001
            logger.exception("[%s] Fatal keepalive error", account_name)
            report.success = False
            report.error = str(exc)
            safe_name = _sanitize_filename(account_name)
            blocked_shot = shot_dir / f"login_blocked_{safe_name}.png"
            if blocked_shot.exists():
                report.screenshots.append(str(blocked_shot))
            else:
                err_shot = _safe_screenshot(page, shot_dir / f"fatal_{safe_name}.png", full_page=True)
                if err_shot:
                    report.screenshots.append(err_shot)
        finally:
            context.close()
            browser.close()

    return report
