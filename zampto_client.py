from __future__ import annotations

import base64
import json
import logging
import random
import re
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlparse

import httpx

try:
    from patchright.sync_api import (
        BrowserContext,
        Locator,
        Page,
        TimeoutError as PlaywrightTimeoutError,
        sync_playwright,
    )

    USING_PATCHRIGHT = True
except ImportError:
    from playwright.sync_api import (
        BrowserContext,
        Locator,
        Page,
        TimeoutError as PlaywrightTimeoutError,
        sync_playwright,
    )

    USING_PATCHRIGHT = False

logger = logging.getLogger(__name__)

DASH_BASE_URL = "https://dash.zampto.net"

_NO_ARG = object()

# 仅在配置了打码 API 时注入，用于捕获 hcaptcha.render 注册的匿名回调函数
HCAPTCHA_CALLBACK_HOOK_SCRIPT = r"""
(() => {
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


def _eval_page_world(page: Page, expression: str, arg: Any = _NO_ARG) -> Any:
    """Evaluate JS in the page's main world (handles Patchright's isolated_context default)."""
    if USING_PATCHRIGHT:
        if arg is _NO_ARG:
            return page.evaluate(expression, isolated_context=False)
        return page.evaluate(expression, arg, isolated_context=False)
    if arg is _NO_ARG:
        return page.evaluate(expression)
    return page.evaluate(expression, arg)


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


def _apply_storage_state(context: BrowserContext, storage_state: dict[str, Any]) -> None:
    """Restore cookies and localStorage into a persistent BrowserContext."""
    cookies = storage_state.get("cookies")
    if isinstance(cookies, list) and cookies:
        context.add_cookies(cookies)

    origins = storage_state.get("origins")
    if isinstance(origins, list):
        origin_map: dict[str, list[dict[str, str]]] = {}
        for item in origins:
            if not isinstance(item, dict):
                continue
            origin = str(item.get("origin") or "").strip()
            ls_items = item.get("localStorage")
            if origin and isinstance(ls_items, list) and ls_items:
                origin_map[origin] = ls_items

        if origin_map:
            payload = json.dumps(origin_map, ensure_ascii=False)
            context.add_init_script(
                f"""(() => {{
                    const map = {payload};
                    const items = map[window.location.origin];
                    if (!items) return;
                    if (window.sessionStorage.getItem('__zampto_ls_restored')) return;
                    for (const entry of items) {{
                        try {{
                            if (entry && typeof entry.name === 'string') {{
                                window.localStorage.setItem(entry.name, String(entry.value ?? ''));
                            }}
                        }} catch (e) {{}}
                    }}
                    try {{ window.sessionStorage.setItem('__zampto_ls_restored', '1'); }} catch (e) {{}}
                }})();"""
            )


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


def _dismiss_vignette_if_present(page: Page) -> bool:
    """If #google_vignette appeared, navigate to the clean URL and return True."""
    if "#google_vignette" in page.url:
        clean_url = page.url.split("#google_vignette", 1)[0]
        logger.info("Detected #google_vignette overlay, navigating to clean URL: %s", clean_url)
        page.goto(clean_url, wait_until="domcontentloaded", timeout=45000)
        page.wait_for_timeout(2000)
        return True
    return False


def _dismiss_adblock_overlay(page: Page) -> bool:
    """Remove Zampto's #adblocker-overlay modal if triggered (e.g. by upstream DNS ad blocking)."""
    try:
        removed = page.evaluate(
            """() => {
                const el = document.getElementById('adblocker-overlay');
                if (el) {
                    el.remove();
                    if (document.body) document.body.style.overflow = '';
                    if (document.documentElement) document.documentElement.style.overflow = '';
                    return true;
                }
                return false;
            }"""
        )
        if removed:
            logger.warning("Detected and removed #adblocker-overlay modal.")
        return bool(removed)
    except Exception:  # noqa: BLE001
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


def _is_turnstile_unavailable(page: Page) -> bool:
    try:
        body_text = page.inner_text("body")
        return "security verification is temporarily unavailable" in body_text.lower()
    except Exception:  # noqa: BLE001
        return False


def _handle_cloudflare_turnstile(
    page: Page,
    captcha_provider: str = "",
    captcha_api_key: str = "",
) -> bool:
    """Detect and solve Cloudflare Turnstile on login page."""
    logger.info("Checking for Cloudflare Turnstile...")
    if _is_turnstile_unavailable(page):
        logger.warning("Turnstile reported 'Security verification is temporarily unavailable'.")
        return False

    has_widget = (
        page.locator(
            '.cf-turnstile, iframe[src*="challenges.cloudflare.com"], input[name="cf-turnstile-response"]'
        ).count()
        > 0
    )
    if not has_widget:
        return True

    # Wait briefly to see if Turnstile auto-completes
    for _ in range(5):
        if _get_turnstile_token(page):
            logger.info("Cloudflare Turnstile token auto-acquired.")
            return True
        if _is_turnstile_unavailable(page):
            logger.warning("Turnstile switched to temporarily unavailable while auto-checking.")
            return False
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

        for _ in range(18):
            if _get_turnstile_token(page):
                logger.info("Cloudflare Turnstile token acquired.")
                return True
            if _is_turnstile_unavailable(page):
                logger.warning("Turnstile became temporarily unavailable after click.")
                return False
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
                _eval_page_world(
                    page,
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


def _locate_login_submit_button(page: Page) -> Locator:
    """Prefer form submit button before falling back to text-matched Login/Sign In buttons."""
    candidates = [
        page.locator('button[type="submit"]').first,
        page.get_by_role("button", name=re.compile(r"^(Login|Sign In)$", re.IGNORECASE)).first,
        page.locator('button:has-text("Login"), button:has-text("Sign In")').first,
    ]
    for loc in candidates:
        try:
            if loc.count() > 0 and loc.is_visible():
                return loc
        except Exception:  # noqa: BLE001
            continue
    return candidates[0]


def _ensure_logged_in(
    page: Page,
    account: dict[str, Any],
    account_name: str,
    shot_dir: Path,
    captcha_provider: str = "",
    captcha_api_key: str = "",
) -> None:
    """Verify existing session or perform email/password login with verification reload retries."""
    def _on_request_failed(req: Any) -> None:
        url = getattr(req, "url", "")
        if any(k in url for k in ("challenges.cloudflare.com", "hcaptcha.com", "turnstile")):
            logger.warning("[%s] Verification resource failed: %s (%s)", account_name, url, req.failure)

    page.on("requestfailed", _on_request_failed)
    try:
        page.goto(f"{DASH_BASE_URL}/servers", wait_until="domcontentloaded", timeout=45000)
        page.wait_for_timeout(2500)
        _dismiss_vignette_if_present(page)
        _dismiss_adblock_overlay(page)

        if "/auth/login" not in page.url:
            logger.info("Existing session is active for %s", account_name)
            return

        email = str(account.get("email") or "").strip()
        password = str(account.get("password") or "").strip()
        if not email or not password:
            raise RuntimeError("Session 已失效且未配置 email/password，请更新 storage_state 或登录凭据")

        safe_name = _sanitize_filename(account_name)
        max_attempts = 3
        last_reason = "登录未跳转，可能触发 Cloudflare Turnstile 人机验证或账号密码有误，请查看截图或改用有效的 storage_state"

        for attempt in range(1, max_attempts + 1):
            logger.info("[%s] Submitting login form (attempt %d/%d)", account_name, attempt, max_attempts)
            if attempt > 1:
                page.reload(wait_until="domcontentloaded", timeout=45000)
                _dismiss_vignette_if_present(page)
                if "/auth/login" not in page.url:
                    logger.info("Session became active after reload for %s", account_name)
                    return

            # 等待 Turnstile iframe、自动通过的 token 或“暂时不可用”提示出现
            wait_deadline = time.monotonic() + 12.0
            while time.monotonic() < wait_deadline:
                if _is_turnstile_unavailable(page) or _get_turnstile_token(page):
                    break
                iframe_loc = page.locator('iframe[src*="challenges.cloudflare.com"]').first
                try:
                    if iframe_loc.count() > 0 and iframe_loc.is_visible():
                        break
                except Exception:  # noqa: BLE001
                    pass
                page.wait_for_timeout(500)
            page.wait_for_timeout(1500)

            if _is_turnstile_unavailable(page):
                last_reason = (
                    "登录页 Cloudflare Turnstile 验证组件不可用"
                    "（Security verification is temporarily unavailable），"
                    "请检查代理节点/出口 IP 风控状态或改用有效的 storage_state"
                )
                logger.warning("[%s] Turnstile unavailable on attempt %d/%d", account_name, attempt, max_attempts)
                if attempt < max_attempts:
                    page.wait_for_timeout(3000)
                    continue
                _safe_screenshot(page, shot_dir / f"login_blocked_{safe_name}.png", full_page=True)
                raise RuntimeError(last_reason)

            page.locator('input[type="email"], input[name="email"]').first.fill(email)
            page.locator('input[type="password"], input[name="password"]').first.fill(password)

            turnstile_ok = _handle_cloudflare_turnstile(page, captcha_provider, captcha_api_key)
            if not turnstile_ok:
                if _is_turnstile_unavailable(page):
                    last_reason = (
                        "点击后 Cloudflare Turnstile 验证被拒或不可用"
                        "（Security verification is temporarily unavailable），"
                        "请更换更干净的代理出口 IP、补全对应 timezone 或改用有效的 storage_state"
                    )
                else:
                    last_reason = "未能通过登录页 Cloudflare Turnstile 验证，请查看截图、检查代理或改用有效的 storage_state"
                logger.warning("[%s] Turnstile not solved on attempt %d/%d", account_name, attempt, max_attempts)
                if attempt < max_attempts:
                    page.wait_for_timeout(2500)
                    continue
                _safe_screenshot(page, shot_dir / f"login_blocked_{safe_name}.png", full_page=True)
                raise RuntimeError(last_reason)

            login_btn = _locate_login_submit_button(page)
            login_btn.click()

            try:
                page.wait_for_url(lambda url: "/auth/login" not in url, timeout=30000)
                return
            except PlaywrightTimeoutError:
                last_reason = "点击登录后未跳转，可能验证已失效或账号密码有误，请查看截图或改用有效的 storage_state"
                if attempt < max_attempts:
                    logger.warning(
                        "[%s] Login did not redirect on attempt %d/%d, retrying...",
                        account_name,
                        attempt,
                        max_attempts,
                    )
                    continue

        _safe_screenshot(page, shot_dir / f"login_blocked_{safe_name}.png", full_page=True)
        raise RuntimeError(last_reason)
    finally:
        try:
            page.remove_listener("requestfailed", _on_request_failed)
        except Exception:  # noqa: BLE001
            pass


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
        token = _eval_page_world(
            page,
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
            }""",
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
    """Inject solved hCaptcha token into DOM, invoke main-world callbacks, and click modal confirm if present."""
    _dismiss_adblock_overlay(page)
    _eval_page_world(
        page,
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
    _dismiss_adblock_overlay(page)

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
    challenge_detected = False
    _dismiss_adblock_overlay(page)
    box = checkbox_iframe.bounding_box()
    if box and box["width"] > 20 and box["height"] > 20:
        click_x = box["x"] + min(28.0, box["width"] * 0.12)
        click_y = box["y"] + box["height"] / 2.0
        logger.info("Clicking hCaptcha checkbox at (%.1f, %.1f)", click_x, click_y)
        _human_click_point(page, click_x, click_y)

        for _ in range(15):
            page.wait_for_timeout(1000)
            tok = _get_hcaptcha_token(page)
            if tok:
                logger.info("hCaptcha passed via checkbox click.")
                _inject_hcaptcha_token_and_submit(page, tok)
                return True, "已通过 hCaptcha 并提交 Renew Server"
            if checkbox_iframe.count() == 0 or not checkbox_iframe.is_visible():
                logger.info("hCaptcha modal closed automatically after checkbox click.")
                return True, "已通过 hCaptcha 并完成 Renew Server"
            if _is_hcaptcha_challenge_visible(page):
                challenge_detected = True
                logger.warning("hCaptcha popped up an interactive image challenge.")
                break

    # 2. If interactive image challenge appeared (or token not obtained), try Captcha API
    if captcha_provider and captcha_api_key:
        sitekey = _extract_hcaptcha_sitekey(page)
        if not sitekey:
            return False, "触发 hCaptcha 验证，但未能提取到 sitekey"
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
        return False, f"触发 hCaptcha 验证，且 {captcha_provider} 打码失败"

    if challenge_detected:
        return False, "触发 hCaptcha 图片验证（需配置 CAPTCHA_API_KEY 或人工处理）"
    return False, "点击 hCaptcha 勾选框后超时未获取到 token（请查看截图确认是否被遮挡或弹窗）"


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
    _dismiss_adblock_overlay(page)

    expiry_before = _extract_expiry(page.inner_text("body"))

    renew_btn = page.locator('button:has-text("Renew Server"), a:has-text("Renew Server")').first
    if renew_btn.count() > 0 and renew_btn.is_visible():
        if renew_btn.is_enabled():
            _dismiss_adblock_overlay(page)
            renew_btn.scroll_into_view_if_needed()
            renew_btn.click()
            page.wait_for_timeout(3000)
            _dismiss_vignette_if_present(page)
            _dismiss_adblock_overlay(page)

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
    Open the server's Console page reliably, preferring direct /server-console URL
    to avoid overlay/vignette traps, with button-click fallback.
    Returns (console_page, opened_new_tab).
    """
    direct_console_url = f"{DASH_BASE_URL}/server-console?id={server_id}"
    try:
        logger.info("Navigating directly to console URL: %s", direct_console_url)
        page.goto(direct_console_url, wait_until="domcontentloaded", timeout=45000)
        page.wait_for_timeout(3000)
        _dismiss_vignette_if_present(page)
        _dismiss_adblock_overlay(page)
        if not _is_dash_list_or_detail_url(page.url) and "/auth/login" not in page.url.lower():
            return page, False
    except Exception as exc:  # noqa: BLE001
        logger.warning("Direct console navigation failed (%s); falling back to dashboard triggers", exc)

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
            _dismiss_adblock_overlay(page)

            if source_name == "server_detail":
                trigger = _locate_console_trigger_on_server_page(page)
            else:
                trigger = _locate_console_trigger_on_servers_list(page, server_id)

            if trigger is None:
                break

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
            _dismiss_adblock_overlay(console_page)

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

            if not _is_dash_list_or_detail_url(console_page.url):
                return console_page, opened_new_tab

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

    if re.search(r"\bStarting\b", body_text, re.IGNORECASE):
        return "starting"
    if (stop_enabled or restart_enabled) and not start_enabled:
        return "online"
    if start_enabled and (not stop_enabled):
        return "offline"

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
        _dismiss_adblock_overlay(console_page)

        state = "unknown"
        for _ in range(9):
            console_page.wait_for_timeout(2000)
            _dismiss_adblock_overlay(console_page)
            state = _detect_console_power_state(console_page)
            if state != "unknown":
                break

        if state in {"offline", "unknown"}:
            console_page.wait_for_timeout(3000)
            _dismiss_adblock_overlay(console_page)
            state = _detect_console_power_state(console_page)

        if state == "login_required":
            result.console_ok = False
            result.power_status = "Console 需要重新登录面板（SSO 未自动登录）"
        elif state == "offline":
            start_btn = console_page.locator('button:has-text("Start")').first
            if start_btn.count() > 0 and start_btn.is_visible() and start_btn.is_enabled():
                _dismiss_adblock_overlay(console_page)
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

    eff_captcha_provider = str(account.get("captcha_provider") or captcha_provider or "").strip()
    eff_captcha_api_key = str(account.get("captcha_api_key") or captcha_api_key or "").strip()

    report = KeepAliveReport(
        account_name=account_name,
        success=True,
        egress_ip=egress_ip,
    )

    storage_state = _parse_storage_state(account.get("storage_state"))

    # 使用 Patchright 推荐的 launch_persistent_context + no_viewport=True，避免视口模拟导致 Cloudflare 拒签
    context_launch_kwargs: dict[str, Any] = {
        "headless": headless,
        "no_viewport": True,
        "args": [
            "--no-sandbox",
            "--disable-dev-shm-usage",
            "--window-size=1366,900",
        ],
    }
    if not USING_PATCHRIGHT:
        context_launch_kwargs["args"].append("--disable-blink-features=AutomationControlled")
    if proxy_url:
        context_launch_kwargs["proxy"] = {"server": proxy_url}

    # 仅在账号显式配置 timezone/locale 时覆写，避免额外 CDP 模拟特征
    if account.get("timezone"):
        context_launch_kwargs["timezone_id"] = str(account["timezone"]).strip()
    if account.get("locale"):
        context_launch_kwargs["locale"] = str(account["locale"]).strip()

    logger.info(
        "[%s] Browser engine: %s (headless=%s, persistent_context=True)",
        account_name,
        "patchright" if USING_PATCHRIGHT else "playwright",
        headless,
    )

    safe_name = _sanitize_filename(account_name)
    with tempfile.TemporaryDirectory(prefix=f"zampto_profile_{safe_name}_") as user_data_dir:
        with sync_playwright() as p:
            try:
                context = p.chromium.launch_persistent_context(
                    user_data_dir=user_data_dir,
                    channel="chrome",
                    **context_launch_kwargs,
                )
                logger.info("[%s] Launched Chrome persistent context", account_name)
            except Exception as exc:  # noqa: BLE001
                logger.warning("[%s] Chrome channel unavailable (%s); falling back to Chromium", account_name, exc)
                context = p.chromium.launch_persistent_context(
                    user_data_dir=user_data_dir,
                    **context_launch_kwargs,
                )

            try:
                if storage_state:
                    _apply_storage_state(context, storage_state)
                if eff_captcha_provider and eff_captcha_api_key:
                    context.add_init_script(HCAPTCHA_CALLBACK_HOOK_SCRIPT)

                page = context.pages[0] if context.pages else context.new_page()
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
                        err_shot = _safe_screenshot(page, shot_dir / f"error_{safe_name}_{sid}.png", full_page=True)
                        if err_shot:
                            srv_result.screenshots.append(err_shot)
                    report.servers.append(srv_result)
                    report.screenshots.extend(srv_result.screenshots)
            except Exception as exc:  # noqa: BLE001
                logger.exception("[%s] Fatal keepalive error", account_name)
                report.success = False
                report.error = str(exc)
                blocked_shot = shot_dir / f"login_blocked_{safe_name}.png"
                if blocked_shot.exists():
                    report.screenshots.append(str(blocked_shot))
                else:
                    active_page = context.pages[0] if context.pages else None
                    if active_page and not active_page.is_closed():
                        err_shot = _safe_screenshot(active_page, shot_dir / f"fatal_{safe_name}.png", full_page=True)
                        if err_shot:
                            report.screenshots.append(err_shot)
            finally:
                context.close()

    return report
