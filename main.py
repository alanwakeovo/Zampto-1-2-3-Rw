from __future__ import annotations

import argparse
import json
import logging
import os
import random
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

from notifier import format_report_caption, send_telegram_report
from proxy_manager import SingBoxProxy
from zampto_client import KeepAliveReport, run_keepalive

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("zampto-keeper")


def load_account(config_path: str | None, index: int) -> dict[str, Any]:
    if config_path:
        raw = Path(config_path).read_text(encoding="utf-8")
    else:
        raw = os.environ.get("ACCOUNTS_JSON", "").strip()
        if not raw:
            raise ValueError("ACCOUNTS_JSON environment variable is empty and --config was not provided")

    accounts = json.loads(raw)
    if not isinstance(accounts, list) or not accounts:
        raise ValueError("ACCOUNTS_JSON must be a non-empty JSON array")
    if index < 0 or index >= len(accounts):
        raise IndexError(f"ACCOUNT_INDEX {index} is out of range (total accounts: {len(accounts)})")
    account = accounts[index]
    if not isinstance(account, dict):
        raise ValueError(f"Account entry at index {index} must be a JSON object")
    return account


def main() -> int:
    parser = argparse.ArgumentParser(description="Isolated Zampto server keepalive runner")
    parser.add_argument("--config", help="Path to local accounts JSON file (overrides ACCOUNTS_JSON env)")
    parser.add_argument(
        "--index",
        type=int,
        default=int(os.environ.get("ACCOUNT_INDEX", "0")),
        help="Account index in ACCOUNTS_JSON (default: env ACCOUNT_INDEX or 0)",
    )
    parser.add_argument("--no-jitter", action="store_true", help="Disable random startup delay")
    parser.add_argument("--headed", action="store_true", help="Run Chromium in headed mode for local debugging")
    args = parser.parse_args()

    account = load_account(args.config, args.index)
    account_name = str(account.get("name") or account.get("email") or f"account_{args.index}")

    max_jitter = 0 if args.no_jitter else max(0, int(os.environ.get("MAX_JITTER_SECONDS", "300")))
    if max_jitter > 0:
        delay = random.randint(min(5, max_jitter), max_jitter)
        logger.info("[%s] Sleeping %d seconds for schedule jitter...", account_name, delay)
        time.sleep(delay)

    tg_token = os.environ.get("TG_BOT_TOKEN", "").strip()
    tg_chat_id = os.environ.get("TG_CHAT_ID", "").strip()
    captcha_provider = os.environ.get("CAPTCHA_PROVIDER", "").strip()
    captcha_api_key = os.environ.get("CAPTCHA_API_KEY", "").strip()

    proxy: SingBoxProxy | None = None
    proxy_url: str | None = None
    egress_ip = "direct"

    with tempfile.TemporaryDirectory(prefix=f"zampto_{args.index}_") as tmp_dir:
        try:
            proxy_uri = account.get("proxy_uri")
            proxy_outbound = account.get("proxy_outbound")
            if proxy_uri or proxy_outbound:
                proxy = SingBoxProxy(proxy_uri=proxy_uri, proxy_outbound=proxy_outbound)
                egress_ip = proxy.start()
                proxy_url = proxy.local_proxy_url
            else:
                logger.warning("[%s] No proxy configured; running without proxy", account_name)

            report = run_keepalive(
                account=account,
                proxy_url=proxy_url,
                egress_ip=egress_ip,
                screenshot_dir=tmp_dir,
                headless=not args.headed,
                captcha_provider=captcha_provider,
                captcha_api_key=captcha_api_key,
            )
        except Exception as exc:  # noqa: BLE001
            logger.exception("[%s] Runner failed before completion", account_name)
            report = KeepAliveReport(
                account_name=account_name,
                success=False,
                egress_ip=egress_ip,
                error=str(exc),
            )
        finally:
            if proxy:
                proxy.stop()

        caption = format_report_caption(report)
        logger.info("Keepalive summary:\n%s", caption)
        try:
            send_telegram_report(tg_token, tg_chat_id, caption, report.screenshots)
        except Exception as exc:  # noqa: BLE001
            logger.error("Failed to send Telegram report: %s", exc)
            return 1

    return 0 if report.success else 1


if __name__ == "__main__":
    sys.exit(main())
