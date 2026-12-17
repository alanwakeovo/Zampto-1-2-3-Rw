from __future__ import annotations

import html
import json
import logging
import os
from datetime import datetime, timezone
from typing import Iterable

import httpx

from zampto_client import KeepAliveReport

logger = logging.getLogger(__name__)

TELEGRAM_CAPTION_LIMIT = 1024


def format_report_caption(report: KeepAliveReport) -> str:
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    status_icon = "✅" if report.success else "❌"
    lines = [
        f"{status_icon} <b>Zampto 保活报告</b>",
        f"• 账号: <code>{html.escape(report.account_name)}</code>",
        f"• 出口 IP: <code>{html.escape(report.egress_ip)}</code>",
        f"• 时间: <code>{now_str}</code>",
    ]

    if report.error:
        lines.append(f"• 异常: {html.escape(report.error)}")

    for srv in report.servers:
        lines.append("")
        lines.append(f"🖥 <b>Server #{html.escape(srv.server_id)}</b>")
        lines.append(f"  - Renew: {html.escape(srv.renew_status)}")
        if srv.expiry_text:
            lines.append(f"  - 下次到期: <code>{html.escape(srv.expiry_text)}</code>")
        lines.append(f"  - 运行状态: {html.escape(srv.power_status)}")
        if srv.error:
            lines.append(f"  - 错误: {html.escape(srv.error)}")

    # 按行安全截断，避免截断在 <b> / <code> 标签内部导致 Telegram HTML 解析报错
    suffix = "\n...(内容已截断)"
    kept: list[str] = []
    total_len = 0
    for idx, line in enumerate(lines):
        sep_len = 1 if kept else 0
        reserve = len(suffix) if idx < len(lines) - 1 else 0
        if total_len + sep_len + len(line) + reserve > TELEGRAM_CAPTION_LIMIT:
            kept.append("...(内容已截断)")
            break
        kept.append(line)
        total_len += sep_len + len(line)

    return "\n".join(kept)


def send_telegram_report(
    bot_token: str,
    chat_id: str,
    caption: str,
    image_paths: Iterable[str],
    timeout_s: float = 30.0,
) -> None:
    if not bot_token or not chat_id:
        logger.warning("TG_BOT_TOKEN or TG_CHAT_ID not configured; skipping Telegram notification")
        return

    valid_images = [p for p in image_paths if p and os.path.isfile(p)]
    base_url = f"https://api.telegram.org/bot{bot_token}"

    with httpx.Client(timeout=timeout_s) as client:
        if not valid_images:
            resp = client.post(
                f"{base_url}/sendMessage",
                data={"chat_id": chat_id, "text": caption, "parse_mode": "HTML"},
            )
            _raise_for_tg_error(resp)
            return

        if len(valid_images) == 1:
            with open(valid_images[0], "rb") as img_file:
                resp = client.post(
                    f"{base_url}/sendPhoto",
                    data={"chat_id": chat_id, "caption": caption, "parse_mode": "HTML"},
                    files={"photo": img_file},
                )
            _raise_for_tg_error(resp)
            return

        # Telegram sendMediaGroup supports 2..10 items per batch
        for batch_idx in range(0, len(valid_images), 10):
            batch = valid_images[batch_idx : batch_idx + 10]
            if len(batch) == 1:
                with open(batch[0], "rb") as img_file:
                    resp = client.post(
                        f"{base_url}/sendPhoto",
                        data={"chat_id": chat_id},
                        files={"photo": img_file},
                    )
                _raise_for_tg_error(resp)
                continue

            open_files = {}
            media = []
            try:
                for idx, img_path in enumerate(batch):
                    field_name = f"photo{idx}"
                    open_files[field_name] = open(img_path, "rb")
                    item: dict[str, str] = {
                        "type": "photo",
                        "media": f"attach://{field_name}",
                    }
                    if batch_idx == 0 and idx == 0:
                        item["caption"] = caption
                        item["parse_mode"] = "HTML"
                    media.append(item)

                resp = client.post(
                    f"{base_url}/sendMediaGroup",
                    data={"chat_id": chat_id, "media": json.dumps(media, ensure_ascii=False)},
                    files=open_files,
                )
                _raise_for_tg_error(resp)
            finally:
                for f in open_files.values():
                    f.close()


def _raise_for_tg_error(resp: httpx.Response) -> None:
    resp.raise_for_status()
    payload = resp.json()
    if not payload.get("ok"):
        raise RuntimeError(f"Telegram API error: {payload}")
