"""切口 4：内层压缩流截断禁写正式块。

主链路口径（当班选定，不许改口）：**内层压缩流截断禁写正式块**。

- 甲路径：内层截断时正式块零增，截断不得标为已确认。
- 乙路径：截断只进隔离草稿，正式册在补全校验前零增；补全后一次成型，
  且正式记录只取补全后的完整载荷，隔离草稿字节绝不混读进正式册。
- 争用：两路截断样本同时到达也必须全部拒写，不得有一路升正式成功。

半截压缩流不是缩短版合法块：deflate 未收尾一律判截断，不做“能展开多少算多少”。
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import time

from backend.bytefence.clock import now_text
from backend.bytefence.codec.frame import (
    DEFLATE_TRUNC_REASON,
    DecodeOk,
    DecodeReject,
    body_from_text,
    decode_container,
)
from backend.bytefence.db import one
from backend.bytefence.lookup import normalize_stream_id, require_session

CUT_NO = 4
TITLE = "内层压缩流截断禁写正式块"
PATH = "/api/fence/codec/inner-deflate/trunc-drop"

# 拒绝路径尾延迟预算（毫秒）；高压轮询下每次拒写的耗时不得越线。
REJECT_TAIL_BUDGET_MS = 340.0

# 同一进程内的补全/写入串行闸，配合库内唯一约束挡住并发双成。
_WRITE_LOCK = threading.Lock()

_EMPTY_REASON = "数据过短"


def _isolate(conn, session_code: str, reason: str, raw: bytes) -> int:
    preview = raw[:120].hex()
    conn.execute(
        """
        INSERT INTO isolated_drafts (session_code, reason, hex_preview, isolated_at, byte_len)
        VALUES (?, ?, ?, ?, ?)
        """,
        (session_code, reason, preview, now_text(), len(raw)),
    )
    return conn.execute("SELECT last_insert_rowid() AS id").fetchone()["id"]


def _write_records(conn, session_code: str, parsed: DecodeOk, stream_id: str) -> list[int]:
    ids: list[int] = []
    for rec in parsed.records:
        conn.execute(
            """
            INSERT INTO official_records (
              session_code, record_id, title, body, payload_json, decoded_at, container_version, official
            ) VALUES (?, ?, ?, ?, ?, ?, ?, 1)
            """,
            (
                session_code,
                str(rec.get("record_id", f"auto-{stream_id}")),
                str(rec.get("title", "未命名记录")),
                str(rec.get("body", "")),
                json.dumps(rec, ensure_ascii=False),
                now_text(),
                parsed.version,
            ),
        )
        ids.append(conn.execute("SELECT last_insert_rowid() AS id").fetchone()["id"])
    return ids


def _elapsed_ms(started: float) -> float:
    return round((time.perf_counter() - started) * 1000.0, 3)


def _reject_payload(
    *,
    session_code: str,
    stream_id: str,
    operator: str,
    reason: str,
    raw: bytes,
    isolated_id: int | None,
    latency_ms: float,
) -> dict:
    truncated = reason == DEFLATE_TRUNC_REASON
    detail = (
        "内层压缩流中途截断，拒写正式块，仅入隔离草稿"
        if truncated
        else f"解码拒收（{reason}），拒写正式块"
    )
    return {
        "pending": False,
        "cut": CUT_NO,
        "title": TITLE,
        "detail": detail,
        "ok": False,
        "wrote": False,
        "confirmed": False,
        "blocks_confirmed": 0,
        "truncated": truncated,
        "defect": "inner_deflate_trunc" if truncated else "decode_reject",
        "reason": reason,
        "preview_complete": False,
        "byte_len": len(raw),
        "isolated_id": isolated_id,
        "official_ids": [],
        "session_code": session_code,
        "stream_id": stream_id,
        "operator": operator,
        "latency_ms": latency_ms,
        "reject_tail_budget_ms": REJECT_TAIL_BUDGET_MS,
        "latency_ok": latency_ms <= REJECT_TAIL_BUDGET_MS,
    }


def _confirmed_payload(
    *,
    session_code: str,
    stream_id: str,
    operator: str,
    raw_len: int,
    ids: list[int],
    wrote: bool,
    detail: str,
    latency_ms: float,
) -> dict:
    """补全后一次成型 / 同一完整载荷已确认的统一回包。"""
    return {
        "pending": False,
        "cut": CUT_NO,
        "title": TITLE,
        "detail": detail,
        "ok": True,
        "wrote": wrote,
        "confirmed": True,
        "blocks_confirmed": len(ids),
        "truncated": False,
        "defect": None,
        "reason": None,
        "preview_complete": True,
        "byte_len": raw_len,
        "isolated_id": None,
        "official_ids": list(ids),
        "replayed": not wrote,
        "session_code": session_code,
        "stream_id": stream_id,
        "operator": operator,
        "latency_ms": latency_ms,
        "reject_tail_budget_ms": REJECT_TAIL_BUDGET_MS,
        "latency_ok": True,
    }


def drop_deflate_trunc(
    conn,
    session_code: str,
    hex_body: str,
    *,
    operator: str,
    stream_id: str = "default",
    encoding: str = "hex",
) -> dict:
    started = time.perf_counter()
    require_session(conn, session_code)
    sid = normalize_stream_id(stream_id)

    try:
        raw = body_from_text(hex_body, encoding)
    except ValueError as exc:
        # 正文无法解析：同样不得出正式块
        return _reject_payload(
            session_code=session_code,
            stream_id=sid,
            operator=operator,
            reason=str(exc),
            raw=b"",
            isolated_id=None,
            latency_ms=_elapsed_ms(started),
        )

    parsed = decode_container(raw)

    if isinstance(parsed, DecodeReject):
        # 空正文不落隔离；其余结构/压缩缺陷一律只进隔离草稿，正式册零增。
        draft_id = None
        if parsed.reason != _EMPTY_REASON and raw:
            draft_id = _isolate(conn, session_code, parsed.reason, raw)
        return _reject_payload(
            session_code=session_code,
            stream_id=sid,
            operator=operator,
            reason=parsed.reason,
            raw=raw,
            isolated_id=draft_id,
            latency_ms=_elapsed_ms(started),
        )

    digest = hashlib.sha256(raw).hexdigest()
    with _WRITE_LOCK:
        existing = one(
            conn,
            "SELECT official_ids FROM decode_confirmations WHERE session_code = ? AND digest = ?",
            (session_code, digest),
        )
        if existing is not None:
            ids = json.loads(existing["official_ids"] or "[]")
            return _confirmed_payload(
                session_code=session_code,
                stream_id=sid,
                operator=operator,
                raw_len=len(raw),
                ids=ids,
                wrote=False,
                detail="同一完整载荷已确认，不再重复落册",
                latency_ms=_elapsed_ms(started),
            )

        ids = _write_records(conn, session_code, parsed, sid)
        try:
            conn.execute(
                """
                INSERT INTO decode_confirmations (
                  session_code, stream_id, digest, official_ids, confirmed_at
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (session_code, sid, digest, json.dumps(ids), now_text()),
            )
        except sqlite3.IntegrityError:
            # 跨进程争用：另一方已先确认，撤销本次正式写入，改读已确认块号。
            conn.rollback()
            back = one(
                conn,
                "SELECT official_ids FROM decode_confirmations WHERE session_code = ? AND digest = ?",
                (session_code, digest),
            )
            ids = json.loads(back["official_ids"] or "[]") if back is not None else []
            return _confirmed_payload(
                session_code=session_code,
                stream_id=sid,
                operator=operator,
                raw_len=len(raw),
                ids=ids,
                wrote=False,
                detail="并发争用：同一完整载荷已由另一路确认，本次不重复落册",
                latency_ms=_elapsed_ms(started),
            )

    return _confirmed_payload(
        session_code=session_code,
        stream_id=sid,
        operator=operator,
        raw_len=len(raw),
        ids=ids,
        wrote=True,
        detail="内层压缩流完整收尾，补全后一次成型",
        latency_ms=_elapsed_ms(started),
    )
