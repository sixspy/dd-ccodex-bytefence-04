"""切口 4：内层压缩流截断禁写正式块 —— 三面终态 + 尾延迟 + 争用。"""

from __future__ import annotations

import json
import threading
import zlib

import pytest

from backend.bytefence.codec.frame import (
    TAG_DEFLATE,
    TAG_PAYLOAD,
    DecodeReject,
    decode_container,
    encode_container,
    pack_tlv,
    preview_tree,
)

CUT_PATH = "/api/fence/codec/inner-deflate/trunc-drop"
SESSION = "DEC-2508A"


def _payload(record_id: str = "REC-DEFLATE-TRUNC-04") -> bytes:
    return json.dumps(
        {"record_id": record_id, "title": "截断压缩内层", "body": "inner deflate truncated mid stream"},
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")


def _full_frame(record_id: str = "REC-DEFLATE-TRUNC-04") -> bytes:
    compressed = zlib.compress(pack_tlv(TAG_PAYLOAD, _payload(record_id)))
    return encode_container(1, [(TAG_DEFLATE, compressed)])


def _trunc_frame(record_id: str = "REC-DEFLATE-TRUNC-04") -> bytes:
    compressed = zlib.compress(pack_tlv(TAG_PAYLOAD, _payload(record_id)))
    cut_at = max(1, (len(compressed) * 2) // 3)
    return encode_container(1, [(TAG_DEFLATE, compressed[:cut_at])])


def _official_ids(client, headers, session=SESSION):
    records = client.get(f"/api/fence/records?session_code={session}", headers=headers).json()
    return [r["id"] for r in records]


def _drafts(client, headers, session=SESSION):
    return client.get(f"/api/fence/isolated?session_code={session}", headers=headers).json()


def _post(client, headers, body: bytes, *, encoding: str = "hex", stream_id: str = "t4", session=SESSION):
    return client.post(
        CUT_PATH,
        headers=headers,
        json={
            "session_code": session,
            "stream_id": stream_id,
            "hex_body": body.hex() if encoding == "hex" else __import__("base64").b64encode(body).decode(),
            "encoding": encoding,
        },
    )


def test_codec_half_stream_is_not_short_valid_block():
    """半截压缩流不是缩短版合法块：解码面直接拒解。"""
    full = _full_frame()
    trunc = _trunc_frame()
    assert len(trunc) < len(full)
    assert isinstance(decode_container(trunc), DecodeReject)
    assert decode_container(trunc).reason == "压缩块截断"
    assert decode_container(full).records[0]["record_id"] == "REC-DEFLATE-TRUNC-04"
    # 预览不得把半截内层画成完整载荷
    preview = preview_tree(trunc)
    assert preview["ok"] is False


def test_alpha_path_truncation_zero_official_and_unconfirmed(authed):
    """甲路径：内层截断时正式块零增，截断不得标为已确认。"""
    client, headers = authed
    before = _official_ids(client, headers)
    response = _post(client, headers, _trunc_frame())
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["ok"] is False
    assert body["truncated"] is True
    assert body["wrote"] is False
    assert body["confirmed"] is False
    assert body["blocks_confirmed"] == 0
    assert body["official_ids"] == []
    assert body["isolated_id"] is not None
    after = _official_ids(client, headers)
    assert after == before, "正式册不得因截断而新增任何块"
    drafts = _drafts(client, headers)
    assert any(d["id"] == body["isolated_id"] and d["reason"] == "压缩块截断" for d in drafts)


def test_beta_path_isolation_then_one_shot_completion(authed):
    """乙路径：截断只进隔离草稿，正式册补全前零增；补全后一次成型；隔离不混读。"""
    client, headers = authed
    before = _official_ids(client, headers)

    trunc_resp = _post(client, headers, _trunc_frame()).json()
    assert trunc_resp["ok"] is False and trunc_resp["isolated_id"] is not None
    mid = _official_ids(client, headers)
    assert mid == before, "补全校验前正式册必须零增"

    full_resp = _post(client, headers, _full_frame(), stream_id="t4-complete").json()
    assert full_resp["ok"] is True
    assert full_resp["confirmed"] is True
    assert full_resp["preview_complete"] is True
    assert len(full_resp["official_ids"]) == 1, "补全后一次成型：只落一条正式记录"
    after = _official_ids(client, headers)
    assert len(after) == len(before) + 1

    # 隔离草稿不得混读进正式册：正式载荷只来自补全后的完整内层
    records = client.get(f"/api/fence/records?session_code={SESSION}", headers=headers).json()
    official = next(r for r in records if r["id"] == full_resp["official_ids"][0])
    assert official["record_id"] == "REC-DEFLATE-TRUNC-04"
    drafts = _drafts(client, headers)
    trunc_draft = next(d for d in drafts if d["id"] == trunc_resp["isolated_id"])
    # 隔离草稿的预览是半截字节，与正式记录正文不应等值
    assert trunc_draft["hex_preview"] != ""
    assert official["body"] == "inner deflate truncated mid stream"


def test_base64_truncation_also_rejected(authed):
    client, headers = authed
    before = _official_ids(client, headers)
    response = _post(client, headers, _trunc_frame(), encoding="base64")
    assert response.status_code == 200
    assert response.json()["wrote"] is False
    assert _official_ids(client, headers) == before


def test_dual_trunc_samples_never_dual_confirm(authed):
    """争用：两路截断样本同时到达，全部拒写，不得有一路升正式。"""
    client, headers = authed
    before = _official_ids(client, headers)
    results: list[dict] = []
    lock = threading.Lock()

    def worker(stream_id: str):
        resp = _post(client, headers, _trunc_frame(), stream_id=stream_id).json()
        with lock:
            results.append(resp)

    threads = [threading.Thread(target=worker, args=(f"race-{i}",)) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert len(results) == 8
    assert all(r["ok"] is False and r["confirmed"] is False for r in results)
    assert all(r["official_ids"] == [] for r in results)
    assert _official_ids(client, headers) == before


def test_dual_full_samples_single_confirmation(authed):
    """争用补全面：同一完整载荷两路并发，只允许一次成型。"""
    client, headers = authed
    before = _official_ids(client, headers)
    frame = _full_frame("REC-RACE-04")
    results: list[dict] = []
    lock = threading.Lock()

    def worker(stream_id: str):
        resp = _post(client, headers, frame, stream_id=stream_id).json()
        with lock:
            results.append(resp)

    threads = [threading.Thread(target=worker, args=(f"full-{i}",)) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    wrote = [r for r in results if r["wrote"]]
    assert len(wrote) <= 1, "同一完整载荷不得双成正式"
    after = _official_ids(client, headers)
    assert len(after) == len(before) + len(wrote)


def test_reject_tail_latency_within_budget_under_polling(authed):
    """多目标：截断样本高压轮询须稳定拒写，拒绝尾延迟不得越预算。"""
    client, headers = authed
    before = _official_ids(client, headers)
    trunc = _trunc_frame()
    latencies: list[float] = []
    rounds = 40
    for i in range(rounds):
        body = _post(client, headers, trunc, stream_id=f"poll-{i}").json()
        assert body["wrote"] is False
        assert body["latency_ok"] is True, f"第 {i} 轮越线：{body['latency_ms']} ms"
        latencies.append(body["latency_ms"])
    assert _official_ids(client, headers) == before
    latencies.sort()
    p95 = latencies[int(rounds * 0.95) - 1]
    assert p95 <= 340.0, f"拒绝尾延迟 p95={p95}ms 越预算"
    assert max(latencies) <= 340.0


def test_empty_body_does_not_isolate_but_still_rejects(authed):
    client, headers = authed
    before = _official_ids(client, headers)
    body = _post(client, headers, b"").json()
    assert body["ok"] is False and body["wrote"] is False
    assert body["isolated_id"] is None
    assert _official_ids(client, headers) == before


def test_replay_same_full_frame_confirms_once(authed):
    """同一完整载荷重复投喂只确认一次，不重复落册。"""
    client, headers = authed
    before = _official_ids(client, headers)
    frame = _full_frame("REC-REPLAY-04")
    first = _post(client, headers, frame, stream_id="replay-a").json()
    assert first["wrote"] is True and first["confirmed"] is True
    second = _post(client, headers, frame, stream_id="replay-b").json()
    assert second["wrote"] is False and second["confirmed"] is True
    assert second["replayed"] is True
    assert second["official_ids"] == first["official_ids"]
    after = _official_ids(client, headers)
    assert len(after) == len(before) + 1, "重放不得重复落册"


def test_inflate_strict_rejects_bomb_and_trailing():
    from backend.bytefence.codec.frame import inflate_strict

    bomb = zlib.compress(b"\x00" * (9 * 1024 * 1024))
    expanded, err = inflate_strict(bomb)
    assert expanded is None and err == "压缩块展开超限"

    inner = pack_tlv(TAG_PAYLOAD, _payload())
    good = zlib.compress(inner)
    expanded, err = inflate_strict(good + b"\x00\x01")
    assert expanded is None and err == "压缩块尾随字节"

    expanded, err = inflate_strict(good)
    assert err is None and expanded == inner

