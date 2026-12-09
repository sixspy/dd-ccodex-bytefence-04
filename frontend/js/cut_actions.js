export function buildCutBody(cut, sessionCode, streamId, chunkBody, encoding) {
  const body = (chunkBody || "").replace(/\s/g, "");
  const enc = encoding || "hex";
  const base = { session_code: sessionCode, stream_id: streamId || "demo-stream" };
  if (cut === 10 || cut === 15) {
    if (cut === 15) {
      return {};
    }
    return { session_code: sessionCode };
  }
  if (cut === 12 || cut === 13) {
    return base;
  }
  if (cut === 14) {
    return { session_code: sessionCode, last_block: 3 };
  }
  if (cut === 4) {
    // 切口 4 直吃投喂台当前正文；空正文交由后端按拒写处理。
    return { ...base, hex_body: body, encoding: enc };
  }
  if (cut === 2) {
    return { session_code: sessionCode, hex_body: "42414430" };
  }
  return { session_code: sessionCode, hex_body: "424630320100" };
}
