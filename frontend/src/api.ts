import { parseSse } from "./sse";
import type { ChatResponse, ChunkDetail, DetectionReport, ToolExecutionResult } from "./types";

const BASE: string = import.meta.env.VITE_API_BASE ?? "";
const V1 = `${BASE}/api/v1`;

export class ApiError extends Error {
  constructor(public status: number, public detail: string) {
    super(detail);
  }
}

/** FastAPI sends `detail` as a string, or as a list of {msg} for 422 validation errors. */
async function detailOf(res: Response): Promise<string> {
  try {
    const body = await res.json();
    const d = body?.detail;
    if (typeof d === "string") return d;
    if (Array.isArray(d)) return d.map((x) => x?.msg ?? "").filter(Boolean).join("; ");
  } catch {
    /* not JSON */
  }
  return "";
}

const auth = (key: string): Record<string, string> => ({ Authorization: `Bearer ${key}` });

async function request<T>(key: string, path: string, init: RequestInit = {}): Promise<T> {
  const res = await fetch(`${V1}${path}`, { ...init, headers: { ...auth(key), ...(init.headers ?? {}) } });
  if (!res.ok) throw new ApiError(res.status, await detailOf(res));
  return (await res.json()) as T;
}

/** Message shown to the user for a failed call. Never includes the API key. */
export function describeError(e: unknown): string {
  if (e instanceof ApiError) {
    switch (e.status) {
      case 401:
        return "Khóa API không hợp lệ hoặc đã bị thu hồi. Hãy đăng nhập lại.";
      case 403:
        return e.detail || "Bạn không có quyền thực hiện thao tác này.";
      case 404:
        return "Không tìm thấy dữ liệu (phiên hoặc đề xuất không tồn tại, đã hết hạn hoặc đã dùng).";
      case 410:
        return "Đề xuất đã hết hạn. Hãy gửi lại yêu cầu để nhận đề xuất mới.";
      case 413:
      case 415:
      case 422:
        return e.detail || "Dữ liệu gửi lên không hợp lệ.";
      case 502:
        return "Mô hình cục bộ trả về phản hồi không hợp lệ. Thử lại sau ít phút.";
      case 503:
        return "Không kết nối được mô hình cục bộ. Hãy kiểm tra Ollama đang chạy và model đã được tải.";
      case 504:
        return "Mô hình phản hồi quá lâu (timeout). Thử câu hỏi ngắn hơn hoặc thử lại.";
      default:
        return e.detail || `Lỗi máy chủ (${e.status}).`;
    }
  }
  if (e instanceof DOMException && e.name === "AbortError") return "Đã hủy.";
  return "Không kết nối được máy chủ backend. Hãy kiểm tra backend đang chạy.";
}

export const api = {
  /** Any authenticated endpoint works as a key check. */
  checkKey: (key: string) => request<unknown>(key, "/rag/status"),
  chunk: (key: string, id: string) => request<ChunkDetail>(key, `/rag/chunk?id=${encodeURIComponent(id)}`),
  session: (key: string, id: string) =>
    request<{ session_id: string; messages: { role: "user" | "assistant"; content: string }[] }>(
      key, `/sessions/${encodeURIComponent(id)}`),
  approve: (key: string, requestId: string, approved: boolean) =>
    request<ToolExecutionResult>(key, `/tools/${encodeURIComponent(requestId)}/approval`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ approved }),
    }),
  detection: (key: string, form: FormData) =>
    request<DetectionReport>(key, "/detection/analyze", { method: "POST", body: form }),
};

export interface StreamHandlers {
  onToken: (delta: string) => void;
  onDone: (result: ChatResponse) => void;
  onError: (status: number, detail: string) => void;
}

/** POST + SSE (EventSource cannot send headers or a body, so read the fetch stream). */
export async function streamChat(
  key: string,
  body: { prompt: string; session_id?: string | null; tool_routing_enabled: boolean },
  handlers: StreamHandlers,
  signal?: AbortSignal,
): Promise<void> {
  const payload: Record<string, unknown> = { prompt: body.prompt, tool_routing_enabled: body.tool_routing_enabled };
  if (body.session_id) payload.session_id = body.session_id;
  const res = await fetch(`${V1}/chat/stream`, {
    method: "POST",
    headers: { ...auth(key), "Content-Type": "application/json" },
    body: JSON.stringify(payload),
    signal,
  });
  if (!res.ok) throw new ApiError(res.status, await detailOf(res));
  if (!res.body) throw new ApiError(502, "");
  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let buffer = "";
  const dispatch = (event: string, data: string) => {
    const json = JSON.parse(data);
    if (event === "token") handlers.onToken(String(json.delta ?? ""));
    else if (event === "done") handlers.onDone(json as ChatResponse);
    else if (event === "error") handlers.onError(Number(json.status ?? 502), String(json.detail ?? ""));
  };
  for (;;) {
    const { value, done } = await reader.read();
    if (done) break;
    buffer += decoder.decode(value, { stream: true });
    const { events, rest } = parseSse(buffer);
    buffer = rest;
    for (const e of events) dispatch(e.event, e.data);
  }
}
