import { useEffect, useRef, useState } from "react";
import { ApiError, api, describeError, streamChat } from "./api";
import { loadSessions, saveSessions, type SessionInfo } from "./auth";
import { Markdown } from "./Markdown";
import { PolicyBadge } from "./PolicyBadge";
import { Sources } from "./Sources";
import { ToolCard } from "./ToolCard";
import type { ChatMessage } from "./types";

export function Chat({ apiKey, onAuthError }: { apiKey: string; onAuthError: () => void }) {
  const [sessions, setSessions] = useState<SessionInfo[]>(() => loadSessions(apiKey));
  const [sessionId, setSessionId] = useState<string | null>(null);
  const [messages, setMessages] = useState<ChatMessage[]>([]);
  const [input, setInput] = useState("");
  const [tools, setTools] = useState(false);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState("");
  const abort = useRef<AbortController | null>(null);
  const bottom = useRef<HTMLDivElement>(null);

  useEffect(() => bottom.current?.scrollIntoView?.({ block: "end" }), [messages]);
  useEffect(() => () => abort.current?.abort(), []);

  function fail(e: unknown) {
    if (e instanceof ApiError && e.status === 401) onAuthError();
    return describeError(e);
  }

  function remember(id: string, title: string) {
    const next = [{ id, title: title.slice(0, 50), updatedAt: Date.now() }, ...sessions.filter((s) => s.id !== id)];
    setSessions(next);
    saveSessions(apiKey, next);
  }

  function newChat() {
    abort.current?.abort();
    setSessionId(null);
    setMessages([]);
    setNotice("");
    setBusy(false);
  }

  async function open(id: string) {
    abort.current?.abort();
    setBusy(false);
    setNotice("");
    setSessionId(id);
    try {
      const s = await api.session(apiKey, id);
      setMessages(s.messages.map((m) => ({ role: m.role, content: m.content })));
    } catch (e) {
      setMessages([]);
      setNotice(fail(e));
    }
  }

  async function send(e: React.FormEvent) {
    e.preventDefault();
    const prompt = input.trim();
    if (!prompt || busy) return;
    setInput("");
    setNotice("");
    setBusy(true);
    setMessages((m) => [...m, { role: "user", content: prompt }, { role: "assistant", content: "", streaming: true }]);
    const ctl = new AbortController();
    abort.current = ctl;
    const patchLast = (f: (m: ChatMessage) => ChatMessage) =>
      setMessages((all) => all.map((m, i) => (i === all.length - 1 ? f(m) : m)));
    let failed = false;
    try {
      await streamChat(apiKey, { prompt, session_id: sessionId, tool_routing_enabled: tools }, {
        onToken: (d) => patchLast((m) => ({ ...m, content: m.content + d })),
        onDone: (r) => {
          // the server's final answer is authoritative (it may differ from the streamed text)
          patchLast((m) => ({ ...m, content: r.answer, meta: r, streaming: false }));
          if (r.session_id) {
            setSessionId(r.session_id);
            remember(r.session_id, prompt);
          }
        },
        onError: (status, detail) => {
          failed = true;
          patchLast((m) => ({ ...m, streaming: false, error: describeError(new ApiError(status, detail)) }));
        },
      }, ctl.signal);
    } catch (err) {
      failed = true;
      patchLast((m) => ({ ...m, streaming: false, error: fail(err) }));
    } finally {
      if (!failed) patchLast((m) => ({ ...m, streaming: false }));
      setBusy(false);
    }
  }

  return (
    <div className="chat">
      <aside>
        <button type="button" onClick={newChat}>Cuộc trò chuyện mới</button>
        <ul>
          {sessions.map((s) => (
            <li key={s.id}>
              <button type="button" className={s.id === sessionId ? "active" : ""} onClick={() => open(s.id)}>{s.title}</button>
            </li>
          ))}
        </ul>
      </aside>
      <section>
        <div className="messages" aria-live="polite">
          {messages.length === 0 && <p className="muted">Hỏi về bảo mật, log hoặc tấn công mạng. Hệ thống chỉ hỗ trợ mục đích phòng thủ.</p>}
          {messages.map((m, i) => (
            <div key={i} className={`msg ${m.role}`}>
              {m.role === "user" ? <p>{m.content}</p> : <Markdown text={m.content || (m.streaming ? "…" : "")} />}
              {m.error && <p className="error" role="alert">{m.error}</p>}
              {m.meta && <PolicyBadge meta={m.meta} />}
              {m.meta && <Sources apiKey={apiKey} sources={m.meta.sources} />}
              {m.meta?.tool_recommendation && <ToolCard apiKey={apiKey} rec={m.meta.tool_recommendation} />}
            </div>
          ))}
          <div ref={bottom} />
        </div>
        {notice && <p className="error" role="alert">{notice}</p>}
        <form className="composer" onSubmit={send}>
          <textarea
            aria-label="Câu hỏi"
            rows={2}
            value={input}
            maxLength={32000}
            onChange={(e) => setInput(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter" && !e.shiftKey) send(e);
            }}
          />
          <label><input type="checkbox" checked={tools} onChange={(e) => setTools(e.target.checked)} /> Cho phép đề xuất công cụ (cần bạn duyệt)</label>
          <button type="submit" disabled={busy || !input.trim()}>Gửi</button>
        </form>
      </section>
    </div>
  );
}
