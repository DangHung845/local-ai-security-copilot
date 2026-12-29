import { useEffect, useState } from "react";
import { api, describeError } from "./api";
import { Markdown } from "./Markdown";
import type { ToolExecutionResult, ToolRecommendation } from "./types";

type Phase = "pending" | "submitting" | "declined" | "done";

/** Human-in-the-loop card: nothing runs until the user presses Duyệt. */
export function ToolCard({ apiKey, rec }: { apiKey: string; rec: ToolRecommendation }) {
  const [deadline] = useState(() => Date.now() + rec.expires_in_seconds * 1000);
  const [left, setLeft] = useState(rec.expires_in_seconds);
  const [phase, setPhase] = useState<Phase>("pending");
  const [result, setResult] = useState<ToolExecutionResult | null>(null);
  const [error, setError] = useState("");

  useEffect(() => {
    if (phase !== "pending") return;
    const id = setInterval(() => setLeft(Math.max(0, Math.ceil((deadline - Date.now()) / 1000))), 1000);
    return () => clearInterval(id);
  }, [deadline, phase]);

  const expired = left <= 0;

  async function decide(approved: boolean) {
    setPhase("submitting");
    setError("");
    try {
      const res = await api.approve(apiKey, rec.request_id, approved);
      setResult(res);
      setPhase(approved ? "done" : "declined");
    } catch (e) {
      setError(describeError(e));
      setPhase("pending"); // the request may be consumed server-side; the message says what happened
    }
  }

  return (
    <div className="tool" data-testid="tool-card">
      <div className="label">Đề xuất công cụ: {rec.tool}</div>
      <dl>
        {rec.target && (<><dt>Target</dt><dd>{rec.target}</dd></>)}
        <dt>Lệnh</dt>
        <dd><code>{rec.command.join(" ")}</code></dd>
        <dt>Mã yêu cầu</dt>
        <dd>{rec.request_id}</dd>
      </dl>
      {rec.explanation && <p className="muted">{rec.explanation}</p>}

      {(phase === "pending" || phase === "submitting") && (
        <>
          <p className={expired ? "error" : "muted"}>
            {expired ? "Đề xuất đã hết hạn. Hãy gửi lại yêu cầu." : `Hết hạn sau ${left} giây. Chưa có lệnh nào được chạy.`}
          </p>
          <div className="row">
            <button type="button" disabled={expired || phase === "submitting"} onClick={() => decide(true)}>Duyệt</button>
            <button type="button" className="secondary" disabled={expired || phase === "submitting"} onClick={() => decide(false)}>
              Từ chối
            </button>
          </div>
        </>
      )}
      {error && <p className="error" role="alert">{error}</p>}
      {phase === "declined" && <p className="muted">Đã từ chối. Không có lệnh nào được chạy.</p>}
      {phase === "done" && result && (
        <div className="result">
          <p>Trạng thái: <strong>{result.status}</strong>{result.exit_code !== null && ` (exit ${result.exit_code})`}</p>
          {result.output && <pre>{result.output}</pre>}
          {result.error && <p className="error">{result.error}</p>}
          {result.analysis && <Markdown text={result.analysis} />}
          {result.analysis_error && <p className="error">{result.analysis_error}</p>}
        </div>
      )}
    </div>
  );
}
