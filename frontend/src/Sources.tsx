import { useState } from "react";
import { api, describeError } from "./api";
import type { ChunkDetail, Source } from "./types";

/** Citation list; clicking one loads the cited chunk. The chunk is shown as plain text, never as HTML. */
export function Sources({ apiKey, sources }: { apiKey: string; sources: Source[] }) {
  const [open, setOpen] = useState<string | null>(null);
  const [chunk, setChunk] = useState<ChunkDetail | null>(null);
  const [error, setError] = useState("");

  async function toggle(id: string) {
    if (open === id) {
      setOpen(null);
      return;
    }
    setOpen(id);
    setChunk(null);
    setError("");
    try {
      setChunk(await api.chunk(apiKey, id));
    } catch (e) {
      setError(describeError(e));
    }
  }

  if (!sources.length) return null;
  return (
    <div className="sources">
      <div className="label">Nguồn trích dẫn</div>
      {sources.map((s) => (
        <div key={s.chunk_id}>
          <button type="button" className="source" aria-expanded={open === s.chunk_id} onClick={() => toggle(s.chunk_id)}>
            [{s.n}] {s.heading || s.source} <span className="muted">{s.source}</span>
          </button>
          {open === s.chunk_id && (
            <div className="chunk">
              {error && <p className="error">{error}</p>}
              {!error && !chunk && <p className="muted">Đang tải…</p>}
              {chunk && <pre>{chunk.text}</pre>}
            </div>
          )}
        </div>
      ))}
    </div>
  );
}
