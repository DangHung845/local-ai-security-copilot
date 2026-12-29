import { useState } from "react";
import { api, describeError } from "./api";

export function Login({ onLogin }: { onLogin: (key: string) => void }) {
  const [key, setKey] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      await api.checkKey(key.trim());
      onLogin(key.trim());
    } catch (err) {
      setError(describeError(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <form className="login" onSubmit={submit}>
      <h1>Local AI Security Copilot</h1>
      <label htmlFor="apikey">Khóa API</label>
      <input id="apikey" type="password" autoComplete="off" value={key} onChange={(e) => setKey(e.target.value)} />
      <button type="submit" disabled={busy || !key.trim()}>Đăng nhập</button>
      {error && <p className="error" role="alert">{error}</p>}
      <p className="muted">Khóa do quản trị viên cấp (biến API_KEYS của backend). Khóa chỉ lưu trong tab này.</p>
    </form>
  );
}
