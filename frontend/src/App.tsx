import { useState } from "react";
import { Chat } from "./Chat";
import { Detection } from "./Detection";
import { Login } from "./Login";
import { loadKey, saveKey } from "./auth";

export function App() {
  const [key, setKey] = useState(loadKey);
  const [tab, setTab] = useState<"chat" | "detection">("chat");

  const login = (k: string) => { saveKey(k); setKey(k); };
  const logout = () => { saveKey(""); setKey(""); };

  if (!key) return <Login onLogin={login} />;
  return (
    <div className="app">
      <header>
        <strong>Local AI Security Copilot</strong>
        <nav>
          <button type="button" aria-pressed={tab === "chat"} onClick={() => setTab("chat")}>Chat</button>
          <button type="button" aria-pressed={tab === "detection"} onClick={() => setTab("detection")}>Phát hiện bất thường</button>
          <button type="button" className="secondary" onClick={logout}>Đăng xuất</button>
        </nav>
      </header>
      <main>
        {tab === "chat" ? <Chat apiKey={key} onAuthError={logout} /> : <Detection apiKey={key} />}
      </main>
    </div>
  );
}
