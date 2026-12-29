const KEY = "copilot.apiKey";

// sessionStorage: the key disappears when the tab closes. Storage can throw (private mode), so wrap it.
export const loadKey = (): string => {
  try {
    return sessionStorage.getItem(KEY) ?? "";
  } catch {
    return "";
  }
};
export const saveKey = (key: string): void => {
  try {
    key ? sessionStorage.setItem(KEY, key) : sessionStorage.removeItem(KEY);
  } catch {
    /* keep working in memory only */
  }
};

/** Short non-reversible tag used to keep each user's session list apart in localStorage. */
export function keyTag(key: string): string {
  let h = 0x811c9dc5;
  for (let i = 0; i < key.length; i++) h = Math.imul(h ^ key.charCodeAt(i), 0x01000193);
  return (h >>> 0).toString(16).padStart(8, "0");
}

export interface SessionInfo {
  id: string;
  title: string;
  updatedAt: number;
}

const listKey = (key: string) => `copilot.sessions.${keyTag(key)}`;

export function loadSessions(key: string): SessionInfo[] {
  try {
    const parsed = JSON.parse(localStorage.getItem(listKey(key)) ?? "[]");
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

export function saveSessions(key: string, sessions: SessionInfo[]): void {
  try {
    localStorage.setItem(listKey(key), JSON.stringify(sessions.slice(0, 50)));
  } catch {
    /* history list is a convenience only */
  }
}
