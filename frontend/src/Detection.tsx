import { useState } from "react";
import { api, describeError } from "./api";
import type { DetectionReport } from "./types";

const pct = (x: number) => `${(x * 100).toFixed(1)}%`;

export function Detection({ apiKey }: { apiKey: string }) {
  const [dataset, setDataset] = useState("cic-ids2017");
  const [file, setFile] = useState<File | null>(null);
  const [split, setSplit] = useState("random");
  const [threshold, setThreshold] = useState("0.5");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [report, setReport] = useState<DetectionReport | null>(null);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    if (!file) return;
    const form = new FormData();
    form.append("dataset", dataset);
    form.append("data_file", file);
    form.append("split_strategy", split);
    form.append("threshold", threshold);
    setBusy(true);
    setError("");
    setReport(null);
    try {
      setReport(await api.detection(apiKey, form));
    } catch (err) {
      setError(describeError(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="detection">
      <form onSubmit={submit}>
        <label>Dataset
          <select value={dataset} onChange={(e) => setDataset(e.target.value)}>
            <option value="cic-ids2017">CIC-IDS2017</option>
            <option value="unsw-nb15">UNSW-NB15</option>
          </select>
        </label>
        <label>File CSV <input type="file" accept=".csv" onChange={(e) => setFile(e.target.files?.[0] ?? null)} /></label>
        <label>Cách chia
          <select value={split} onChange={(e) => setSplit(e.target.value)}>
            <option value="random">Ngẫu nhiên</option>
            <option value="time">Theo thời gian</option>
          </select>
        </label>
        <label>Ngưỡng <input type="number" min="0" max="1" step="0.05" value={threshold} onChange={(e) => setThreshold(e.target.value)} /></label>
        <button type="submit" disabled={busy || !file}>{busy ? "Đang phân tích…" : "Phân tích"}</button>
      </form>
      {error && <p className="error" role="alert">{error}</p>}
      {report && (
        <div className="report">
          <table>
            <tbody>
              <tr><th>Accuracy</th><td>{pct(report.accuracy)}</td></tr>
              <tr><th>Precision</th><td>{pct(report.precision)}</td></tr>
              <tr><th>Recall</th><td>{pct(report.recall)}</td></tr>
              <tr><th>F1</th><td>{pct(report.f1)}</td></tr>
              <tr><th>PR-AUC</th><td>{report.pr_auc_average_precision.toFixed(3)}</td></tr>
              <tr><th>Train / test</th><td>{report.train_count} / {report.test_count}</td></tr>
            </tbody>
          </table>
          <h3>Ma trận nhầm lẫn</h3>
          <table>
            <thead><tr><th></th><th>Dự đoán thường</th><th>Dự đoán tấn công</th></tr></thead>
            <tbody>
              <tr><th>Thực tế thường</th><td>{report.confusion_matrix[0]?.[0]}</td><td>{report.confusion_matrix[0]?.[1]}</td></tr>
              <tr><th>Thực tế tấn công</th><td>{report.confusion_matrix[1]?.[0]}</td><td>{report.confusion_matrix[1]?.[1]}</td></tr>
            </tbody>
          </table>
          {report.recall_by_attack_type && (
            <>
              <h3>Recall theo loại tấn công</h3>
              <table><tbody>
                {Object.entries(report.recall_by_attack_type).map(([k, v]) => <tr key={k}><th>{k}</th><td>{pct(v)}</td></tr>)}
              </tbody></table>
            </>
          )}
          <h3>Dòng bị gắn cờ ({report.flagged_rows_returned}/{report.predicted_attack_count})</h3>
          <table><tbody>
            {report.flagged_rows.map((r) => <tr key={r.row_number}><th>#{r.row_number}</th><td>{r.attack_probability.toFixed(3)}</td></tr>)}
          </tbody></table>
        </div>
      )}
    </div>
  );
}
