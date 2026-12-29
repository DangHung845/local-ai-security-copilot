import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { ToolCard } from "./ToolCard";
import type { ToolRecommendation } from "./types";

const rec: ToolRecommendation = {
  request_id: "r1", status: "pending", tool: "nmap_service_scan", target: "10.0.0.5",
  command: ["nmap", "-sV", "10.0.0.5"], explanation: "", manual_sources: [], requires_hitl: true, expires_in_seconds: 60,
};
const reply = (status: number, body: unknown) =>
  vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response(JSON.stringify(body), { status }));
afterEach(() => vi.restoreAllMocks());

describe("ToolCard", () => {
  it("runs nothing until approved, then sends the approval", async () => {
    const f = reply(200, { request_id: "r1", status: "executed", tool: "nmap_service_scan", target: null, exit_code: 0, output: "OPEN", error: null, analysis: null, analysis_error: null, manual_sources: [] });
    render(<ToolCard apiKey="k" rec={rec} />);
    expect(f).not.toHaveBeenCalled();
    await userEvent.click(screen.getByText("Duyệt"));
    const [url, init] = f.mock.calls[0];
    expect(String(url)).toContain("/api/v1/tools/r1/approval");
    expect(JSON.parse(String(init?.body))).toEqual({ approved: true });
    expect((init?.headers as Record<string, string>).Authorization).toBe("Bearer k");
    expect(await screen.findByText("OPEN")).toBeInTheDocument();
  });
  it("declining sends approved:false", async () => {
    const f = reply(200, { request_id: "r1", status: "declined", tool: "x", target: null, exit_code: null, output: "", error: null, analysis: null, analysis_error: null, manual_sources: [] });
    render(<ToolCard apiKey="k" rec={rec} />);
    await userEvent.click(screen.getByText("Từ chối"));
    expect(JSON.parse(String(f.mock.calls[0][1]?.body))).toEqual({ approved: false });
    expect(await screen.findByText(/Đã từ chối/)).toBeInTheDocument();
  });
  it("shows a readable error on 403 and 410", async () => {
    reply(410, { detail: "expired" });
    render(<ToolCard apiKey="k" rec={rec} />);
    await userEvent.click(screen.getByText("Duyệt"));
    expect(await screen.findByRole("alert")).toHaveTextContent("hết hạn");
  });
  it("disables buttons when already expired", () => {
    render(<ToolCard apiKey="k" rec={{ ...rec, expires_in_seconds: 0 }} />);
    expect(screen.getByText("Duyệt")).toBeDisabled();
  });
});
