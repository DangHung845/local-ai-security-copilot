import { parseSse } from "./sse";

describe("parseSse", () => {
  it("parses complete events and keeps the partial tail", () => {
    const { events, rest } = parseSse('event: token\ndata: {"delta":"a"}\n\nevent: token\ndata: {"del');
    expect(events).toEqual([{ event: "token", data: '{"delta":"a"}' }]);
    expect(rest).toBe('event: token\ndata: {"del');
  });
  it("handles CRLF separators", () => {
    const { events } = parseSse('event: done\r\ndata: {}\r\n\r\n');
    expect(events).toEqual([{ event: "done", data: "{}" }]);
  });
});
