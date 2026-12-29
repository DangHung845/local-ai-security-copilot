import { render } from "@testing-library/react";
import { Markdown } from "./Markdown";

describe("Markdown", () => {
  it("never renders raw HTML or links", () => {
    const { container } = render(<Markdown text={'<script>alert(1)</script> [x](javascript:alert(1))'} />);
    expect(container.querySelector("script")).toBeNull();
    expect(container.querySelector("a")).toBeNull();
    expect(container.textContent).toContain("<script>");
  });
  it("renders bold and code fences", () => {
    const { container } = render(<Markdown text={"**hi**\n\n```\nnmap -sV\n```"} />);
    expect(container.querySelector("strong")?.textContent).toBe("hi");
    expect(container.querySelector("pre")?.textContent).toContain("nmap -sV");
  });
});
