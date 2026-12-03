import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { Button } from "@/components/common/Button";

describe("Button", () => {
  it("renders variants, sizes, and handles clicks", () => {
    const onClick = vi.fn();
    render(
      <Button variant="danger" size="lg" onClick={onClick}>
        Isolate Host
      </Button>,
    );
    const btn = screen.getByRole("button", { name: "Isolate Host" });
    expect(btn.className).toContain("threat-critical");
    expect(btn.className).toContain("h-12");
    fireEvent.click(btn);
    expect(onClick).toHaveBeenCalledTimes(1);
  });
});
