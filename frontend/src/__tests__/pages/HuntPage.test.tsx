import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { HuntPage } from "@/pages/HuntPage";

describe("HuntPage", () => {
  it("saves hunts into Saved Hunts list", () => {
    render(<HuntPage />);
    expect(screen.getByText("Threat Hunt Builder")).toBeTruthy();
    fireEvent.change(screen.getByLabelText("Hunt name"), {
      target: { value: "Lateral SMB" },
    });
    fireEvent.click(screen.getByRole("button", { name: /Save Hunt/i }));
    expect(screen.getByText("Lateral SMB")).toBeTruthy();
  });
});
