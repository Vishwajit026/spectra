import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { HuntBuilder } from "@/components/hunt/HuntBuilder";

describe("HuntBuilder", () => {
  it("adds conditions and generates SQL and KQL", () => {
    render(<HuntBuilder />);

    const fieldSelect = screen.getByLabelText("Condition field");
    fireEvent.change(fieldSelect, { target: { value: "src_ip" } });

    const valueInput = screen.getByLabelText("Condition value");
    fireEvent.change(valueInput, { target: { value: "10.0.0.5" } });

    expect(screen.getByText(/src_ip = '10\.0\.0\.5'/)).toBeTruthy();
    expect(screen.getByText(/src_ip:10\.0\.0\.5/)).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: /Add Condition/i }));
    expect(screen.getAllByLabelText("Condition field")).toHaveLength(2);
  });
});
