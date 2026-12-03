import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { App } from "@/App";

describe("App", () => {
  it("renders Spectra dashboard shell", () => {
    render(<App />);
    expect(screen.getByText("Spectra")).toBeTruthy();
    expect(screen.getByText("Live Pulse")).toBeTruthy();
  });
});
