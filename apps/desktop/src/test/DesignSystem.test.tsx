import { useState } from "react";
import { fireEvent, render, screen, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { Button, Input, Textarea, TooltipProvider } from "@/components/ui";
import { ChoiceCard, ChoiceGroup } from "@/components/ui/ChoiceCard";
import { ViewModeSwitch } from "@/components/ui/ViewModeSwitch";

describe("Desktop design system", () => {
  it("keeps pending actions named and blocks duplicate submission", () => {
    const submit = vi.fn();
    render(<Button loading size="toolbar" onClick={submit}>Save</Button>);
    const save = screen.getByRole("button", { name: "Save" });
    expect(save).toBeDisabled();
    expect(save).toHaveAttribute("aria-busy", "true");
    fireEvent.click(save);
    expect(submit).not.toHaveBeenCalled();
  });

  it("exposes invalid state consistently across single and multiline fields", () => {
    render(<><Input error aria-label="Name" /><Textarea error aria-label="Notes" /></>);
    for (const field of screen.getAllByRole("textbox")) {
      expect(field).toHaveAttribute("aria-invalid", "true");
      expect(field).toHaveClass("cfm-field", "border-status-danger");
    }
  });

  it.each(["list", "table"] as const)("keeps the %s layout key and a single highlight", (mode) => {
    function Switch() {
      const [value, setValue] = useState<"list" | "table" | "grid">("grid");
      return (
        <TooltipProvider>
          <ViewModeSwitch
            label="Layout" gridLabel="Cards" listLabel="Rows" listValue={mode}
            value={value} onChange={setValue} testIdPrefix="layout"
          />
        </TooltipProvider>
      );
    }
    render(<Switch />);
    const group = screen.getByRole("group", { name: "Layout" });
    const rows = within(group).getByRole("button", { name: "Rows" });
    fireEvent.click(rows);
    expect(rows).toBe(screen.getByTestId(`layout-${mode}`));
    expect(rows).toHaveAttribute("aria-pressed", "true");
    expect(within(group).getByRole("button", { name: "Cards" })).toHaveAttribute("aria-pressed", "false");
    expect(group.querySelectorAll("[data-selection-pill]")).toHaveLength(1);
  });

  it("lets the keyboard move selection between preview cards", () => {
    function Cards() {
      const [value, setValue] = useState("Paper");
      return (
        <ChoiceGroup aria-label="Palette">
          {["Paper", "Night"].map((name) => (
            <ChoiceCard key={name} selected={value === name} onClick={() => setValue(name)}>
              {name}
            </ChoiceCard>
          ))}
        </ChoiceGroup>
      );
    }
    render(<Cards />);
    const paper = screen.getByRole("radio", { name: "Paper" });
    const night = screen.getByRole("radio", { name: "Night" });
    paper.focus();
    fireEvent.keyDown(paper, { key: "ArrowRight" });
    fireEvent.keyUp(night, { key: "ArrowRight" });
    expect(night).toBeChecked();
    expect(night).toHaveFocus();
    expect(night).toHaveAttribute("tabindex", "0");
    expect(paper).toHaveAttribute("tabindex", "-1");
    fireEvent.keyDown(night, { key: "ArrowRight" });
    expect(paper).toHaveFocus();
    expect(paper).toBeChecked();
  });

  it("keeps per-page controls on shared radii, selection motion and segmented tracks", () => {
    const views = import.meta.glob<string>(
      ["../features/**/*.tsx", "../components/**/*.tsx", "!../**/*.test.tsx"],
      { eager: true, query: "?raw", import: "default" }
    );
    const violations: string[] = [];
    for (const [file, code] of Object.entries(views)) {
      // Tiny illustration details and the user-selectable avatar silhouette have their own shape.
      if (!file.endsWith("/ProfileAvatar.tsx") && /rounded-\[(?:[6-9]|1\d|2\d)px\]/.test(code)) {
        violations.push(file + " • use a radius token");
      }
      if (/\blayoutId=.*(?:segment|selected|pill|activeTab)/i.test(code)) {
        violations.push(file + " • reuse the shared selection motion");
      }
      if (/rounded-full bg-\[var\(--tint-subtle\)\] p-(?:1\b|0\.5|\[\dpx\])/.test(code)) {
        violations.push(file + " • use cfm-segments for the track");
      }
    }
    expect(Object.keys(views).length).toBeGreaterThan(0);
    expect(violations).toEqual([]);
  });
});
