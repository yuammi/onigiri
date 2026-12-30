import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import i18n from "@/i18n";
import { api, type Receipt } from "@/lib/api";
import { WorkCenter, WorkButtons } from "./WorkCenter";

afterEach(() => {
  vi.restoreAllMocks();
});

it("previews local data, only submits eligible rows, and retries failures alone", async () => {
  await i18n.changeLanguage("en-US");
  const jobs: Receipt[] = [];
  vi.spyOn(api, "workHistory").mockImplementation(async () => ({
    status: "ok",
    data: [...jobs],
  }));
  vi.spyOn(api, "listProfiles").mockResolvedValue([]);
  vi.spyOn(api, "listProxies").mockResolvedValue([]);
  vi.spyOn(api, "readMigrationSheet").mockResolvedValue({
    status: "ok",
    data: [
      ["Name", "Proxy"],
      ["One", ""],
      ["Two", ""],
      ["Three", "missing"],
    ],
  });
  const run = vi.spyOn(api, "runWork").mockImplementation(async (id, items) => {
    const receipt: Receipt = {
      id,
      kind: "import",
      phase: jobs.length ? "finished" : "failed",
      created: Date.now(),
      total: items.length,
      done: items.length,
      failures: jobs.length ? [] : [[1, "duplicate"]],
    };
    jobs.unshift(receipt);
    return { status: "ok", data: receipt };
  });
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  render(
    <QueryClientProvider client={client}>
      <WorkCenter>
        <WorkButtons />
      </WorkCenter>
    </QueryClientProvider>,
  );
  const click = (name: string) =>
    fireEvent.click(screen.getByRole("button", { name }));
  click("Task center");
  click("Import");
  fireEvent.change(screen.getByPlaceholderText("Name,Group,Notes"), {
    target: { value: "example" },
  });
  click("Preview import");
  const submit = await screen.findByRole(
    "button",
    { name: "Import 2 profiles" },
    { timeout: 4000 },
  );
  expect(run).not.toHaveBeenCalled();
  await waitFor(() => expect(submit).toBeEnabled());
  fireEvent.click(submit);
  fireEvent.click(await screen.findByRole("button", { name: "Retry 1" }));
  expect(run.mock.calls[0][1]).toHaveLength(2);
  expect(run.mock.calls[1][1]).toEqual([run.mock.calls[0][1][1]]);
  await screen.findByText("Completed");
}, 15000);
