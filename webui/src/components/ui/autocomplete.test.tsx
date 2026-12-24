import { fireEvent, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { useState } from "react";
import { expect, test, vi } from "vitest";
import { Autocomplete } from "./autocomplete";

function Field({ submit }: { submit: (value: string) => void }) {
  const [value, setValue] = useState("");
  return (
    <form
      onSubmit={(event) => {
        event.preventDefault();
        submit(String(new FormData(event.currentTarget).get("target")));
      }}
    >
      <label htmlFor="target">Target</label>
      <Autocomplete
        id="target"
        name="target"
        required
        value={value}
        onValueChange={setValue}
        suggestions={["Factory", "Factory:Staging"]}
      />
      <button type="submit">Save</button>
    </form>
  );
}

test("navigates with input focus, ignores composing Enter, and only consumes Enter for a selection", async () => {
  const user = userEvent.setup();
  const submit = vi.fn();
  render(<Field submit={submit} />);
  const input = screen.getByRole("combobox", { name: "Target" });

  await user.type(input, "Fact");
  await user.keyboard("{ArrowDown}{ArrowDown}{ArrowUp}");
  const active = screen.getByRole("option", { name: "Factory" });
  expect(input).toHaveFocus();
  expect(input).toHaveAttribute("aria-activedescendant", active.id);
  expect(active).toHaveAttribute("aria-selected", "true");
  fireEvent.keyDown(input, { key: "Enter", isComposing: true });
  fireEvent.keyDown(input, { key: "Enter", keyCode: 229 });
  expect(input).toHaveValue("Fact");
  expect(active).toBeVisible();

  await user.keyboard("{Enter}");
  expect(input).toHaveValue("Factory");
  expect(input).toHaveAttribute("aria-expanded", "false");
  expect(submit).not.toHaveBeenCalled();

  await user.clear(input);
  await user.type(input, "Manual{ArrowDown}{Escape}");
  expect(input).toHaveValue("Manual");
  expect(input).not.toHaveAttribute("aria-activedescendant");
  await user.keyboard("{Enter}");
  expect(submit).toHaveBeenCalledExactlyOnceWith("Manual");
});

test("pointer selection preserves focus and Tab leaves the input normally", async () => {
  const user = userEvent.setup();
  render(<Field submit={vi.fn()} />);
  const input = screen.getByRole("combobox", { name: "Target" });

  await user.click(input);
  await user.click(screen.getByRole("option", { name: "Factory:Staging" }));
  expect(input).toHaveValue("Factory:Staging");
  expect(input).toHaveFocus();
  await user.keyboard("{ArrowDown}");
  expect(screen.getByRole("listbox")).toBeVisible();
  await user.tab();
  expect(screen.getByRole("button", { name: "Save" })).toHaveFocus();
  expect(screen.queryByRole("listbox")).not.toBeInTheDocument();
});
