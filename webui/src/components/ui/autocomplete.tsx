import { type ComponentProps, useEffect, useId, useRef, useState } from "react";
import { Input } from "./input";

type Props = Omit<
  ComponentProps<typeof Input>,
  "onChange" | "onSelect" | "value"
> & {
  value: string;
  onValueChange: (value: string) => void;
  onSelect?: (value: string) => void;
  suggestions: readonly string[];
  status?: string;
};

export function Autocomplete({
  value,
  onValueChange,
  onSelect = onValueChange,
  suggestions,
  status,
  onFocus,
  onBlur,
  onKeyDown,
  ...props
}: Props) {
  const listId = useId();
  const [open, setOpen] = useState(false);
  const [active, setActive] = useState<string>();
  const list = useRef<HTMLUListElement>(null);
  const activeOption = useRef<HTMLLIElement>(null);
  const expanded = open && suggestions.length > 0;
  const activeIndex =
    expanded && active !== undefined ? suggestions.indexOf(active) : -1;

  useEffect(() => {
    // The input can sit at the bottom of a scrollable dialog. Reveal the
    // popup as soon as it opens, including for pointer users.
    if (expanded)
      (activeOption.current ?? list.current)?.scrollIntoView?.({
        block: "nearest",
      });
  }, [expanded, activeIndex]);

  function close() {
    setOpen(false);
    setActive(undefined);
  }

  function select(option: string) {
    close();
    onSelect(option);
  }

  return (
    <div className="tw:relative tw:min-w-0">
      <Input
        autoComplete="off"
        {...props}
        role="combobox"
        aria-autocomplete="list"
        aria-expanded={expanded}
        aria-controls={expanded ? listId : undefined}
        aria-activedescendant={
          activeIndex < 0 ? undefined : `${listId}-${activeIndex}`
        }
        value={value}
        onChange={(event) => {
          setOpen(true);
          setActive(undefined);
          onValueChange(event.currentTarget.value);
        }}
        onFocus={(event) => {
          setOpen(true);
          onFocus?.(event);
        }}
        onBlur={(event) => {
          close();
          onBlur?.(event);
        }}
        onKeyDown={(event) => {
          // Safari can end composition before dispatching the confirming Enter.
          if (
            event.nativeEvent.isComposing ||
            (event.key === "Enter" && event.nativeEvent.keyCode === 229)
          )
            return;
          onKeyDown?.(event);
          if (event.defaultPrevented) return;

          switch (event.key) {
            case "ArrowDown":
            case "ArrowUp": {
              if (
                event.altKey ||
                event.ctrlKey ||
                event.metaKey ||
                event.shiftKey
              )
                return;
              setOpen(true);
              if (!suggestions.length) return;
              event.preventDefault();
              const index =
                event.key === "ArrowDown"
                  ? Math.min(activeIndex + 1, suggestions.length - 1)
                  : activeIndex < 0
                    ? suggestions.length - 1
                    : Math.max(activeIndex - 1, 0);
              setActive(suggestions[index]);
              break;
            }
            case "Enter":
              if (activeIndex < 0 || active === undefined) return;
              event.preventDefault();
              select(active);
              break;
            case "Escape":
              if (!open) return;
              event.preventDefault();
              event.stopPropagation();
              close();
              break;
            case "ArrowLeft":
            case "ArrowRight":
            case "Home":
            case "End":
              setActive(undefined);
              break;
          }
        }}
      />
      <div
        role="status"
        className={
          open && status && !expanded
            ? "tw:pointer-events-none tw:absolute tw:inset-x-0 tw:top-full tw:z-10 tw:mt-1 tw:rounded-md tw:border tw:border-border tw:bg-popover tw:px-2.5 tw:py-1.5 tw:text-sm tw:text-muted-foreground tw:shadow-md"
            : "tw:sr-only"
        }
      >
        {open ? status : undefined}
      </div>
      {expanded && (
        <ul
          id={listId}
          ref={list}
          role="listbox"
          aria-label="Suggestions"
          className="tw:absolute tw:inset-x-0 tw:top-full tw:z-10 tw:m-0 tw:mt-1 tw:max-h-48 tw:list-none tw:overflow-auto tw:rounded-md tw:border tw:border-border tw:bg-popover tw:p-1 tw:text-popover-foreground tw:shadow-md"
        >
          {suggestions.map((option, index) => (
            <li
              key={option}
              id={`${listId}-${index}`}
              ref={index === activeIndex ? activeOption : undefined}
              role="option"
              aria-selected={index === activeIndex}
              className="tw:cursor-pointer tw:touch-manipulation tw:rounded-sm tw:px-2 tw:py-1.5 tw:font-mono tw:text-sm tw:break-all tw:hover:bg-accent tw:hover:text-accent-foreground tw:aria-selected:bg-accent tw:aria-selected:text-accent-foreground"
              onMouseDown={(event) => event.preventDefault()}
              onClick={() => select(option)}
            >
              {option}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
