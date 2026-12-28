import { Popover } from "@base-ui/react/popover";
import { ChevronUp, LayoutList } from "lucide-react";
import { useRef, useState } from "react";
import { Button } from "../components/ui/button";
import { QuickAccess } from "./QuickAccess";

export function BottomNavigation() {
  const [open, setOpen] = useState(false);
  const region = useRef<HTMLElement>(null);

  return (
    <nav
      id="bottom-navigation-area"
      className="shell-bottom"
      ref={region}
      aria-label="Quick Access"
    >
      <Popover.Root open={open} onOpenChange={setOpen}>
        <Popover.Trigger render={<Button variant="ghost" />}>
          <LayoutList aria-hidden="true" />
          Quick Access
          <ChevronUp aria-hidden="true" />
        </Popover.Trigger>
        <Popover.Portal container={region}>
          <Popover.Positioner
            side="top"
            align="start"
            sideOffset={8}
            className="shell-quick-access-position"
          >
            <Popover.Popup
              className="shell-quick-access-popup"
              aria-label="Quick Access"
              onClick={(event) => {
                if (
                  event.target instanceof Element &&
                  event.target.closest("a[href]") &&
                  !event.metaKey &&
                  !event.ctrlKey &&
                  !event.shiftKey &&
                  !event.altKey
                ) {
                  setOpen(false);
                }
              }}
            >
              <QuickAccess />
            </Popover.Popup>
          </Popover.Positioner>
        </Popover.Portal>
      </Popover.Root>
    </nav>
  );
}
