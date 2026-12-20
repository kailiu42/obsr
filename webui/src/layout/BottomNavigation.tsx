import { Popover } from "@base-ui/react/popover";
import { ChevronUp, Compass } from "lucide-react";
import { useRef, useState } from "react";
import { Button } from "../components/ui/button";
import { PlaceLinks } from "./PlaceLinks";

export function BottomNavigation({ login }: { login?: string }) {
  const [open, setOpen] = useState(false);
  const region = useRef<HTMLElement>(null);

  return (
    <nav
      id="bottom-navigation-area"
      className="shell-bottom"
      ref={region}
      aria-label="Places"
    >
      <Popover.Root open={open} onOpenChange={setOpen}>
        <Popover.Trigger render={<Button variant="ghost" />}>
          <Compass aria-hidden="true" />
          Places
          <ChevronUp aria-hidden="true" />
        </Popover.Trigger>
        <Popover.Portal container={region}>
          <Popover.Positioner
            side="top"
            align="start"
            sideOffset={8}
            className="shell-places-position"
          >
            <Popover.Popup className="shell-places-popup" aria-label="Places">
              <PlaceLinks login={login} onNavigate={() => setOpen(false)} />
            </Popover.Popup>
          </Popover.Positioner>
        </Popover.Portal>
      </Popover.Root>
    </nav>
  );
}
