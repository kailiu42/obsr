import { PanelLeftClose, PanelLeftOpen } from "lucide-react";
import { useState } from "react";
import { Button } from "../components/ui/button";
import { PlaceLinks } from "./PlaceLinks";

const storageKey = "obsr:sidebar-collapsed";

function readCollapsed() {
  try {
    return window.localStorage.getItem(storageKey) === "true";
  } catch {
    return false;
  }
}

export function LeftNavigation({ login }: { login?: string }) {
  const [collapsed, setCollapsed] = useState(readCollapsed);
  const ToggleIcon = collapsed ? PanelLeftOpen : PanelLeftClose;

  function toggleSidebar() {
    setCollapsed(!collapsed);
    try {
      window.localStorage.setItem(storageKey, String(!collapsed));
    } catch {
      // The sidebar remains usable when browser storage is unavailable.
    }
  }

  return (
    <aside
      className="shell-sidebar"
      data-collapsed={collapsed}
      id="left-navigation-area"
    >
      <div className="shell-sidebar-inner">
        <div className="shell-sidebar-heading">
          {!collapsed && <span aria-hidden="true">Places</span>}
          <Button
            id="toggle-sidebar-button"
            variant="ghost"
            size="icon"
            aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
            aria-expanded={!collapsed}
            aria-controls="left-navigation"
            onClick={toggleSidebar}
          >
            <ToggleIcon aria-hidden="true" />
          </Button>
        </div>
        <nav id="left-navigation" aria-label="Places">
          <PlaceLinks login={login} condensed={collapsed} />
        </nav>
      </div>
    </aside>
  );
}
