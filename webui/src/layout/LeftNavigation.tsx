import { FontAwesomeIcon } from "@fortawesome/react-fontawesome";
import { useState } from "react";
import { icons } from "../icons";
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
  const toggleLabel = collapsed ? "Expand sidebar" : "Collapse sidebar";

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
      className={`navbar-themed-colors${collapsed ? " collapsed" : ""}`}
      id="left-navigation-area"
    >
      <nav id="left-navigation" aria-label="Places">
        <p className={`places-title${collapsed ? " visually-hidden" : ""}`}>
          Places
        </p>
        <PlaceLinks login={login} condensed={collapsed} />
      </nav>
      <button
        id="toggle-sidebar-button"
        className="sidebar-toggle"
        type="button"
        aria-expanded={!collapsed}
        aria-controls="left-navigation"
        onClick={toggleSidebar}
      >
        <FontAwesomeIcon icon={collapsed ? icons.expand : icons.collapse} />
        <span className={collapsed ? "visually-hidden" : undefined}>
          {toggleLabel}
        </span>
      </button>
    </aside>
  );
}
