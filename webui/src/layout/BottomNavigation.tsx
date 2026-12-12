import { FontAwesomeIcon } from "@fortawesome/react-fontawesome";
import { useRef, useState } from "react";
import Dropdown from "react-bootstrap/Dropdown";
import Navbar from "react-bootstrap/Navbar";
import { icons } from "../icons";
import { PlaceLinks } from "./PlaceLinks";

export function BottomNavigation({ login }: { login?: string }) {
  const [open, setOpen] = useState(false);
  const toggle = useRef<HTMLButtonElement>(null);

  function closePlaces() {
    setOpen(false);
    toggle.current?.focus();
  }

  return (
    <div id="bottom-navigation-area">
      <Navbar
        className="bottom-navigation navbar-themed-colors"
        aria-label="Places"
      >
        <Dropdown
          className="mobile-places"
          drop="up"
          show={open}
          onToggle={setOpen}
        >
          <Dropdown.Toggle
            ref={toggle}
            variant="outline-light"
            className="mobile-places-toggle"
            aria-controls="mobile-places-links"
          >
            <FontAwesomeIcon icon={icons.places} />
            Places
          </Dropdown.Toggle>
          <Dropdown.Menu
            id="mobile-places-links"
            variant="dark"
            renderOnMount
            hidden={!open}
          >
            <PlaceLinks login={login} onNavigate={closePlaces} />
          </Dropdown.Menu>
        </Dropdown>
      </Navbar>
    </div>
  );
}
