import { useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { configurationOptions } from "../api/queries/instance";

function ConfiguredInstanceName() {
  const configuration = useQuery(configurationOptions());
  return (
    <strong>
      {(configuration.isSuccess && configuration.data.name.trim()) || "OBSR"}
    </strong>
  );
}

export function Footer({ isAdmin }: { isAdmin: boolean }) {
  return (
    <footer id="footer">
      <nav
        className="shell-container shell-footer-links"
        aria-label="Site information"
      >
        {isAdmin ? <ConfiguredInstanceName /> : <strong>OBSR</strong>}
        <Link to="/about">About</Link>
        <Link to="/docs">Documentation</Link>
        <Link to="/api-docs">API</Link>
        <a
          href="https://github.com/kailiu42/obsr"
          target="_blank"
          rel="noopener noreferrer"
        >
          GitHub
        </a>
        <a
          href="https://github.com/kailiu42/obsr/issues"
          target="_blank"
          rel="noopener noreferrer"
        >
          Issues
        </a>
      </nav>
    </footer>
  );
}
