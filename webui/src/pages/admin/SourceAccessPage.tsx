import { Link, useSearch } from "@tanstack/react-router";
import { useSession } from "../../auth";
import { AdminPage } from "./AdminPage";
import { SourceAdminGate } from "./sourceAdminFields";
import { CredentialsTab } from "./CredentialsTab";
import { DomainsTab } from "./DomainsTab";
import { EgressTab } from "./EgressTab";

const tabs = [
  { id: "domains", label: "Trust domains", Panel: DomainsTab },
  { id: "credentials", label: "SCM credentials", Panel: CredentialsTab },
  { id: "egress", label: "Outbound origins", Panel: EgressTab },
] as const;

export function SourceAccessPage() {
  return (
    <AdminPage title="Source Access">
      <SourceAccessSettings />
    </AdminPage>
  );
}

function SourceAccessSettings() {
  const session = useSession();
  const { tab = "domains" } = useSearch({ from: "/admin/sources" });
  const user = session.data?.user;
  if (!user?.is_admin) return null;
  const { Panel } = tabs.find(({ id }) => id === tab) ?? tabs[0];

  return (
    <SourceAdminGate key={user.login} login={user.login}>
      <div className="tw:grid tw:min-w-0 tw:max-w-4xl tw:gap-5">
        <nav className="resource-tabs" aria-label="Source access sections">
          {tabs.map(({ id, label }) => (
            <Link
              key={id}
              to="/admin/sources"
              search={{ tab: id }}
              activeOptions={{ exact: true, includeSearch: true }}
              activeProps={{ "aria-current": id === tab ? "page" : undefined }}
              inactiveProps={{
                "aria-current": id === tab ? "page" : undefined,
              }}
            >
              {label}
            </Link>
          ))}
        </nav>
        <Panel login={user.login} />
      </div>
    </SourceAdminGate>
  );
}
