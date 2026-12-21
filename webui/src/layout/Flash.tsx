import { TriangleAlert } from "lucide-react";

interface FlashProps {
  expired: boolean;
  login?: string;
  logoutFailure?: "retry" | "incomplete";
  sessionFailed: boolean;
  retrySession: () => void;
}

export function Flash({
  expired,
  login,
  logoutFailure,
  sessionFailed,
  retrySession,
}: FlashProps) {
  if (!expired && !sessionFailed && !logoutFailure) return null;

  return (
    <div id="flash" className="shell-flash" role="alert" data-expired={expired}>
      <TriangleAlert aria-hidden="true" size={18} />
      {expired ? (
        <span>
          Your session has expired.{" "}
          {login ? (
            <>
              <a className="body-link" href={login}>
                Log In
              </a>{" "}
              to continue.
            </>
          ) : (
            "Reload the page to check whether you can log in again."
          )}
        </span>
      ) : (
        <span>
          {sessionFailed ? (
            <>
              Could not check your session.{" "}
              <button type="button" onClick={retrySession}>
                Try again
              </button>
            </>
          ) : logoutFailure === "retry" ? (
            "Could not log out. Open your account menu to try again."
          ) : (
            "You are signed out of OBSR, but sign-out could not be completed."
          )}
        </span>
      )}
    </div>
  );
}
