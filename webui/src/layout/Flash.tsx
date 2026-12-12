import { FontAwesomeIcon } from "@fortawesome/react-fontawesome";
import Alert from "react-bootstrap/Alert";
import { icons } from "../icons";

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
  return (
    <div id="flash">
      {expired ? (
        <Alert variant="warning" transition={false}>
          <FontAwesomeIcon icon={icons.warning} />
          <span>
            Your session has expired.{" "}
            {login ? (
              <>
                <a className="alert-link" href={login}>
                  Log In
                </a>{" "}
                to continue.
              </>
            ) : (
              "Reload the page to check whether you can log in again."
            )}
          </span>
        </Alert>
      ) : sessionFailed || logoutFailure ? (
        <Alert variant="danger" transition={false}>
          <FontAwesomeIcon icon={icons.warning} />
          <span>
            {sessionFailed ? (
              <>
                Could not check your session.{" "}
                <button
                  className="btn btn-link alert-link"
                  type="button"
                  onClick={retrySession}
                >
                  Try again
                </button>
              </>
            ) : logoutFailure === "retry" ? (
              "Could not log out. Open your account menu to try again."
            ) : (
              "You are signed out of OBSR, but sign-out could not be completed."
            )}
          </span>
        </Alert>
      ) : null}
    </div>
  );
}
