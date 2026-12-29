#!/usr/bin/env python3
"""Run the RFC-0009 contract capture in the operator's disposable lab."""

import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory


def main():
    if len(sys.argv) != 2:
        raise SystemExit("usage: contract-run.py RUN_DIR")

    run = Path(sys.argv[1]).resolve(strict=True)
    lab = Path(os.environ["OBSR_QA_CHECK_LAB"])
    fixtures = Path(__file__).resolve().parent
    env = os.environ.copy()
    env.setdefault("OBSR_QA_CONTRACT_PRE_MIGRATION", str(lab / "contract-before.json"))
    env["OBSR_QA_CONTRACT_BROWSER_CONFIG"] = str(lab / "browser-config.json")
    os.umask(0o077)
    with TemporaryDirectory(prefix="contract-", dir=lab) as private:
        browser = Path(private) / "browser.json"
        with browser.open("xb") as output:
            subprocess.run(
                ["node", fixtures / "browser.mjs", lab / "browser-config.json"],
                stdout=output,
                check=True,
            )
        env["OBSR_QA_CONTRACT_BROWSER"] = str(browser)
        subprocess.run(
            [sys.executable, fixtures / "contract/collect.py", "contract", run],
            env=env,
            check=True,
        )


if __name__ == "__main__":
    main()
