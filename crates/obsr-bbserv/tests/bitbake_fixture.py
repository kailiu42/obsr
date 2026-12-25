"""Process entry points for the optional BitBake black-box tests."""

import os
import runpy
import sys


def run_native_test(runner, suite, test):
    import hashserv
    from hashserv import tests

    base = {
        "tcp": "TestHashEquivalenceTCPServer",
        "cli": "TestHashEquivalenceClient",
    }[suite]

    class NativeClient(getattr(tests, base)):
        """Run unmodified upstream client test methods against a real OBSR listener."""

        def setUp(self):
            self.server_address = os.environ["OBSR_BBSERV_NATIVE_ADDR"]
            self.client_index = 0
            self.client = hashserv.create_client(self.server_address)
            self.addCleanup(self.client.close)

    # bitbake-selftest resolves requested tests in its __main__ namespace.
    sys.argv = [runner, "-v", f"NativeClient.{test}"]
    runpy.run_path(runner, init_globals={"NativeClient": NativeClient}, run_name="__main__")


def run_pr_server(database, socket_path, access):
    from prserv.serv import PRServer

    server = PRServer(database, read_only=access == "ro")
    server.start_unix_server(socket_path)
    server.serve_forever()


if __name__ == "__main__":
    entry, *args = sys.argv[1:]
    {"native": run_native_test, "pr": run_pr_server}[entry](*args)
