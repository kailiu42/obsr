# SPDX-License-Identifier: GPL-2.0-only
"""Source regressions using the release's real offline BitBake."""

import hashlib
import os
import shutil
import subprocess


def source_contract(contract, stock):
    layer = contract.snapshot(stock, "source-layer")
    repo = layer / "source"
    repo.mkdir()

    def git(*args):
        return subprocess.check_output(["git", "-C", repo, *args], text=True).strip()

    def commit(content):
        (repo / "hello").write_text(content)
        git("add", "hello")
        git("-c", "user.name=Contract", "-c", "user.email=contract@invalid",
            "commit", "-qm", "fixture")
        return git("rev-parse", "HEAD")

    git("init", "--quiet", "--initial-branch=main")
    old = commit("old source payload\n")
    recipes = layer / "recipes-test/leaf"
    pn = "obsr-refresh"
    target = [f"{pn}:fetch"]
    common = (
        'LICENSE = "CLOSED"\nINHIBIT_DEFAULT_DEPS = "1"\n'
        # Keep the stock do_fetch while excluding unrelated build/package
        # task dependencies from this source-only fixture.
        'python () {\n'
        '    for task in tuple(d.getVar("__BBTASKS", False) or []):\n'
        '        if task != "do_fetch":\n'
        '            bb.build.deltask(task, d)\n'
        '}\n'
    )
    uri = "git:///obsr/layers/test/source;protocol=file;branch=main"
    (recipes / f"{pn}.bb").write_text(common + f'SRC_URI = "{uri}"\nSRCREV = "{old}"\n')
    proxy = "http://127.0.0.1:9"

    def invoke(name, mode="plan", **kwargs):
        return contract.invoke(name, layer, mode, targets=target,
                               local_conf='BBMASK += "/opt/obsr/oe-core/meta/recipes-"\n',
                               **kwargs)

    def plan_downloads(name, **kwargs):
        plan, _ = invoke(name, **kwargs)
        [unit] = [item for item in plan["units"] if item["unit"] == pn]
        return unit.get("downloads", [])

    [required] = plan_downloads("source-old-plan")
    filename = required["filename"]
    assert filename.startswith("git2_"), required
    selection = {pn: [required]}
    invoke("source-old-fetch", "fetch", proxy=proxy, downloads=selection)
    mirror = contract.scratch / "source-mirror"
    shutil.copytree(contract.mirror, mirror, copy_function=os.link)
    shutil.copyfile(contract.scratch / "source-old-fetch/downloads" / filename, mirror / filename)
    before = hashlib.sha256((mirror / filename).read_bytes()).hexdigest()
    assert not plan_downloads("source-old-hit", mirror=mirror)

    new = commit("new source payload\n")
    pinned = {"mirror": mirror, "revisions": {pn: new}}
    assert plan_downloads("source-new-plan", **pinned) == [required]
    fetched, _ = invoke("source-refetch", "fetch", proxy=proxy, downloads=selection, **pinned)
    [replacement] = fetched["downloads"]
    assert replacement["filename"] == filename and replacement["sha256"] != before, fetched
    assert hashlib.sha256((mirror / filename).read_bytes()).hexdigest() == before
    shutil.copyfile(contract.scratch / "source-refetch/downloads" / filename, mirror / filename)
    assert not plan_downloads("source-new-hit", **pinned)
    assert not plan_downloads("source-old-still-present", mirror=mirror)

    # The preferred version must not be overwritten by a nonpreferred AUTOREV
    # sibling. Named fixed revisions, on the other hand, retain precedence.
    dynamic = recipes / "obsr-mixed_1.0.bb"
    fixed = recipes / "obsr-mixed_2.0.bb"
    dynamic.write_text(common + f'SRC_URI = "{uri}"\nSRCREV = "${{AUTOREV}}"\n')
    fixed.write_text(common + f'SRC_URI = "{uri}"\nSRCREV = "{old}"\n')
    invoke("source-conflicting-versions", "resolve", proxy=proxy,
           error=r"obsr-mixed: .*changes the fixed revision")
    fixed.write_text(common + f'SRC_URI = "{uri};name=fixed"\nSRCREV_fixed = "{old}"\n')
    two_sources = (common + f'SRC_URI = "{uri} {uri};name=aux"\n'
                   'SRCREV = "${AUTOREV}"\nSRCREV_FORMAT = "default_aux"\n')
    dynamic.write_text(two_sources +
                       f'SRCREV_aux = "${{@d.getVar(\'SRCREV:pn-obsr-mixed\') or {old!r}}}"\n')
    invoke("source-conflicting-scm", "resolve", proxy=proxy,
           error=r"obsr-mixed: .*changes the fixed revision selected by SRCREV_aux")
    dynamic.write_text(two_sources + f'SRCREV_aux = "{old}"\n')
    resolved, _ = invoke("source-compatible-versions", "resolve", proxy=proxy)
    assert resolved["revisions"] == {"obsr-mixed": new}, resolved
