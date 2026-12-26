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
        # Keep the stock fetch and unpack while excluding unrelated build/package
        # task dependencies from this source-only fixture.
        'python () {\n'
        '    for task in tuple(d.getVar("__BBTASKS", False) or []):\n'
        '        if task not in ("do_fetch", "do_unpack"):\n'
        '            bb.build.deltask(task, d)\n'
        '}\n'
    )
    uri = "git:///obsr/layers/test/source;protocol=file;branch=main"
    (recipes / f"{pn}.bb").write_text(common + f'SRC_URI = "{uri}"\nSRCREV = "{old}"\n')
    proxy = "http://127.0.0.1:9"

    def invoke(name, mode="plan", *, conf="", targets=target, **kwargs):
        return contract.invoke(
            name, layer, mode, targets=targets,
            local_conf='BBMASK += "/opt/obsr/oe-core/meta/recipes-"\n' + conf, **kwargs,
        )

    def plan_downloads(name, **kwargs):
        plan, _ = invoke(name, **kwargs)
        [unit] = [item for item in plan["units"] if item["unit"] == pn]
        return unit.get("downloads", [])

    def offline_checkout(name, content, shallow, **kwargs):
        # A file-protocol SRC_URI must not mask a bad mirror in an offline build.
        hidden = repo.with_name("unavailable")
        repo.rename(hidden)
        try:
            result, log = invoke(name, "build", targets=[f"{pn}:unpack"], **kwargs)
        finally:
            hidden.rename(repo)
        [unit] = result["units"]
        assert unit["status"]["code"] == "succeeded", f"{result}\n{log}"
        [payload] = (contract.scratch / name / "tmp/work").glob("**/git/hello")
        assert payload.read_text() == content
        assert (payload.parent / ".git/shallow").is_file() == shallow
        return unit["status"]["actual_signature"]

    generate_shallow = 'BB_GIT_SHALLOW = "1"\nBB_GENERATE_SHALLOW_TARBALLS = "1"\n'
    consume_shallow = 'BB_GIT_SHALLOW = "1"\nBB_GENERATE_SHALLOW_TARBALLS = "0"\n'
    [old_shallow] = plan_downloads("source-old-shallow-plan", conf=generate_shallow)
    old_shallow_name = old_shallow["filename"]
    assert old_shallow_name.startswith("gitshallow_"), old_shallow
    assert "revisions" not in old_shallow, old_shallow
    invoke("source-old-shallow-fetch", "fetch", conf=generate_shallow, proxy=proxy,
           downloads={pn: [old_shallow]})
    mirror = contract.scratch / "source-mirror"
    shutil.copytree(contract.mirror, mirror, copy_function=os.link)
    shutil.copyfile(contract.scratch / "source-old-shallow-fetch/downloads" / old_shallow_name,
                    mirror / old_shallow_name)
    assert not plan_downloads("source-old-shallow-hit", conf=consume_shallow, mirror=mirror)

    [required] = plan_downloads("source-old-plan")
    filename = required["filename"]
    assert filename.startswith("git2_"), required
    assert required["revisions"] == [{"revision": old, "branch": "main"}], required
    selection = {pn: [required]}
    invoke("source-old-fetch", "fetch", proxy=proxy, downloads=selection)
    shutil.copyfile(contract.scratch / "source-old-fetch/downloads" / filename, mirror / filename)
    before = hashlib.sha256((mirror / filename).read_bytes()).hexdigest()
    assert not plan_downloads("source-old-hit", mirror=mirror)
    offline_checkout("source-old-shallow-build", "old source payload\n", True,
                     conf=consume_shallow, mirror=mirror)

    new = commit("new source payload\n")
    pinned = {"mirror": mirror, "revisions": {pn: new}}
    [new_shallow] = plan_downloads("source-new-shallow-plan", conf=generate_shallow, **pinned)
    new_shallow_name = new_shallow["filename"]
    assert new_shallow_name != old_shallow_name and new_shallow_name.startswith("gitshallow_")
    # Simulate a wrong-revision shallow artifact stored under the expected name.
    stale_shallow = mirror / new_shallow_name
    shutil.copyfile(mirror / old_shallow_name, stale_shallow)
    stale_digest = hashlib.sha256(stale_shallow.read_bytes()).hexdigest()
    refreshed = {**required, "revisions": [{"revision": new, "branch": "main"}]}
    assert plan_downloads("source-new-plan", conf=consume_shallow, **pinned) == [refreshed]
    fetched, _ = invoke("source-refetch", "fetch", conf=consume_shallow, proxy=proxy,
                        downloads={pn: [refreshed]}, **pinned)
    [replacement] = fetched["downloads"]
    assert replacement["filename"] == filename and replacement["sha256"] != before, fetched
    assert hashlib.sha256((mirror / filename).read_bytes()).hexdigest() == before
    shutil.copyfile(contract.scratch / "source-refetch/downloads" / filename, mirror / filename)
    plan, _ = invoke("source-new-hit", targets=[f"{pn}:unpack"], conf=consume_shallow, **pinned)
    [unit] = plan["units"]
    assert not unit.get("downloads"), unit
    actual = offline_checkout("source-new-build", "new source payload\n", False,
                              conf=consume_shallow, **pinned)
    assert actual == unit["signature"]
    assert not (contract.scratch / "source-new-build/downloads" / new_shallow_name).exists()
    assert hashlib.sha256(stale_shallow.read_bytes()).hexdigest() == stale_digest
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
