"""companion.yml against this project.

The reports name the commands and docs of ansible-ocp-pqc-remediate, the
project that makes the changes, and both print the same restore commands.
companion.yml records what must stay the same. These tests hold this
project to it; `just companion` compares the two projects' files.
"""
import importlib.util
import re
import subprocess
from pathlib import Path

import yaml

from ansible_collections.v1k0d3n.ocp_pqc.plugins.filter import pqc as pqc_filters

ROOT = Path(__file__).resolve().parents[2]
COMPANION = yaml.safe_load((ROOT / "companion.yml").read_text())
SHARED, PROVIDES, USES = COMPANION["shared"], COMPANION["provides"], COMPANION["uses"]
NAME = COMPANION["companion"]["name"]

spec = importlib.util.spec_from_file_location("check_companion", ROOT / "scripts" / "check-companion.py")
check_companion = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check_companion)

RECIPES = check_companion.recipes(ROOT)
JUST_RE = re.compile(r"\bjust ([a-z][a-z0-9-]*)(.?)")
CODE_RE = re.compile(r"```.*?```|`[^`\n]+`", re.S)


def tracked(*suffixes):
    out = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True, check=True).stdout.split()
    return [ROOT / name for name in out if name.endswith(suffixes)]


def commands_in(text):
    """Recipe names after `just` in a text. tls-<step>-apply is a pattern, not a name."""
    return {name for name, after in JUST_RE.findall(text) if after != "<" and not name.endswith("-")}


def companion_steps():
    catalog = yaml.safe_load((ROOT / PROVIDES["catalog"]).read_text())
    return {c["id"]: c["remediation"]["step"] for c in catalog["controls"] if NAME in str(c["remediation"].get("step"))}


def test_this_is_the_audit_side():
    assert COMPANION["project"] == "ansible-ocp-pqc-compliance" and NAME == "ansible-ocp-pqc-remediate"


def test_shared_and_provided_recipes_exist():
    missing = [r for r in SHARED["recipes"] + PROVIDES["recipes"] if r not in RECIPES]
    assert not missing, missing


def test_provided_docs_shared_files_and_the_catalog_exist():
    missing = [p for p in PROVIDES["docs"] + SHARED["files"] + [PROVIDES["catalog"]] if not (ROOT / p).is_file()]
    assert not missing, missing


def test_every_fix_that_names_the_companion_names_a_command_it_provides():
    steps = companion_steps()
    assert {"PQC-TLS-01", "PQC-TLS-02", "PQC-TLS-03", "PQC-OPS-03"} <= set(steps)
    for cid, step in steps.items():
        names = commands_in(step)
        assert names, "%s names no command: %s" % (cid, step)
        assert names <= set(USES["recipes"]), "%s: %s" % (cid, names - set(USES["recipes"]))


def test_step_numbers_in_the_fixes_match_the_shared_step_names():
    """`Step 4: just tls-api-apply` must not drift to another number or name."""
    by_name = {step["name"]: number for number, step in SHARED["steps"].items()}
    seen = set()
    for cid, step in companion_steps().items():
        for name in re.findall(r"just tls-([a-z-]+)-apply", step):
            assert name in by_name, "%s: unknown step name %s" % (cid, name)
            numbers = set(re.findall(r"\b([1-4])\b", step.split(":", 1)[0]))
            if "1 to 4" in step:
                numbers = {"1", "2", "3", "4"}
            assert by_name[name] in numbers, "%s: %s is step %s: %s" % (cid, name, by_name[name], step)
            seen.add(name)
    assert seen == set(by_name)


def test_the_old_shell_project_is_not_named_any_more():
    """Fixes are made with ansible-ocp-pqc-remediate. The shell scripts it
    was ported from must not come back as an instruction."""
    bad = [str(p.relative_to(ROOT)) for p in tracked(".md", ".yml", ".yaml", ".j2", ".py", ".sh", ".html", ".csv", ".txt")
           if "ocp-pqc-upgrades" in p.read_text(errors="replace")
           and p.name not in ("CHANGELOG.md", "test_companion.py")]
    assert not bad, bad


def test_the_restore_commands_are_the_shared_ones():
    template = (ROOT / "collections/ansible_collections/v1k0d3n/ocp_pqc/roles/report/templates/break-glass.txt.j2").read_text()
    assert "export KUBECONFIG=%s" % SHARED["recovery_kubeconfig"] in template
    assert template.count(SHARED["restore_unset"]) == 2                       # through the API, and on a node
    head, tail = SHARED["restore_value"].split("<previous>")
    assert head.endswith('"value":') and tail == "}]'"
    # The template builds the same text with compact JSON.
    assert template.count("to_json(separators=(',', ':'))") == 4 and " | to_json }}" not in template
    sample = (ROOT / "docs/sample/break-glass.txt").read_text()
    assert "export KUBECONFIG=%s" % SHARED["recovery_kubeconfig"] in sample
    restores = [line for line in sample.splitlines() if line.startswith("oc patch apiserver cluster")]
    assert len(restores) == 2 and len(set(restores)) == 1
    assert restores[0] == SHARED["restore_unset"] or (restores[0].startswith(head) and restores[0].endswith(tail)
                                                      and ": " not in restores[0] and ", " not in restores[0])


def test_every_command_in_the_docs_and_the_menu_exists():
    """A renamed recipe must not leave a stale command behind. A command of
    the companion must be listed under uses.recipes."""
    known = RECIPES | set(USES["recipes"])
    bad = []
    for path in tracked(".md"):
        for name in commands_in(" ".join(CODE_RE.findall(path.read_text()))):
            if name not in known:
                bad.append("%s: just %s" % (path.relative_to(ROOT), name))
    workflow = (ROOT / "scripts" / "menu.sh").read_text().split("<<'TEXT'", 1)[1].split("\nTEXT\n", 1)[0]
    assert "just setup" in workflow
    for name in commands_in(workflow):
        if name not in known:
            bad.append("scripts/menu.sh: just %s" % name)
    assert not bad, bad


def test_every_menu_item_is_a_recipe():
    items = re.findall(r"^\d+\|([a-z-]+)\|", (ROOT / "scripts" / "menu.sh").read_text(), re.M)
    assert len(items) > 10 and all(item in RECIPES for item in items), items


def test_every_link_to_a_companion_doc_is_listed():
    linked = set()
    for path in tracked(".md", ".j2", ".yml"):
        linked |= set(re.findall(r"%s/blob/main/(docs/[A-Za-z0-9_-]+\.md)" % re.escape(NAME), path.read_text()))
    assert linked and linked <= set(USES["docs"]), linked - set(USES["docs"])


def test_a_login_that_cannot_be_used_is_explained_in_the_shared_words():
    """Both projects say the same sentence for the same API error."""
    cases = SHARED["login_problems"]
    assert len(cases) >= 7 and all(case["for"] for case in cases)
    assert len({case["says"] for case in cases}) == len(cases)
    for case in cases:
        for sample in case["for"]:
            assert pqc_filters.pqc_login_problem({"msg": sample}) == case["says"], sample
    task = " ".join((ROOT / "collections/ansible_collections/v1k0d3n/ocp_pqc/roles/access_check/tasks/main.yml").read_text().split())
    assert "v1k0d3n.ocp_pqc.pqc_login_problem" in task and SHARED["login_hint"] in task


def test_the_check_script_skips_without_a_checkout_and_fails_when_one_is_required(tmp_path):
    assert check_companion.main([str(tmp_path)]) == 0
    assert check_companion.main(["--require", str(tmp_path)]) == 2
    assert check_companion.main(["--bogus"]) == 2
