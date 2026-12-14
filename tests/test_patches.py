"""Patch Preview & Apply: re-validation, path traversal, symlinks, conflicts, backups."""

from __future__ import annotations

import asyncio
import os
from pathlib import Path

import pytest

from argus.deterministic import load_rules
from argus.models import ScanLimits
from argus.patches.edits import Edit, RebaseConflict, apply_edits, rebase_edits
from argus.patches.service import PatchError, PatchService, check_relative, resolve_patch_target
from argus.redblue import run_agents

RULES = load_rules()


@pytest.fixture
def setup(tmp_path: Path, vulnerable_app: Path, isolated_user_state: Path):
    result = asyncio.run(run_agents(vulnerable_app, ScanLimits(), RULES))
    service = PatchService(isolated_user_state)
    service.register(result.root, result.drafts)
    patches = {(p.file_path, p.fix_id): p for p in result.report.patches}
    return service, patches, vulnerable_app, [tmp_path]


def test_preview_reads_only(setup) -> None:
    service, patches, app, roots = setup
    p = patches[("app/views.py", "sql-parameterize")]
    before = (app / "app/views.py").read_bytes()
    body = service.preview(p.id, roots)
    assert body["state"] == "ready" and body["patch"]["diff"] == p.diff
    assert (app / "app/views.py").read_bytes() == before


def test_apply_requires_confirmation(setup) -> None:
    service, patches, app, roots = setup
    p = patches[("app/views.py", "sql-parameterize")]
    with pytest.raises(PatchError) as err:
        service.apply(p.id, roots, confirm=False)
    assert err.value.status_code == 400
    assert "id = '\" + user_id" in (app / "app/views.py").read_text()


def test_apply_writes_backup_and_revert_restores(setup, isolated_user_state: Path) -> None:
    service, patches, app, roots = setup
    p = patches[("app/views.py", "sql-parameterize")]
    target = app / "app/views.py"
    original = target.read_bytes()
    mode = os.stat(target).st_mode
    out = service.apply(p.id, roots, confirm=True)
    assert out["status"] == "applied" and not out["rebased"]
    assert 'WHERE id = ?", (user_id,))' in target.read_text()
    assert os.stat(target).st_mode == mode
    backups = list((isolated_user_state / "patch_backups").rglob("*.orig"))
    assert len(backups) == 1 and backups[0].read_bytes() == original
    if os.name == "posix":
        assert backups[0].stat().st_mode & 0o077 == 0
    assert service.preview(p.id, roots)["state"] == "applied"
    with pytest.raises(PatchError) as err:
        service.apply(p.id, roots, confirm=True)
    assert err.value.status_code == 409
    service.revert(p.id, roots, confirm=True)
    assert target.read_bytes() == original
    assert not list(target.parent.glob(".argus-patch-*"))  # no temp files left


def test_second_patch_to_same_file_is_rebased(setup) -> None:
    service, patches, app, roots = setup
    service.apply(patches[("app/views.py", "secret-from-env")].id, roots, confirm=True)  # inserts a line
    out = service.apply(patches[("app/views.py", "sql-parameterize")].id, roots, confirm=True)
    assert out["rebased"] and "diff" in out
    text = (app / "app/views.py").read_text()
    assert text.count("import os") == 1 and "(user_id,)" in text and "os.environ" in text


def test_conflicting_change_is_refused(setup) -> None:
    service, patches, app, roots = setup
    target = app / "app/views.py"
    target.write_text(target.read_text().replace("SELECT *", "SELECT id"))
    p = patches[("app/views.py", "sql-parameterize")]
    assert service.preview(p.id, roots)["state"] == "changed"
    with pytest.raises(PatchError) as err:
        service.apply(p.id, roots, confirm=True)
    assert err.value.status_code == 409


def test_revoked_root_is_refused(setup, tmp_path: Path) -> None:
    service, patches, app, _ = setup
    elsewhere = tmp_path / "other_root"
    elsewhere.mkdir()
    with pytest.raises(PatchError) as err:
        service.apply(patches[("config.yaml", "debug-off")].id, [elsewhere], confirm=True)
    assert err.value.status_code == 403


@pytest.mark.skipif(os.name != "posix", reason="symlinks")
def test_symlink_swapped_in_is_refused(setup, tmp_path: Path) -> None:
    service, patches, app, roots = setup
    outside = tmp_path.parent / f"{tmp_path.name}_outside.yaml"
    outside.write_text("debug: true\n")
    (app / "config.yaml").unlink()
    (app / "config.yaml").symlink_to(outside)
    with pytest.raises(PatchError) as err:
        service.apply(patches[("config.yaml", "debug-off")].id, roots, confirm=True)
    assert err.value.status_code == 403
    assert outside.read_text() == "debug: true\n"


@pytest.mark.skipif(os.name != "posix", reason="symlinks")
def test_symlinked_parent_directory_is_refused(tmp_path: Path) -> None:
    root = tmp_path / "root"
    real = tmp_path / "real"
    real.mkdir()
    (real / "f.py").write_text("x = 1\n")
    root.mkdir()
    (root / "sub").symlink_to(real)
    with pytest.raises(PatchError) as err:
        resolve_patch_target(root.resolve(), "sub/f.py", [tmp_path])
    assert err.value.status_code == 403


@pytest.mark.parametrize("rel", ["../x.py", "a/../../x.py", "/etc/passwd", "~/x", "a\\..\\b", "", "a\x00b"])
def test_unsafe_relative_paths(rel: str) -> None:
    with pytest.raises(PatchError):
        check_relative(rel)


def test_unknown_patch_is_404(isolated_user_state: Path) -> None:
    with pytest.raises(PatchError) as err:
        PatchService(isolated_user_state).preview("PATCH-000000000000", [])
    assert err.value.status_code == 404


def test_edits_keep_line_endings_and_rebase() -> None:
    text = "a\r\nb\r\nc\r\n"
    assert apply_edits(text, [Edit(2, "B", ("x",))]) == "a\r\nx\r\nB\r\nc\r\n"
    moved = rebase_edits("new\na\nb\nc\n", [Edit(2, "B")], {2: "b"})
    assert moved == [Edit(3, "B")]
    with pytest.raises(RebaseConflict):
        rebase_edits("a\nZ\nc\n", [Edit(2, "B")], {2: "b"})
