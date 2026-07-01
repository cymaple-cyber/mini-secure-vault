import io
from collections.abc import Callable
from pathlib import Path

from mini_secure_vault.cli import main


def run_cli(
    path: Path,
    args: list[str],
    *,
    passwords: list[str],
    inputs: list[str] | None = None,
) -> tuple[int, str, str]:
    password_iter = iter(passwords)
    input_iter = iter(inputs or [])
    stdout = io.StringIO()
    stderr = io.StringIO()

    def password_func(prompt: str) -> str:
        return next(password_iter)

    def input_func(prompt: str) -> str:
        return next(input_iter)

    code = main(
        ["--vault", str(path), *args],
        password_func=password_func,
        input_func=input_func,
        stdout=stdout,
        stderr=stderr,
    )
    return code, stdout.getvalue(), stderr.getvalue()


def assert_success(result: tuple[int, str, str]) -> str:
    code, stdout, stderr = result
    assert code == 0, stderr
    return stdout


def test_cli_init_add_get_and_list(tmp_path):
    path = tmp_path / "vault.json"

    assert_success(run_cli(path, ["init"], passwords=["master", "master"]))
    assert_success(
        run_cli(
            path,
            [
                "add",
                "github",
                "--username",
                "alice",
                "--password",
                "github-password",
                "--url",
                "https://github.com",
                "--notes",
                "personal",
            ],
            passwords=["master"],
        )
    )

    get_output = assert_success(run_cli(path, ["get", "github"], passwords=["master"]))
    assert "Name: github" in get_output
    assert "Username: alice" in get_output
    assert "Password: github-password" in get_output
    assert "URL: https://github.com" in get_output
    assert "Notes: personal" in get_output

    list_output = assert_success(run_cli(path, ["list"], passwords=["master"]))
    assert "github\talice" in list_output


def test_cli_add_can_prompt_for_missing_fields(tmp_path):
    path = tmp_path / "vault.json"
    assert_success(run_cli(path, ["init"], passwords=["master", "master"]))

    assert_success(
        run_cli(
            path,
            ["add", "email"],
            passwords=["master", "mail-secret"],
            inputs=["alice@example.com", "https://mail.example", "work account"],
        )
    )

    output = assert_success(run_cli(path, ["get", "email"], passwords=["master"]))
    assert "Username: alice@example.com" in output
    assert "Password: mail-secret" in output


def test_cli_delete_entry(tmp_path):
    path = tmp_path / "vault.json"
    assert_success(run_cli(path, ["init"], passwords=["master", "master"]))
    assert_success(
        run_cli(
            path,
            ["add", "github", "--username", "alice", "--password", "secret"],
            passwords=["master"],
        )
    )

    assert_success(run_cli(path, ["delete", "github"], passwords=["master"]))

    code, stdout, stderr = run_cli(path, ["get", "github"], passwords=["master"])
    assert code == 1
    assert stdout == ""
    assert "Entry not found" in stderr


def test_cli_wrong_password_returns_error(tmp_path):
    path = tmp_path / "vault.json"
    assert_success(run_cli(path, ["init"], passwords=["right", "right"]))

    code, stdout, stderr = run_cli(path, ["list"], passwords=["wrong"])

    assert code == 1
    assert stdout == ""
    assert "Wrong password" in stderr


def test_cli_rejects_mismatched_init_confirmation(tmp_path):
    path = tmp_path / "vault.json"

    code, stdout, stderr = run_cli(path, ["init"], passwords=["one", "two"])

    assert code == 1
    assert stdout == ""
    assert "Master passwords do not match" in stderr


def test_cli_change_master_password(tmp_path):
    path = tmp_path / "vault.json"
    assert_success(run_cli(path, ["init"], passwords=["old", "old"]))
    assert_success(
        run_cli(
            path,
            ["add", "github", "--username", "alice", "--password", "secret"],
            passwords=["old"],
        )
    )

    assert_success(
        run_cli(
            path,
            ["change-master-password"],
            passwords=["old", "new", "new"],
        )
    )

    code, stdout, stderr = run_cli(path, ["get", "github"], passwords=["old"])
    assert code == 1
    assert stdout == ""
    assert "Wrong password" in stderr

    output = assert_success(run_cli(path, ["get", "github"], passwords=["new"]))
    assert "Password: secret" in output
