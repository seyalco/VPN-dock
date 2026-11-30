"""Recognize packaged launchers and validate Flatpak proxy entries safely."""

from configparser import ConfigParser, Error as ConfigError
import os
from pathlib import Path
import re
import shlex
import shutil


NATIVE_PACKAGE_WARNING = (
    "Snap packages, nested portal wrappers (flatpak-spawn), and raw container paths are not supported. "
    "Use a native system package (/usr/bin or /opt), a standalone executable, or a standard Flatpak "
    "application entry (Flatpak apps run in local-proxy mode with VPN interface set to auto)."
)


class SandboxedPackageError(ValueError):
    def __init__(self):
        super().__init__(NATIVE_PACKAGE_WARNING)


_PACKAGE_LAUNCHERS = {
    "flatpak-run", "flatpak-spawn", "snap", "snapctl", "snap-confine", "snap-exec",
}
_SNAP_FIELDS = ("X-SnapInstanceName", "X-SnapAppName")
_PACKAGE_VARIABLES = {
    "FLATPAK_ID", "FLATPAK_SANDBOX_DIR", "SNAP", "SNAP_NAME", "SNAP_INSTANCE_NAME", "SNAP_REVISION",
}
_PACKAGE_ROOTS = tuple(map(Path, (
    "/app", "/snap", "/var/snap", "/var/lib/snapd", "/usr/lib/snapd",
    "/var/lib/flatpak", "/run/host/var/lib/flatpak", "/run/host/snap",
)))
_FLATPAK_RUN_VALUE_FLAGS = frozenset({
    "--arch", "--branch", "--commit", "--command", "--cwd", "--device", "--env", "--env-fd",
    "--filesystem", "--nofilesystem", "--own-name", "--persist", "--runtime", "--runtime-commit",
    "--runtime-version", "--share", "--unshare", "--socket", "--nosocket", "--talk-name",
    "--add-policy", "--remove-policy",
})
_FLATPAK_APP_ID = re.compile(r"[A-Za-z_][\w-]*(?:\.[A-Za-z_][\w-]*){2,}")
_ASSIGNMENT = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)=(.*)", re.DOTALL)
_SHELL_LAUNCHERS = {"sh", "bash", "dash", "zsh", "ksh", "fish"}


def unwrap_env_prefix(args):
    """Strip a simple env KEY=VAL prefix without running a shell."""
    if not args or Path(args[0]).name != "env":
        return list(args)
    for index, token in enumerate(args[1:], 1):
        if token == "--":
            return list(args[index + 1:])
        if token in ("-i", "--ignore-environment") or _ASSIGNMENT.fullmatch(token):
            continue
        return list(args[index:]) if not token.startswith("-") else []
    return []


def flatpak_target(args):
    """Return (flatpak_executable, app_id, app_index) for a valid `flatpak run` invocation."""
    target = unwrap_env_prefix(args)
    if not target or Path(target[0]).name != "flatpak":
        return None
    if target[1:2] != ["run"]:
        raise ValueError("Choose a Flatpak application entry rather than a Flatpak maintenance command.")
    expect_value = False
    for index, token in enumerate(target[2:], 2):
        if expect_value:
            expect_value = False
            continue
        if token == "--":
            break
        if token.startswith("-"):
            if "=" not in token and token in _FLATPAK_RUN_VALUE_FLAGS:
                expect_value = True
            continue
        parts = token.removeprefix("app/").split("/")
        if _FLATPAK_APP_ID.fullmatch(parts[0]):
            return target[0], parts[0], len(args) - len(target) + index
        break
    raise ValueError("Choose an installed Flatpak application with a standard Exec entry.")


def private_flatpak_args(args, app_id, app_index):
    """Rewrite a Flatpak launch command so it stays inside the private network namespace."""
    raw_options = list(args[:app_index])
    options = []
    skip_next = False
    for idx, token in enumerate(raw_options):
        if skip_next:
            skip_next = False
            continue
        if token == "--unshare=network":
            continue
        if token == "--unshare" and idx + 1 < len(raw_options) and raw_options[idx + 1] == "network":
            skip_next = True
            continue
        options.append(token)
    app = args[app_index]
    trailing = list(args[app_index + 1:])
    # Standard exported D-Bus activation asks the host session daemon to open a
    # window outside the private namespace. Drop gapplication activation here.
    if trailing == ["launch", app_id] and "--command=gapplication" in options:
        options = [arg for arg in options if arg != "--command=gapplication"]
        return [*options, "--share=network", app], True
    return [*options, "--share=network", app, *trailing], False


def running_flatpak(executable, app_id):
    """Return True if an instance of `app_id` is already running in Flatpak."""
    import subprocess

    path = shutil.which(executable)
    if not path:
        return False
    try:
        completed = subprocess.run(
            [path, "ps", "--columns=application"], capture_output=True,
            text=True, timeout=3, stdin=subprocess.DEVNULL,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return completed.returncode == 0 and app_id in completed.stdout.split()


def _in_package_tree(path):
    parts = path.parts
    pairs = set(zip(parts, parts[1:]))
    return (any(path.is_relative_to(root) for root in _PACKAGE_ROOTS)
            or bool(pairs & {("flatpak", "exports"), ("flatpak", "app"), (".var", "app")}))


def _is_exported_flatpak_desktop(path):
    if path.suffix != ".desktop":
        return False
    parts = path.parts
    pairs = set(zip(parts, parts[1:]))
    if not (("share", "applications") in pairs and (
        ("flatpak", "exports") in pairs or ("flatpak", "app") in pairs
    )):
        return False
    return _desktop_fields(path, ("X-Flatpak",))


def _desktop_fields(path, fields):
    if path.suffix != ".desktop":
        return False
    try:
        if not path.is_file() or path.stat().st_size > 128 * 1024:
            return False
        entry = ConfigParser(interpolation=None, strict=False)
        entry.optionxform = str
        with path.open(encoding="utf-8") as stream:
            entry.read_file(stream)
        return any(entry.get("Desktop Entry", field, fallback="").strip() for field in fields)
    except (OSError, UnicodeError, ConfigError):
        return False


def _check_path(value, directory, search_path=None, *, allow_flatpak=False, allow_flatpak_desktop=False):
    path = Path(value).expanduser()
    lexical = directory / path
    if path.name in _PACKAGE_LAUNCHERS or (path.name == "flatpak" and not allow_flatpak):
        raise SandboxedPackageError()
    if _in_package_tree(lexical) and not (allow_flatpak_desktop and lexical.suffix == ".desktop"):
        raise SandboxedPackageError()
    if "/" not in value:
        paths = os.get_exec_path() if search_path is None else search_path.split(os.pathsep)
        located = shutil.which(value, path=os.pathsep.join(str(directory / part) for part in paths))
        if not located:
            return path.name
        lexical = Path(located)
    resolved = Path(os.path.realpath(lexical))
    for candidate in (lexical, resolved):
        if candidate.name in _PACKAGE_LAUNCHERS or (candidate.name == "flatpak" and not allow_flatpak):
            raise SandboxedPackageError()
        if _desktop_fields(candidate, _SNAP_FIELDS):
            raise SandboxedPackageError()
        if _in_package_tree(candidate):
            if allow_flatpak_desktop and _is_exported_flatpak_desktop(candidate):
                continue
            raise SandboxedPackageError()
    return resolved.name


def _shell_commands(script):
    # Inspect literal commands without invoking the shell or expanding substitutions.
    lexer = shlex.shlex(script, posix=True, punctuation_chars=";&|")
    lexer.whitespace_split = True
    try:
        tokens = list(lexer)
    except ValueError:
        return
    command = []
    for token in tokens:
        if token in {";", "&&", "||", "|", "&"}:
            if command:
                yield command
                command = []
        else:
            command.append(token)
    if command:
        yield command


def _inspect(args, directory, search_path=None, depth=0, *, allow_flatpak=False):
    if not args or depth >= 8:
        return
    command = list(args)
    if _ASSIGNMENT.fullmatch(command[0]):
        launcher = "env"
    else:
        launcher = _check_path(command.pop(0), directory, search_path, allow_flatpak=allow_flatpak)
    if launcher == "flatpak":
        return
    if launcher in {"env", "command", "exec"}:
        while command:
            word = command[0]
            if match := _ASSIGNMENT.fullmatch(word):
                key, value = match.groups()
                if key in _PACKAGE_VARIABLES and value:
                    raise SandboxedPackageError()
                if key == "PATH":
                    search_path = value
            elif word in {"-i", "--ignore-environment"}:
                search_path = os.defpath
            elif word in {"-u", "--unset", "-C", "--chdir", "-a", "--argv0"}:
                if len(command) < 2:
                    return
                if word in {"-C", "--chdir"}:
                    directory /= Path(command[1]).expanduser()
                command.pop(0)
            elif word.startswith("--chdir="):
                directory /= Path(word.partition("=")[2]).expanduser()
            elif word in {"-S", "--split-string"} or word.startswith("--split-string="):
                if word.startswith("--split-string="):
                    value = word.partition("=")[2]
                    rest = command[1:]
                elif len(command) > 1:
                    value = command[1]
                    rest = command[2:]
                else:
                    return
                try:
                    expanded = shlex.split(value)
                except ValueError:
                    return
                _inspect(["env", *expanded, *rest], directory, search_path, depth + 1,
                         allow_flatpak=allow_flatpak and launcher == "env")
                return
            elif word != "--" and not word.startswith("--unset="):
                break
            command.pop(0)
        _inspect(command, directory, search_path, depth + 1,
                 allow_flatpak=allow_flatpak and launcher == "env")
    elif launcher in _SHELL_LAUNCHERS:
        for index, word in enumerate(command[:-1]):
            if word == "--command" or re.fullmatch(r"-[A-Za-z]*c[A-Za-z]*", word):
                for child in _shell_commands(command[index + 1]):
                    _inspect(child, directory, search_path, depth + 1, allow_flatpak=False)
                break
            if not word.startswith("-"):
                break


def validate_native(args, *, executable=None, desktop=None, directory=None):
    """Reject Snap and unsupported sandbox launchers while allowing standard Flatpak `run` entries."""
    directory = Path(directory or Path.home()).expanduser().absolute()
    if desktop is not None:
        if any((desktop.get_string(field) or "").strip() for field in _SNAP_FIELDS):
            raise SandboxedPackageError()
        is_flatpak_desktop = bool((desktop.get_string("X-Flatpak") or "").strip())
        if filename := desktop.get_filename():
            _check_path(filename, directory, allow_flatpak_desktop=is_flatpak_desktop)
    is_flatpak = False
    if args:
        is_flatpak = flatpak_target(args) is not None
    if executable:
        _check_path(str(executable), directory, allow_flatpak=is_flatpak)
    _inspect(args, directory, allow_flatpak=is_flatpak)
