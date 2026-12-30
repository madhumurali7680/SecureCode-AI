import ast


SUPPORTED_FINDING = (
    "python.lang.security.audit.subprocess-shell-true.subprocess-shell-true"
)


def generate_patch(original_code, finding_id):

    if len(original_code) > 100000:
        raise ValueError("Source code is too large.")

    if finding_id != SUPPORTED_FINDING:
        raise ValueError("This vulnerability type is not supported yet.")

    try:
        tree = ast.parse(original_code)
    except SyntaxError:
        raise ValueError("Could not parse the Python source code.")

    target = None

    for node in ast.walk(tree):
        if not isinstance(node, ast.Expr):
            continue

        call = node.value

        if not isinstance(call, ast.Call):
            continue

        if not (
            isinstance(call.func, ast.Attribute)
            and call.func.attr == "call"
            and isinstance(call.func.value, ast.Name)
            and call.func.value.id == "subprocess"
        ):
            continue

        shell_true = any(
            keyword.arg == "shell"
            and isinstance(keyword.value, ast.Constant)
            and keyword.value.value is True
            for keyword in call.keywords
        )

        if shell_true:
            target = node
            break

    if target is None:
        raise ValueError(
            "No supported subprocess.call(shell=True) statement was found."
        )

    call = target.value

    if not call.args or not isinstance(call.args[0], ast.Name):
        raise ValueError(
            "Automatic patching supports a simple variable as the command argument only."
        )

    variable_name = call.args[0].id
    original_lines = original_code.splitlines()

    indentation = (
        original_lines[target.lineno - 1]
        [:len(original_lines[target.lineno - 1]) -
          len(original_lines[target.lineno - 1].lstrip())]
    )

    replacement = [
        f"{indentation}ALLOWED_COMMANDS = {{",
        f'{indentation}    "version": ["python", "--version"]',
        f"{indentation}}}",
        "",
        f"{indentation}command = ALLOWED_COMMANDS.get({variable_name}.strip())",
        "",
        f"{indentation}if command is None:",
        f'{indentation}    print("Invalid action")',
        f"{indentation}else:",
        f"{indentation}    subprocess.run(command, shell=False, check=True)"
    ]

    patched_lines = (
        original_lines[:target.lineno - 1]
        + replacement
        + original_lines[target.end_lineno:]
    )

    patched_code = "\n".join(patched_lines) + "\n"

    return patched_code