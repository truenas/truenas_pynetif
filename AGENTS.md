# AGENTS.md

Read `README.md` first. It gives the packages, the usage and the check commands. CI runs the checks.

## Toolchain

- Python 3.13 or later.
- The code runs only on Linux. On macOS, run mypy with `--platform linux`.

## Rules

- Use only the Python standard library.
- A new function takes its socket from the caller, as in the usage in `README.md`.
- Use the shared helpers in `netlink/_core.py` to pack, send and parse netlink messages.
  Do not write a copy of them.
- Put the kernel constants of a package in its `constants.py` as an `IntEnum` or `IntFlag`.
  Get the values from the kernel headers. Do not rely on memory.
- Put the result dataclasses in `netlink/dataclass_types.py`. Make them frozen, slotted and
  keyword-only.
- Make each global container immutable. Use `MappingProxyType`, `tuple` or `frozenset`.
  A global string or number is fine.
- Do not start a function name or a global name with an underscore.
- Write the name of a global constant in capitals. A logger and a type alias are exceptions.
- Add a function to `__all__` when other modules or programs import it.
- Use absolute imports, also in the same package. Do not use relative imports.
- Use `from __future__ import annotations` in each file. Do not use string annotations.
- Use `dict`, `list`, `set` and `X | None` in annotations. Do not import `Dict`, `List`, `Set`,
  `Union` or `Optional` from `typing`.
- A `.py` file has 500 lines or fewer. If a file has too many lines, split the code.
- `middleware`, `truenas_pylibvirt` and `truenas-installer` import this library. Before you rename
  or remove a public name, search them for it.

## Code comments

- Write few comments. Write a comment only for complex logic or a decision that is not clear.
- Do not remove comments that are already in the code.
- Write comments in ASD-STE100 Simplified Technical English. Use plain words.

## Commits

Write commit messages and pull request descriptions in ASD-STE100. Use plain words.

- Do not use colons, semicolons or em dashes.
