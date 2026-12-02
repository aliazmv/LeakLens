# Claude Code skills

Project skills that Claude Code loads automatically when working in this repository.

| Skill | Used for |
|---|---|
| `python-patterns` | Python style, typing, error handling. Note: this repo uses ruff with **line-length 100**, not the 88 shown in the skill's example config. |
| `python-testing` | pytest fixtures, parametrization, mocking |
| `api-connector-builder` | Adding a new external API integration (e.g. breach-intel: HIBP, XposedOrNot) by following the existing pattern in `leaklens/` |
| `security-review` | Security checklist for code that handles secrets, user input or external APIs |
| `fastapi-patterns` | The FastAPI dashboard in `leaklens/dashboard/` |

## Source

Copied unchanged from [affaan-m/ECC](https://github.com/affaan-m/ECC) at commit
`4adeee6732a12d1540f49a4d50a38ce8c97f9a53`, MIT License (see `LICENSE-ECC`).

The examples in these files contain sample credentials (for example `"securepass1"`), so
`.claude/skills/**` is excluded from LeakLens' own scan in `.leaklens.yml`.
