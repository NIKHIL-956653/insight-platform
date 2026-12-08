## Ticket

INS-

## What this does

<!-- Two or three sentences. What changed and why. -->

## How I verified it

- [ ] `ruff check . && ruff format --check .` clean
- [ ] `mypy` clean
- [ ] `pytest` passes locally
- [ ] `pytest -m integration` passes locally against the docker stack
- [ ] New behaviour has a test that fails without the change

## Stays in my lane

- [ ] Only touches files in the folder this ticket owns
- [ ] No model name in source - routing is config
- [ ] No secret, no `except: pass`, no live network call in tests

## Anything the reviewer should look at first

<!-- The riskiest line. Where you were least sure. -->
