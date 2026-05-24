# B24 - Design and implement access control

## What I implemented
I implemented a simple role-based access control model with four roles: guest, student, tutor, and admin. Each role has only the permissions it needs.

## Evidence
- `rbac_demo.py` contains the RBAC implementation.
- `test_rbac.py` contains unit tests using Python's built-in `unittest` module.
- `evidence_output.txt` contains demo and test output.

## Security principle
This demonstrates least privilege: a student can submit an assignment but cannot grade assignments or manage users.

## How to rerun
```bash
python part2/B24-access-control/rbac_demo.py
python part2/B24-access-control/test_rbac.py
```
