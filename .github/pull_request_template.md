## Summary
Describe the changes made in this pull request and why they are needed.

## Type of Change
- [ ] Bug fix
- [ ] New feature
- [ ] Refactor / performance improvement
- [ ] Documentation / CI / tooling

## Verification Checklist
- [ ] Backend `pytest` passes (`cd backend && pytest`)
- [ ] Frontend type-check, build, and tests pass (`cd frontend && npx tsc --noEmit && npm run build && npm test`)
- [ ] No secrets, `.env`, or SQLite database files are included
- [ ] Security impact reviewed (RBAC, path traversal, upload limits, audit logging)
