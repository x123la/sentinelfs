# Policy Language

Grammar:

```
rule <name> {
  effect: allow | deny
  ops: [read, write, open, rename, create, unlink, mkdir, rmdir, setattr]
  when: <expr>
}
```

Expressions:
- `a == b`
- `field in [v1, v2]`
- `field matches "/glob/**"`
- `&&`, `||`

Evaluation semantics:
- Evaluate rules in source order.
- Aggregate matching allows and denies.
- Any matching deny overrides all allows.
- No match -> implicit allow in permissive mode, deny in strict mode.

Runtime context path:
- `resource.path` is resolved to canonical filesystem path (not synthetic inode-only path).
