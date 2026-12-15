# clients/

One private settings file per client SentinelAI, made by:

```
python3 scripts/new_client.py <name>
```

- `<name>.env`   — the client's ports, addresses and secrets. **Never commit or share.**
- `<name>.caddy` — the client's HTTPS names, imported by the main `Caddyfile`.

Both are git-ignored. Full guide: `ADMIN_AND_CLIENTS.md` in the project folder.
