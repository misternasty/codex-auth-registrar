# Codex Device Token Registrar

Small async Python module that starts `codex login --device-auth` in an isolated
`CODEX_HOME`, returns the device verification URL/code to the application, waits
for approval, validates the resulting `auth.json`, hands it to an Auth Manager,
and deletes temporary credential state.

The registrar is intentionally not a credential store. Use `FileCredentialHandoff`
for local deployments or implement `CredentialHandoff` for your production Auth
Manager.

```python
from pathlib import Path

from codex_token_registrar import CodexTokenRegistrar, FileCredentialHandoff

registrar = CodexTokenRegistrar(
    root_dir=Path("/var/lib/myapp/codex-registrar"),
    handoff=FileCredentialHandoff(Path("/var/lib/myapp/codex-auth-inbox")),
)

result = await registrar.start("user_123")
print(result.verification_url, result.one_time_code)

status = await registrar.get_status(result.session_id)
```

The module writes redacted signal files under:

```text
<root_dir>/sessions/<session_id>/signals/
```

Temporary Codex credentials are isolated under:

```text
<root_dir>/sessions/<session_id>/codex-home/
```

and are removed after successful handoff, timeout, cancellation, or error.
