# NEXUS 1.1 — native Codex (preview)

The existing build workflow generates the original Swift sources. The native chat lives in Sources/CodexChat.swift. Open the chat icon beside a server. It uses Codex app-server JSONL over a bidirectional SSH exec channel: no public port or additional OpenAI API key. Authenticate Codex on the VPS first with codex login --device-auth.

First launch: verify the SSH host public key via the VPS provider console (cat /etc/ssh/ssh_host_ed25519_key.pub), paste the public line into chat settings, and enter an absolute project directory. The native chat checks this key on every connection. Read-only is the default, workspace write is opt-in. Command/file approvals are per request. Models, reasoning, history and quota are requested from the server. An SSH loss can interrupt a running task; history can be resumed. Unsupported requests are rejected.

Face ID lock timeout defaults to 5 minutes. Native PasteButton replaces the direct clipboard read in the terminal composer. iOS controls paste permissions. Existing terminal still accepts any host key and the original credential storage can fall back to UserDefaults when Keychain fails; do not use production root credentials. The new screen does not guarantee background execution. This is a preview and requires a successful macOS build and real-device validation.
