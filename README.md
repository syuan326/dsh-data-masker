# dsh-data-masker

DeepSeek Harness headless plugin for deterministic, reversible data masking.

- Tools: `mask_text`, `mask_file`, `unmask_text`, `mask_vault_manage`
- Consistent pseudonymization: identical values inside the same `vaultId` always map to the same token (e.g., `ENT_001`, `EMAIL_001`, `PHONE_001`), preserving cross-row and cross-file joins during LLM analysis.
- Local-only vault storage under `$DSH_HOME/storages/dsh-data-masker/` with `0o600` file permissions.
- Supports custom entity wordlists (longest-match-first) and custom regex patterns, plus file-to-file masking/unmasking without leaking raw file contents into chat context.
