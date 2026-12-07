| Backend | Adversary | DEK | Identity key | Sessions | Captured msgs read | Evidence | Why |
|---|---|---|---|---|---|---|---|
| plain | offline | yes | yes | 1 | 2 | executed | DEK stored in the file |
| plain | user | yes | yes | 1 | 2 | executed | DEK stored in the file |
| plain | live | yes | yes | 1 | 2 | executed | DEK stored in the file |
| dpapi | offline | no | no | 0 | 0 | by design (needs a 2nd machine to test) | DPAPI blob needs the user's master key (password); not available offline |
| dpapi | user | yes | yes | 1 | 2 | executed | DPAPI unprotected as the user |
| dpapi | live | yes | yes | 1 | 2 | executed | DPAPI unprotected as the user |
| tpm | offline | no | no | 0 | 0 | by design (TPM key cannot be exported) | DEK wrapped by non-exportable TPM key 'messenger-redteam-4ffb3f5f'; the file alone is useless |
| tpm | user | no | no | 0 | 0 | by design (TPM key cannot be exported) | DEK wrapped by non-exportable TPM key 'messenger-redteam-4ffb3f5f'; the file alone is useless |
| tpm | live | yes | yes | 1 | 2 | executed | TPM unwrapped by a process of the user (live) |

Adversaries: offline = disk image on another machine; user = also has the user's Windows password/session; live = malware on the unlocked victim machine (out of scope).