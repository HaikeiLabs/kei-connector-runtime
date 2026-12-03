# GET /v1/model-config response fixtures

Contract fixtures for the socket route (ADR-051, HaikeiLabs/kei). The handler
test (`model_config_reference_test.go`) compares each response to its fixture
exactly: same keys, same values. `sk-sentinel` stands in for a provider key.

| Fixture | Profile | Mode |
|---|---|---|
| `api-key-window.json` | `auth_type` `api_key` | default: the key is still returned, marked deprecated |
| `api-key-opt-out.json` | `auth_type` `api_key` | `KEI_PROXY_MODEL_CREDENTIAL_IN_LISTINGS=false`: no key |
| `api-key-credential-unavailable.json` | `auth_type` `api_key` | default, the runtime could not read the key |
| `auth-none.json` | `auth_type` `none` | any |
