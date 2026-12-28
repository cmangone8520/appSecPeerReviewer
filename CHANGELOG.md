# Changelog

## Unreleased

- Raised the minimum supported FastAPI version to 0.164.0, which requires
  Starlette 1.6.0 or newer. Installations pinning older versions must update
  those pins before upgrading.
- Updated the minimum supported OpenAI Python SDK version from 1.50 to 3.69.0.
  The SDK now uses HTTPX2 internally. This app's OpenAI configuration is unchanged;
  downstream users that inject a custom OpenAI HTTP client or transport must follow
  the [SDK migration guide](https://github.com/openai/openai-python/blob/v3.69.0/httpx2.md).
  The app continues to use HTTPX for its own GitHub and OSV clients.
- Changed the default OpenAI model to `gpt-6-luna` because OpenAI will retire
  `gpt-4o` on January 14, 2027. Explicit `OPENAI_MODEL` values are unchanged;
  deployments that set `OPENAI_MODEL=gpt-4o` must update or remove that setting.
