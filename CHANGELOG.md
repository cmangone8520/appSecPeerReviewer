# Changelog

## Unreleased

- Updated the minimum supported OpenAI Python SDK version from 1.50 to 3.69.0.
  The SDK now uses HTTPX2 internally. This app's OpenAI configuration is unchanged;
  downstream users that inject a custom OpenAI HTTP client or transport must follow
  the [SDK migration guide](https://github.com/openai/openai-python/blob/v3.69.0/httpx2.md).
  The app continues to use HTTPX for its own GitHub and OSV clients.
