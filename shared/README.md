# Shared

Code used by more than one part:
- the Data API client
- the settings check (fails fast if a required setting is missing)
- the logger, which stamps every request with an ID so one request can be traced across parts

No secrets and no app-specific code here.
