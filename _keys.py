"""Project secrets / environment configuration.

IMPORTANT:
- Do NOT hardcode secrets in source control.
- Populate these via environment variables (recommended) or a local .env file.
"""

import os

# OpenAI
OPENAI_API_KEY = os.getenv("OPENAI_API_KEY", "")

# Azure Log Analytics / Sentinel
# Workspace (Log Analytics Workspace) ID, sometimes called 'Workspace ID' or 'Customer ID'
LOG_ANALYTICS_WORKSPACE_ID = os.getenv("LOG_ANALYTICS_WORKSPACE_ID", "")

# Optional: if you call Azure REST APIs directly (instead of SDK), you may also need:
# TENANT_ID = os.getenv("AZURE_TENANT_ID", "")
# SUBSCRIPTION_ID = os.getenv("AZURE_SUBSCRIPTION_ID", "")
