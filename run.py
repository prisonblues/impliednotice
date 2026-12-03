"""WSGI entrypoint. `uv run flask --app run run --debug` for local dev."""

import os
from sys import exit

from apps import create_app
from apps.config import config_dict

DEBUG = os.getenv("DEBUG", "False").strip().lower() in ("1", "true", "yes", "on")
config_mode = "Debug" if DEBUG else "Production"

try:
    app_config = config_dict[config_mode]
except KeyError:
    exit("Error: invalid config mode. Expected one of [Debug, Production, Test]")

app = create_app(app_config)

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.getenv("PORT", "5006")))
