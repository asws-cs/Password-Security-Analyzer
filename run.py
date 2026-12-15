"""Development entry point.

Binds to localhost by default and keeps Flask debug mode OFF. Do NOT use this
server for production; see README "Public deployment" for a WSGI/reverse-proxy
setup. Override host/port with HOST and PORT environment variables.
"""

from __future__ import annotations

import os

from app import create_app

app = create_app(os.environ.get("FLASK_CONFIG", "development"))


if __name__ == "__main__":
    host = os.environ.get("HOST", "127.0.0.1")  # localhost only by default
    port = int(os.environ.get("PORT", "5000"))
    # debug is controlled by config (OFF by default); never force it on here.
    app.run(host=host, port=port, debug=app.config.get("DEBUG", False))
