"""The WSGI application object, for servers that import one.

Vercel's Python runtime reads the source rather than importing it: it walks
app.py, index.py, server.py, main.py, wsgi.py and asgi.py (then the same
names under src/, app/ and api/) and serves the first file that binds `app`
at the top level. app.py binds none on purpose -- building the app connects
to the database and applies migrations, and the test suite imports app.py to
build its own -- so the search reaches this file, which builds the app once
per process, as gunicorn's `app:create_app()` does in the Docker image.
"""

from app import create_app

app = create_app()
