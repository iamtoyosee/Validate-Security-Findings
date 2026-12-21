from pathlib import Path

from fastapi.testclient import TestClient

from api import app

SAMPLE_APP = Path(__file__).parent.parent / "src" / "sample-apps" / "todo-list-app"

client = TestClient(app)

