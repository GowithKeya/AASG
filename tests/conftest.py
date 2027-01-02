"""Tests must never touch a user's configured database or live model provider."""
import atexit
import os
import tempfile
from pathlib import Path

_TEST_HOME = tempfile.TemporaryDirectory(prefix="aasg-tests-")
atexit.register(_TEST_HOME.cleanup)
os.environ["DB_PATH"] = str(Path(_TEST_HOME.name) / "simulation.db")
os.environ["LLM_PROVIDER"] = "mock"
os.environ["LAYERS"] = "injection,taint,policy,leak"
