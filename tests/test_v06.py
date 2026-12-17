import tempfile, time, unittest
from pathlib import Path
from unittest.mock import patch
import core
# Runtime-only imports are tested in the Docker CI test below.
class MobileCoreTests(unittest.TestCase):
    def test_source_keeps_web_review_out_of_mcp_tools(self):
        source=Path('server.py').read_text()
        self.assertNotIn('def web_decide(',source)
        self.assertIn('mobile_review.register(mcp)',source)
        self.assertIn('def mobile_ui_check(',source)
