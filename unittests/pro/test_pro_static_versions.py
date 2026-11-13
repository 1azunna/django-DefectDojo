"""Pro templates name their scripts by version, so a browser never runs a cached copy against a newer page."""
import re
from pathlib import Path

from django.test import SimpleTestCase

import dojo

PRO_TEMPLATES = Path(dojo.__file__).parent / "templates" / "pro"
SCRIPT = re.compile(r'<script\b[^>]*\bsrc="\{% static ([\'"])(dojo/js/pro/[^\'"]+)\1 %\}((?:\{%.*?%\}|[^"])*)"')


class ProScriptVersionTest(SimpleTestCase):

    def test_every_pro_script_carries_its_static_version(self):
        # nginx serves /static/ with Last-Modified and no Cache-Control, so an unversioned URL is reused from the
        # browser's heuristic cache: the GitHub App fields stayed hidden behind a connectors.js from before they existed
        scripts = [(path.relative_to(PRO_TEMPLATES), match.group(1), match.group(2), match.group(3))
                   for path in sorted(PRO_TEMPLATES.rglob("*.html"))
                   for match in SCRIPT.finditer(path.read_text(encoding="utf-8"))]
        self.assertGreater(len(scripts), 30)
        unversioned = [f"{path}: {src}" for path, quote, src, query in scripts
                       if query != f"?v={{% static_v {quote}{src}{quote} %}}"]
        self.assertEqual([], unversioned)
