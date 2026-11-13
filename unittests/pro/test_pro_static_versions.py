"""Templates name the Pro scripts by version, so a browser never runs a cached copy against a newer page."""
import re
from pathlib import Path

from django.test import SimpleTestCase

import dojo

TEMPLATES = Path(dojo.__file__).parent / "templates"
SCRIPT = re.compile(r'<script\b[^>]*\bsrc="\{% static ([\'"])(dojo/js/pro/[^\'"]+)\1 %\}((?:\{%.*?%\}|[^"])*)"')


class ProScriptVersionTest(SimpleTestCase):

    def test_every_pro_script_carries_its_static_version(self):
        # nginx serves /static/ with Last-Modified and no Cache-Control, so an unversioned URL is reused from the
        # browser's heuristic cache: the GitHub App fields stayed hidden behind a connectors.js from before they existed.
        # Every template counts, OSS ones included, since a few Pro:-marked OSS lines load Pro scripts too.
        scripts = [(path.relative_to(TEMPLATES), match.group(1), match.group(2), match.group(3))
                   for path in sorted(TEMPLATES.rglob("*.html"))
                   for match in SCRIPT.finditer(path.read_text(encoding="utf-8"))]
        self.assertGreater(len(scripts), 30)
        self.assertTrue(any(not str(path).startswith("pro/") for path, *_ in scripts), "no OSS template was scanned")
        unversioned = [f"{path}: {src}" for path, quote, src, query in scripts
                       if query != f"?v={{% static_v {quote}{src}{quote} %}}"]
        self.assertEqual([], unversioned)
