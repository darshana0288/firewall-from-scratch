import re
import unittest
from pathlib import Path

from fwcore import web

STATIC = Path(web.__file__).parent / "static"


class SearchTest(unittest.TestCase):
    """The search of the web page finds every page and every part, and nothing that is gone."""

    def test_every_part_can_be_found(self):
        code = {path.name: path.read_text(encoding="utf-8") for path in STATIC.glob("*.js")}
        found = code.pop("search.js").split("const FINDABLE = {")[1].split("\n};")[0]
        parts = {title for text in code.values() for title in re.findall(r'\bpart\("([^"]+)"', text)}
        named = set(re.findall(r'"([^"]+)": "', found))
        self.assertEqual(parts - named, {"Now", "Devices", "Devices, apps and sites", "Hour by hour"})  # there only at times, or the page itself
        self.assertEqual(named - parts, set())
        icons = re.search(r"const ICONS = \{(.*?)\n\};", code["app.js"], re.S)[1]
        self.assertEqual({quoted or bare for quoted, bare in re.findall(r'^  (?:"([^"]+)"|(\w+)): \[', found, re.M)},
                         {quoted or bare for quoted, bare in re.findall(r'(?:"([\w ]+)"|(\w+)): "M', icons)})

    def test_the_page_loads_every_script(self):
        page = (STATIC / "index.html").read_text(encoding="utf-8")
        self.assertEqual(set(re.findall(r'src="(/[^"]+)"', page)), {path for path in web.FILES if path.endswith(".js")})
        self.assertEqual({name for name, _ in web.FILES.values()}, {path.name for path in STATIC.iterdir()})
