from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / "app") not in sys.path:
    sys.path.insert(0, str(ROOT / "app"))

import game_library as gl  # noqa: E402


class GameLibraryTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.roms, self.picked = self.tmp / "ROMs", self.tmp / "art"
        home = mock.patch.object(Path, "home", return_value=self.tmp / "home")
        home.start()
        self.addCleanup(home.stop)

    def put(self, name: str, text: str = "x") -> Path:
        file = self.roms / name
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(text, encoding="utf-8")
        return file

    def scan(self) -> list[gl.Game]:
        return gl.scan(self.roms, self.picked)

    def test_lists_games_and_skips_everything_else(self) -> None:
        for name in ("gba/Beta Game (USA) [!].gba", "gba/notes.txt", "gba/media/covers/x.gba", "gba/_japanese/Alpha.gba",
                     "gc/Disc One.rvz", "arcade/robby.zip", "pictures/cat.gba"):
            self.put(name)
        self.assertEqual([(g.title, g.system) for g in self.scan()],
                         [("Alpha", "gba"), ("Beta Game", "gba"), ("Disc One", "gc"), ("robby", "arcade")])
        self.assertEqual(gl.scan(self.tmp / "missing", self.picked), [])

    def test_disc_parts_are_one_game(self) -> None:
        self.put("ps1/One.cue", 'FILE "One (Track 1).bin" BINARY\n  TRACK 01 MODE2/2352\nFILE "One (Track 2).bin" BINARY\n')
        self.put("ps1/One (Track 1).bin")
        self.put("ps1/One (Track 2).bin")
        self.put("ps1/Two.m3u/Two.m3u", "Two (Disc 1).chd\nTwo (Disc 2).chd\n")
        self.put("ps1/Two.m3u/Two (Disc 1).chd")
        self.put("ps1/Two.m3u/Two (Disc 2).chd")
        self.put("dreamcast/Three.gdi", '2\n1 0 4 2352 "track 01.bin" 0\n2 756 0 2352 track02.raw 0\n')
        self.put("dreamcast/track 01.bin")
        self.assertEqual([g.path.name for g in self.scan()], ["One.cue", "Three.gdi", "Two.m3u"])

    def test_details_from_gamelist_even_with_two_top_level_elements(self) -> None:
        self.put("gba/a.gba")
        self.put("gba/b.gba")
        self.put("gba/gamelist.xml", """<?xml version="1.0"?>
            <alternativeEmulator><label>mGBA</label></alternativeEmulator>
            <gameList>
              <game><path>./a.gba</path><name>Proper &amp; Name</name><desc>About it.</desc>
                <releasedate>20010321T000000</releasedate><developer>Dana</developer><genre>unknown</genre></game>
              <game><path>./b.gba</path><hidden>true</hidden></game>
            </gameList>""")
        (game,) = self.scan()
        self.assertEqual((game.title, game.description), ("Proper & Name", "About it."))
        self.assertEqual(game.details, {"Released": "2001", "Developer": "Dana"})

    def test_unsafe_or_broken_gamelists_are_ignored(self) -> None:
        for text in ('<!DOCTYPE x [<!ENTITY a "b">]><gameList/>', "<gameList><game>", ""):
            self.assertEqual(gl.read_gamelist(self.put("gba/gamelist.xml", text)), {})

    def test_art_order(self) -> None:
        self.put("gba/_japanese/Game (Japan).gba")
        self.assertIsNone(self.scan()[0].art)
        image = self.put("gba/images/_japanese/Game (Japan)-image.png")
        self.assertEqual(self.scan()[0].art, image)
        shot = self.put("gba/media/screenshots/_japanese/Game (Japan).png")
        self.assertEqual(self.scan()[0].art, shot)
        cover = self.tmp / "home/ES-DE/downloaded_media/gba/covers/_japanese/Game (Japan).jpg"
        cover.parent.mkdir(parents=True)
        cover.write_bytes(b"x")
        shot.unlink()
        self.assertEqual(self.scan()[0].art, cover)

        mine = self.tmp / "My Picture.PNG"
        mine.write_bytes(b"mine")
        kept = gl.pick_art(self.scan()[0], self.roms, self.picked, mine)
        self.assertEqual(self.scan()[0].art, kept)
        self.assertEqual(kept.read_bytes(), b"mine")
        self.assertTrue(mine.exists())
        gl.pick_art(self.scan()[0], self.roms, self.picked, None)
        self.assertEqual(self.scan()[0].art, cover)

    def test_titles(self) -> None:
        self.assertEqual(gl.clean_title("Sample_Game (USA) (Rev 1) [T-En]"), "Sample Game")
        self.assertEqual(gl.clean_title("(demo)"), "(demo)")


if __name__ == "__main__":
    unittest.main()
