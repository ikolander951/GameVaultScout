import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "app"))

import emulators
from emulators import LaunchError, build_command, describe_program, emulators_for, find_core, find_emulators, save_dirs


class EmulatorTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        # Keep this PC's own emulators and settings out of the tests.
        env = mock.patch.dict(os.environ, {"APPDATA": str(self.dir / "roaming"), "HOME": str(self.dir / "home"),
                                           "USERPROFILE": str(self.dir / "home")})
        env.start()
        self.addCleanup(env.stop)
        self.rom = self.touch("roms/snes/A game & more.sfc")

    def touch(self, name: str, text: str = "") -> Path:
        path = self.dir / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def test_finds_known_programs_one_or_two_folders_deep(self) -> None:
        self.touch("emu/Dolphin-x64/Dolphin.exe")
        self.touch("emu/Dolphin-x64/DolphinTool.exe")
        self.touch("emu/snes9x-x64.exe")
        self.touch("emu/duck/duckstation-qt-x64-ReleaseLTCG.exe")
        self.touch("emu/a/b/c/mGBA.exe")
        self.touch("emu/notes/uninstall.exe")
        found = {e.name: e.program.name for e in find_emulators([self.dir / "emu"])}
        self.assertEqual(
            found,
            {"Dolphin": "Dolphin.exe", "Snes9x": "snes9x-x64.exe", "DuckStation": "duckstation-qt-x64-ReleaseLTCG.exe"},
        )

    def test_missing_folder_is_no_problem(self) -> None:
        self.assertEqual(find_emulators([self.dir / "nowhere"]), [])

    def test_dolphin_command(self) -> None:
        dolphin = describe_program(self.touch("Dolphin.exe"))
        rom = self.touch("roms/gc/Game.iso")
        self.assertEqual(build_command(dolphin, "gc", rom), [str(dolphin.program), "-b", "-e", str(rom)])

    def test_unknown_program_is_given_the_game(self) -> None:
        other = describe_program(self.touch("MyEmu.exe"))
        self.assertEqual((other.name, build_command(other, "snes", self.rom)), ("MyEmu", [str(other.program), str(self.rom)]))

    def test_mame_gets_folder_and_set_name(self) -> None:
        mame = describe_program(self.touch("mame.exe"))
        rom = self.touch("roms/arcade/gridlee.zip")
        self.assertEqual(build_command(mame, "arcade", rom)[1:], ["-rompath", str(rom.parent), "gridlee"])

    def test_retroarch_needs_a_core(self) -> None:
        retro = describe_program(self.touch("ra/retroarch.exe"))
        self.assertEqual(emulators_for("snes", [retro]), [])
        with self.assertRaisesRegex(LaunchError, "no core for Super Nintendo"):
            build_command(retro, "snes", self.rom)
        core = self.touch("ra/cores/snes9x_libretro.dll")
        self.assertEqual(emulators_for("snes", [retro]), [retro])
        self.assertEqual(build_command(retro, "snes", self.rom)[1:], ["-L", str(core), str(self.rom)])

    def test_retroarch_reads_its_own_folders(self) -> None:
        retro = describe_program(self.touch("ra/retroarch.exe"))
        saves = self.dir / "elsewhere"
        saves.mkdir()
        self.touch("ra/retroarch.cfg", f'libretro_directory = ":\\mycores"\nsavefile_directory = "{saves}"\n')
        core = self.touch("ra/mycores/mgba_libretro.dll")
        self.assertEqual(find_core(retro.program, "gba"), core)
        self.assertEqual(save_dirs(retro), [saves])

    def test_folder_names_that_mean_the_same_console(self) -> None:
        duck = describe_program(self.touch("duckstation.exe"))
        self.assertEqual(emulators_for("ps1", [duck]), [duck])
        self.assertEqual(emulators.system_name("gc_wii"), "GameCube")

    def test_missing_files_are_explained(self) -> None:
        dolphin = describe_program(self.dir / "gone" / "Dolphin.exe")
        with self.assertRaisesRegex(LaunchError, "Choose it again"):
            build_command(dolphin, "gc", self.rom)
        with self.assertRaisesRegex(LaunchError, "isn't there any more"):
            build_command(describe_program(self.touch("Dolphin.exe")), "gc", self.dir / "gone.iso")

    @unittest.skipIf(os.name == "nt", "uses a shell script as a stand-in emulator")
    def test_launch_passes_an_odd_file_name_whole(self) -> None:
        out = self.dir / "args.txt"
        script = self.touch("fake", f'#!/bin/sh\nprintf "%s\\n" "$@" > "{out}.part"\nmv "{out}.part" "{out}"\n')
        script.chmod(0o755)
        emulators.launch(describe_program(script), "snes", self.rom)
        for _ in range(100):
            if out.exists():
                break
            import time
            time.sleep(0.05)
        self.assertEqual(out.read_text().splitlines(), [str(self.rom)])


class GameLauncherTests(unittest.TestCase):
    def setUp(self) -> None:
        from PySide6.QtWidgets import QApplication, QWidget
        from emulator_ui import GameLauncher

        self.app = QApplication.instance() or QApplication([])
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.found = describe_program(self.dir / "Dolphin.exe")
        self.mine = self.dir / "MyDolphin.exe"
        for program in (self.found.program, self.mine):
            program.touch()
        self.config: dict = {}
        self.saves = 0
        self.said: list = []

        def save() -> None:
            self.saves += 1

        self.window = QWidget()
        self.launcher = GameLauncher(self.config, save, lambda *a: self.said.append(a), self.window, lambda: [self.found])

    def test_choice_wins_and_can_be_undone(self) -> None:
        self.assertEqual(self.launcher.emulator_for("gc"), self.found)
        self.launcher.set_emulator("gc", self.mine)
        self.assertEqual((self.launcher.emulator_for("gc").name, self.saves), ("MyDolphin", 1))
        self.launcher.set_emulator("gc", None)
        self.assertEqual(self.launcher.emulator_for("gc"), self.found)

    def test_finds_the_tool_that_ships_with_dolphin(self) -> None:
        folder = self.mine.parent / "dolphin"
        folder.mkdir()
        self.found = emulators.describe_program(folder / "Dolphin.exe")
        self.launcher.found(refresh=True)
        self.assertIsNone(self.launcher.disc_tool())
        (folder / "DolphinTool.exe").touch()
        self.assertEqual(self.launcher.disc_tool(), folder / "DolphinTool.exe")
        self.launcher.set_emulator("gc", self.mine)
        self.assertEqual(self.launcher.disc_tool(), folder / "DolphinTool.exe")

    def test_a_choice_that_was_uninstalled_falls_back(self) -> None:
        self.launcher.set_emulator("gc", self.mine)
        self.mine.unlink()
        self.assertEqual(self.launcher.emulator_for("gc"), self.found)

    def test_asks_when_nothing_is_found(self) -> None:
        with mock.patch("emulator_ui.QFileDialog.getOpenFileName", return_value=("", "")) as ask:
            self.assertFalse(self.launcher.play("snes", self.dir / "x.sfc"))
        ask.assert_called_once()

    def test_problem_is_told_to_the_user(self) -> None:
        self.assertFalse(self.launcher.play("gc", self.dir / "gone.iso"))
        self.assertEqual(self.said, [("That game file isn't there any more.", "warning")])

    def test_programs_come_from_path_and_never_the_current_folder(self) -> None:
        import app_paths

        with tempfile.TemporaryDirectory() as tmp:
            here, there = Path(tmp, "here"), Path(tmp, "there")
            for folder in (here, there):
                folder.mkdir()
                program = folder / ("dolphin-emu.exe" if os.name == "nt" else "dolphin-emu")
                program.write_bytes(b"x")
                program.chmod(0o755)
            before = os.getcwd()
            os.chdir(here)
            try:
                with mock.patch.dict(os.environ, {"PATH": os.pathsep.join(["", ".", str(there)])}):
                    self.assertEqual(Path(app_paths.program_on_path("dolphin-emu")).parent, there)
                with mock.patch.dict(os.environ, {"PATH": "."}):
                    self.assertEqual(app_paths.program_on_path("dolphin-emu"), "")
            finally:
                os.chdir(before)


if __name__ == "__main__":
    unittest.main()
