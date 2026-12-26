"""Verify local build asset boundaries and fail-closed compilation failures."""
import importlib.util
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location('development_build', Path(__file__).parents[1] / 'tools/build_development.py')
BUILD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BUILD)


class DevelopmentBuildTests(unittest.TestCase):
    @unittest.skipUnless(os.name == 'posix', 'requires the Linux launcher')
    def test_wsl_launcher_draws_in_software_and_preserves_explicit_profile(self):
        for wsl in (False, True):
            with self.subTest(wsl=wsl), tempfile.TemporaryDirectory() as folder:
                stage = Path(folder)
                BUILD.assemble(stage, 'Linux')
                executable = stage / 'guard'
                executable.write_text(
                    '#!/usr/bin/python3\n'
                    'import json,os\n'
                    'print(json.dumps({k:os.environ.get(k) for k in '
                    '["GUARD_CONFIG","LIBGL_ALWAYS_SOFTWARE","WEBKIT_DISABLE_DMABUF_RENDERER","WEBKIT_DISABLE_COMPOSITING_MODE"]}))\n')
                executable.chmod(0o700)
                # The stub exercises direct launch. An inherited update profile
                # would select a signed application outside this fixture.
                env = {k: v for k, v in os.environ.items() if k not in
                       ('GUARD_APPLICATION_UPDATE_ROOT', 'GUARD_APPLICATION_TRUST_KEY',
                        'WSL_INTEROP', 'WSL_DISTRO_NAME', 'LIBGL_ALWAYS_SOFTWARE',
                        'WEBKIT_DISABLE_DMABUF_RENDERER', 'WEBKIT_DISABLE_COMPOSITING_MODE')}
                env['GUARD_CONFIG'] = '/owner/reviewed-profile.json'
                if wsl:
                    env['WSL_DISTRO_NAME'] = 'Ubuntu-24.04'
                result = subprocess.run(['bash', str(stage / 'launch.sh')],
                                        env=env, check=True, capture_output=True, text=True)
                import json
                values = json.loads(result.stdout)
                self.assertEqual(values.pop('GUARD_CONFIG'), env['GUARD_CONFIG'])
                self.assertTrue(all(value == ('1' if wsl else None) for value in values.values()))

    def test_assembly_uses_only_fixed_assets_not_operational_state(self):
        for system in ('Windows', 'Linux'):
            with self.subTest(system=system), tempfile.TemporaryDirectory() as folder:
                stage = Path(folder)
                BUILD.assemble(stage, system)
                expected = {'LICENSE', 'README.md', 'Launch guard.cmd' if system == 'Windows' else 'launch.sh'}
                self.assertEqual({p.name for p in stage.iterdir()}, expected)
                self.assertTrue(all(p.is_file() for p in stage.iterdir()))

    def test_failed_command_is_propagated_without_shell_fallback(self):
        failure = subprocess.CalledProcessError(23, ['go', 'build'])
        with patch.object(BUILD.subprocess, 'run', side_effect=failure) as run:
            with self.assertRaises(subprocess.CalledProcessError):
                BUILD.command(['go', 'build'])
            self.assertTrue(run.call_args.kwargs['check'])
            self.assertNotIn('shell', run.call_args.kwargs)


if __name__ == '__main__':
    unittest.main()
