"""Invariants for the fork's artifact-only Windows workflow."""

from pathlib import Path
import unittest

import yaml

WORKFLOW = Path(__file__).resolve().parents[2] / '.github' / 'workflows' / 'main.yml'


class BuildWorkflowTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.workflow = yaml.safe_load(WORKFLOW.read_text(encoding='utf-8'))
        cls.job = cls.workflow['jobs']['build_win']
        cls.steps = {step['name']: step for step in cls.job['steps']}

    def test_only_manual_and_dedicated_branch_builds(self):
        events = self.workflow[True]  # PyYAML's YAML 1.1 loader reads `on` as True.
        self.assertEqual(set(events), {'workflow_dispatch', 'push'})
        self.assertEqual(events['push'], {'branches': ['ci/windows-x64']})
        target = events['workflow_dispatch']['inputs']['target']
        self.assertEqual((target['type'], target['default'], target['options']),
                         ('choice', 'windows-x64', ['windows-x64']))
        self.assertEqual(set(self.workflow['jobs']), {'build_win', 'verify_existing'})
        verify = self.workflow['jobs']['verify_existing']
        self.assertEqual(verify['permissions'], {'actions': 'read', 'contents': 'read'})
        self.assertIn("inputs.verify_run != ''", verify['if'])
        self.assertIn("inputs.verify_run == ''", self.job['if'])
        self.assertNotIn('strategy', self.job)

    def test_permissions_and_upload(self):
        self.assertEqual(self.workflow['permissions'], {'contents': 'read'})
        self.assertNotIn('permissions', self.job)
        self.assertNotIn('secrets.', WORKFLOW.read_text(encoding='utf-8'))
        upload = self.steps['Upload runnable packages']
        self.assertEqual(upload['with']['path'], 'artifacts/')
        self.assertEqual(upload['with']['if-no-files-found'], 'error')
        self.assertEqual(upload['with']['name'],
                         'foundation-sunshine-windows-x64-${{ steps.artifact.outputs.sha }}')

    def test_cache_is_fingerprinted_and_saved_after_compile(self):
        restore = self.steps['Restore compiler objects']
        save = self.steps['Save compiler objects']
        self.assertIn('steps.fingerprint.outputs.fingerprint', restore['with']['key'])
        self.assertEqual(restore['with']['restore-keys'],
                         'ccache-windows-${{ steps.fingerprint.outputs.fingerprint }}-')
        self.assertEqual(save['with']['key'], '${{ steps.ccache.outputs.cache-primary-key }}')
        self.assertEqual(restore['with']['path'], save['with']['path'])
        self.assertEqual(save['if'], "steps.ccache.outputs.cache-hit != 'true'")
        names = list(self.steps)
        self.assertLess(names.index('Restore compiler objects'), names.index('Configure Windows'))
        self.assertLess(names.index('Build Windows'), names.index('Save compiler objects'))

    def test_packaging_uses_portable_archive_and_assembled_installer(self):
        self.assertIn('cpack -G ZIP', self.steps['Package Windows']['run'])
        self.assertIn('append_installer_payload.py', self.steps['Assemble installer']['run'])
        self.assertIn('generate-checksums.ps1', self.steps['Generate Checksums']['run'])


if __name__ == '__main__':
    unittest.main()
