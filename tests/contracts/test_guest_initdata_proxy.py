"""Parse base initdata rendered with and without the image pull proxy."""
from pathlib import Path
import subprocess
import sys
import tempfile
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[2]


class GuestInitdataProxy(unittest.TestCase):
    def test_image_pull_proxy_is_optional_and_independent_of_kbs(self):
        kbs_url = 'https://192.0.2.10:8443'
        proxy_url = 'http://192.0.2.20:3128'
        ca = '-----BEGIN CERTIFICATE-----\nYQ==\n-----END CERTIFICATE-----'
        with tempfile.TemporaryDirectory() as temp:
            ca_file = Path(temp) / 'kbs-ca.pem'
            ca_file.write_text(ca + '\n')
            command = [sys.executable, str(ROOT / 'deployment/guest/render-guest-initdata.py'),
                       '--kbs-url', kbs_url, '--kbs-ca', str(ca_file)]
            direct = tomllib.loads(subprocess.check_output(command, text=True))['data']
            proxied = tomllib.loads(subprocess.check_output(
                [*command, '--image-pull-proxy', proxy_url], text=True))['data']

        direct_cdh = tomllib.loads(direct['cdh.toml'])
        proxied_cdh = tomllib.loads(proxied['cdh.toml'])
        self.assertNotIn('image_pull_proxy', direct_cdh['image'])
        self.assertEqual(proxied_cdh['image']['image_pull_proxy'], {'https_proxy': proxy_url})
        self.assertEqual(direct_cdh['kbc'], {'name': 'cc_kbc', 'url': kbs_url, 'kbs_cert': ca})
        self.assertEqual(proxied_cdh['kbc'], direct_cdh['kbc'])
        direct_kbs = tomllib.loads(direct['aa.toml'])['token_configs']['kbs']
        proxied_kbs = tomllib.loads(proxied['aa.toml'])['token_configs']['kbs']
        self.assertEqual(direct_kbs['url'], kbs_url)
        self.assertEqual(direct_kbs['cert'], ca)
        self.assertEqual(proxied_kbs, direct_kbs)
