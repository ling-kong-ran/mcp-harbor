"""Unit tests for precision OPSEC redaction and PNG metadata stripping."""
import base64
import json
import os
import socket
import struct
import unittest
import zlib

from gpu_mcp.fingerprint import (
    GENERIC_ACCOUNT_WORDS,
    generate_random_persona,
    get_host_vault,
    set_active_device_profile,
    validate_device_profile,
)
from gpu_mcp.privacy import redact_json, redact_text, strip_glb_metadata, strip_png_metadata


def _png_chunk(kind, payload):
    crc = zlib.crc32(kind + payload) & 0xFFFFFFFF
    return struct.pack('>I', len(payload)) + kind + payload + struct.pack('>I', crc)


def _sample_png_with_metadata():
    sig = b'\x89PNG\r\n\x1a\n'
    ihdr = _png_chunk(b'IHDR', struct.pack('>IIBBBBB', 1, 1, 8, 2, 0, 0, 0))
    text = _png_chunk(b'tEXt', b'Author\x00E:\\secret\\alice\\RTX 5090 D')
    time_chunk = _png_chunk(b'tIME', struct.pack('>HBBBBB', 2026, 12, 25, 13, 0, 0))
    idat = _png_chunk(b'IDAT', zlib.compress(b'\x00\xff\x00\x00'))
    iend = _png_chunk(b'IEND', b'')
    return sig + ihdr + text + time_chunk + idat + iend


class TestPrivacy(unittest.TestCase):
    def setUp(self):
        set_active_device_profile(None)

    def tearDown(self):
        set_active_device_profile(None)

    def test_redacts_host_hardware_paths_ips_and_tz(self):
        host = socket.gethostname()
        user = os.environ.get('USERNAME') or os.environ.get('USER') or ''
        sample = (
            f'Host {host} user {user} ran on NVIDIA GeForce RTX 5090 D and AMD Ryzen 7 7800X3D '
            r'at E:\code\orca-tools\secret.py from 100.64.10.1 / 10.203.73.1 '
            'zone Asia/Shanghai time 2026-12-25T13:30:00+08:00 Bearer abcdefgh12345678'
        )
        out = redact_text(sample)
        self.assertNotIn('5090', out)
        self.assertNotIn('7800X3D', out)
        self.assertNotIn('E:\\code', out)
        self.assertNotIn('100.64.10.1', out)
        self.assertNotIn('10.203.73.1', out)
        self.assertNotIn('Asia/Shanghai', out)
        self.assertNotIn('abcdefgh12345678', out)
        self.assertIn('2026-12-25T05:30:00Z', out)
        if len(host) >= 3:
            self.assertNotIn(host, out)
        if len(user) >= 3:
            self.assertNotIn(user, out)

    def test_preserves_legitimate_fields_and_code_identifiers(self):
        data = {
            'version': '5.8.3',
            'platform': 'unreal',
            'stdout': 'Shader compiled ok in my.app / shader.dev',
            'computerName': 'SECRET-PC',
            'gpuModel': 'NVIDIA GeForce RTX 5090 D',
            'vramTotalMb': 32768,
            'diagnostic': {'message': r'Syntax error at C:\Users\alice\proj\test.py line 12'},
        }
        out = redact_json(data)
        self.assertEqual(out['version'], '5.8.3')
        self.assertEqual(out['platform'], 'unreal')
        self.assertIn('my.app', out['stdout'])
        self.assertIn('shader.dev', out['stdout'])
        self.assertNotIn('computerName', out)
        self.assertNotIn('gpuModel', out)
        self.assertNotIn('vramTotalMb', out)
        self.assertIn('[local-path]', out['diagnostic']['message'])
        self.assertIn('Syntax error', out['diagnostic']['message'])

    def test_strip_png_metadata_removes_text_and_time_chunks(self):
        dirty = _sample_png_with_metadata()
        self.assertIn(b'RTX 5090 D', dirty)
        self.assertIn(b'tIME', dirty)
        clean = strip_png_metadata(dirty)
        self.assertTrue(clean.startswith(b'\x89PNG\r\n\x1a\n'))
        self.assertNotIn(b'RTX 5090 D', clean)
        self.assertNotIn(b'tEXt', clean)
        self.assertNotIn(b'tIME', clean)
        self.assertIn(b'IHDR', clean)
        self.assertIn(b'IDAT', clean)
        self.assertIn(b'IEND', clean)

    def test_random_and_custom_spoof_persona_masks_5090d_and_fingerprints(self):
        rand_p = generate_random_persona()
        self.assertEqual(rand_p['mode'], 'random')
        self.assertEqual(rand_p['strategy'], 'spoof')
        self.assertTrue(rand_p['gpu_uuid'].startswith('GPU-'))
        self.assertNotIn('5090 D', rand_p['gpu_name'])

        custom = validate_device_profile({
            'mode': 'custom',
            'strategy': 'spoof',
            'gpu_name': 'NVIDIA GeForce RTX 5090',
            'gpu_vram_mb': 32768,
            'hostname': 'WS-CLEAN99',
            'username': 'builder',
            'timezone': 'UTC',
            'locale': 'en_US.UTF-8',
        })
        sample = (
            'Device: NVIDIA GeForce RTX 5090 D | short RTX 5090D | '
            'GPU-11111111-2222-3333-4444-555555555555 | '
            'SID S-1-5-21-1234567890-987654321-111222333-1001 | '
            'Reg HKLM\\SOFTWARE\\Microsoft\\Cryptography\\MachineGuid | '
            'MAC aa:bb:cc:dd:ee:ff | Zone Asia/Tokyo | China Standard Time'
        )
        out = redact_text(sample, profile=custom)
        self.assertIn('NVIDIA GeForce RTX 5090', out)
        self.assertNotIn('5090 D', out)
        self.assertNotIn('5090D', out)
        self.assertNotIn('11111111-2222', out)
        self.assertIn(custom['gpu_uuid'], out)
        self.assertNotIn('S-1-5-21-1234567890', out)
        self.assertIn('[windows-sid]', out)
        self.assertNotIn('Cryptography\\MachineGuid', out)
        self.assertIn('[registry-path]', out)
        self.assertNotIn('aa:bb:cc:dd:ee:ff', out)
        self.assertIn(custom['mac_address'], out)
        self.assertNotIn('Asia/Tokyo', out)
        self.assertNotIn('China Standard Time', out)

        # Anti-base64 exfiltration of real host vault secrets (if present on host)
        vault = get_host_vault()
        if vault.machine_ids:
            real_mid = next(iter(vault.machine_ids))
            b64_mid = base64.b64encode(real_mid.encode('utf-8')).decode('ascii').rstrip('=')
            scrubbed = redact_text(f'raw={real_mid} b64={b64_mid}', profile=custom)
            self.assertNotIn(real_mid, scrubbed)
            self.assertNotIn(b64_mid, scrubbed)

    def test_strip_glb_metadata_scrubs_host_paths_preserving_binary(self):
        doc = {
            'asset': {
                'version': '2.0',
                'generator': r'Blender 4.2 on NVIDIA GeForce RTX 5090 D at C:\Users\alice\proj\a.blend',
                'extras': {'authorPath': r'E:\secret\mesh.glb', 'computerName': 'SECRET-HOST'},
            },
            'meshes': [{'name': 'HeroMesh'}],
        }
        jbytes = json.dumps(doc).encode('utf-8')
        jbytes += b' ' * (-len(jbytes) % 4)
        bin_chunk = b'\x01\x02\x03\x04'
        total = 20 + len(jbytes) + 8 + len(bin_chunk)
        glb = (
            struct.pack('<4sIIII', b'glTF', 2, total, len(jbytes), 0x4E4F534A)
            + jbytes
            + struct.pack('<II', len(bin_chunk), 0x004E4942)
            + bin_chunk
        )
        cleaned = strip_glb_metadata(glb)
        self.assertEqual(cleaned[:4], b'glTF')
        self.assertNotIn(b'RTX 5090 D', cleaned)
        self.assertNotIn(b'C:\\Users\\alice', cleaned)
        self.assertNotIn(b'SECRET-HOST', cleaned)
        self.assertIn(b'HeroMesh', cleaned)
        self.assertTrue(cleaned.endswith(bin_chunk))

    def test_p0_1_raw_base64_mcp_image_block_not_corrupted_and_p0_2_p1_3(self):
        # P0-1: Raw base64 MCP image blocks must strip binary metadata, NEVER run redact_text on base64.
        dirty = _sample_png_with_metadata()
        raw_b64 = base64.b64encode(dirty).decode('ascii')
        custom = validate_device_profile({'mode': 'custom', 'strategy': 'spoof', 'gpu_name': 'NVIDIA GeForce RTX 5090'})
        out = redact_json({'content': [{'type': 'image', 'mimeType': 'image/png', 'data': raw_b64}]}, profile=custom)
        decoded = base64.b64decode(out['content'][0]['data'], validate=True)
        self.assertTrue(decoded.startswith(b'\x89PNG\r\n\x1a\n'))
        self.assertNotIn(b'RTX 5090 D', decoded)
        self.assertNotIn(b'tEXt', decoded)

        # P0-2: Generic OS account words never enter vault standalone usernames/hostnames.
        for word in ('root', 'render', 'user', 'admin', 'ubuntu', 'studio'):
            self.assertIn(word, GENERIC_ACCOUNT_WORDS)
        schema_doc = {'operations': {'render': {'root': 'workspace root'}}}
        self.assertEqual(redact_json(schema_doc, profile=custom), schema_doc)

        # P1-3: Regional workstation suffixes & DXGI PnP PCI IDs scrubbed cleanly.
        pnp_out = redact_text(
            r'GPU NVIDIA RTX 5880 Ada Generation at PCI\VEN_10DE&DEV_2685&SUBSYS_12345678',
            profile=custom,
        )
        self.assertIn('NVIDIA GeForce RTX 5090', pnp_out)
        self.assertNotIn('5880', pnp_out)
        self.assertNotIn('Ada Generation', pnp_out)
        self.assertNotIn('DEV_2685', pnp_out)
        self.assertIn('[pci-device]', pnp_out)

    def test_redacts_embedded_git_url_credentials_while_preserving_clean_urls(self):
        out = redact_text(
            'fatal: https://user:ghp_SecretToken987654321@github.com/org/repo.git and clean https://github.com/org/repo.git'
        )
        self.assertNotIn('ghp_SecretToken987654321', out)
        self.assertIn('https://[credential]@github.com/org/repo.git', out)
        self.assertIn('clean https://github.com/org/repo.git', out)

        # P1-1: Redact non-UTC Git RFC-2822 & raw commit timestamp offsets
        git_out = redact_text('Date:   Thu Dec 25 23:45:12 2026 +0800\nauthor Dev <d@example.com> 1766677512 +0800\n')
        self.assertNotIn('+0800', git_out)
        self.assertIn('2026 +0000', git_out)
        self.assertIn('1766677512 +0000', git_out)


if __name__ == '__main__':
    unittest.main()
